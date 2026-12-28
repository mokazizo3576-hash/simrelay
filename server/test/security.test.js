import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, scryptSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/app.js';
import { FailureLimiter, isEasyPassword, networkOf } from '../src/auth.js';
import { Store } from '../src/store.js';

const PASSWORD = 'correct horse battery';
const OWNER = '198.51.100.7';
const MINUTE = 60_000;
const silent = { error() {} };
let clock, store, server, stops;

beforeEach(async () => {
  clock = Date.now();
  stops = [];
  store = new Store(':memory:', { now: () => clock });
  await store.setPassword(PASSWORD);
  server = await listen({ trustProxy: true });
});
afterEach(async () => {
  for (const stop of stops) await stop();
  store.close();
});

async function listen(options, from = store) {
  const app = createApp({ store: from, log: silent, ...options });
  await new Promise((resolve) => app.listen(0, '127.0.0.1', resolve));
  stops.push(() => new Promise((resolve) => (app.close(resolve), app.closeAllConnections())));
  return app;
}

/** Plain http, because fetch does not let a test choose the Host header or leave a body unfinished. */
function open(method, path, { headers = {}, ip = OWNER, on = server } = {}) {
  const req = http.request({ port: on.address().port, method, path, headers: {
    ...(method === 'POST' && { 'content-type': 'application/json' }),
    'x-forwarded-for': ip,
    'x-forwarded-proto': 'https',
    ...headers,
  } });
  const answer = new Promise((resolve, reject) => {
    req.on('error', reject).on('response', async (res) => {
      let text = '';
      for await (const chunk of res) text += chunk;
      resolve({ status: res.statusCode, headers: res.headers, body: /json/.test(res.headers['content-type']) ? JSON.parse(text) : text });
    });
  });
  return { req, answer };
}
function call(method, path, body = {}, options) {
  const { req, answer } = open(method, path, options);
  req.end(method === 'POST' ? JSON.stringify(body) : undefined);
  return answer;
}
const cookieOf = (res) => res.headers['set-cookie'][0].split(';')[0];
const signIn = async (password = PASSWORD) => cookieOf(await call('POST', '/dash/login', { password }));

test('a request held open cannot take the dashboard back after a reset', async () => {
  const cookie = await signIn();
  const { req, answer } = open('POST', '/dash/password', { headers: { cookie } });
  req.write('{"next":');
  await new Promise((resolve) => setTimeout(resolve, 50));
  await store.setPassword('temporary-from-reset', { temporary: true });
  req.end('"the intruder was here"}');
  assert.equal((await answer).status, 401);
  assert.equal(await store.checkPassword('temporary-from-reset'), true);
});

test('a sign-in that was being checked during a reset does not get in', async () => {
  const checking = call('POST', '/dash/login', { password: PASSWORD });
    store.set('password', `${'00'.repeat(16)}:${scryptSync(PASSWORD, Buffer.alloc(16), 32, { p: 5 }).toString('hex')}:5`);
  setTimeout(() => store.setPasswordHash('00:00:5', 'reset'), 15);
  const res = await checking;
  if (res.status === 200) assert.equal((await call('GET', '/dash/state', null, { headers: { cookie: cookieOf(res) } })).status, 401);
  else assert.equal(res.status, 401);
});

test('locking out takes away the token, the phone, the pairing code and waiting messages', async () => {
  const token = store.createApiToken();
  const phone = store.pairPhone(store.createPairCode().code, 'Phone');
  const { code } = store.createPairCode();
  const send = () => call('POST', '/api/send', { to: '+9647701234567', text: 'x' }, { headers: { authorization: `Bearer ${token}` } });
  assert.equal((await send()).status, 202);
  store.lockOut();
  assert.equal((await send()).status, 401);
  assert.equal((await call('GET', '/device/next', null, { headers: { authorization: `Bearer ${phone}` } })).status, 401);
  assert.equal((await call('POST', '/device/pair', { code, name: 'x' })).status, 401);
  assert.equal(store.countQueued(), 0);
});

test('changing the password ends a pairing that was started before', async () => {
  const { code } = store.createPairCode();
  await store.setPassword('a new long password');
  assert.equal((await call('POST', '/device/pair', { code, name: 'x' })).status, 401);
});

test('on the internet the first password stops working after 30 minutes, until a restart', async () => {
  await store.setPassword('simrelay', { temporary: true });
  clock += 31 * MINUTE;
  assert.equal((await call('POST', '/dash/login', { password: 'simrelay' })).status, 403);
  const home = await listen({ trustProxy: false });
  assert.equal((await call('POST', '/dash/login', { password: 'simrelay' }, { on: home })).status, 200);
  const restarted = await listen({ trustProxy: true });
  assert.equal((await call('POST', '/dash/login', { password: 'simrelay' }, { on: restarted })).status, 200);
});

test('easy passwords are refused', async () => {
  for (const easy of ['simrelay12', 'SimRelay2026!', 'password1234', 'aaaaaaaaaaaa', '1234567890', 'qwertyuiop', 'admin12345']) {
    assert.equal(isEasyPassword(easy), true, easy);
  }
  for (const good of ['my very own password', 'correct horse battery', 'كلمة سر طويلة جدا', 'tR4!pq9-Lm']) {
    assert.equal(isEasyPassword(good), false, good);
  }
  const cookie = await signIn();
  const change = (next) => call('POST', '/dash/password', { current: PASSWORD, next }, { headers: { cookie } });
  assert.equal((await change('simrelay12')).status, 400);
  assert.equal((await change('my very own password')).status, 200);
});

test('a host can name the header that holds the visitor address', async () => {
  const on = await listen({ trustProxy: true, clientIpHeader: 'x-real-ip' });
  const guess = (n) =>
    call('POST', '/dash/login', { password: 'no' }, { on, ip: `192.0.2.${n}`, headers: { 'x-real-ip': '203.0.113.9' } });
  const answers = [];
  for (let n = 1; n <= 11; n++) answers.push((await guess(n)).status);
  assert.deepEqual(answers, [...Array(10).fill(401), 429]);
});

test('guesses from one IPv6 network count together, and do not block the owner', async () => {
  const guess = (n) => call('POST', '/dash/login', { password: 'no' }, { ip: `2001:db8:1:2:${n.toString(16)}::1` });
  const answers = [];
  for (let n = 1; n <= 12; n++) answers.push((await guess(n)).status);
  assert.deepEqual(answers, [...Array(10).fill(401), 429, 429]);
  assert.equal((await call('POST', '/dash/login', { password: PASSWORD })).status, 200);
  assert.equal(networkOf('2001:db8::1'), networkOf('2001:0db8:0:0:9::'));
  assert.notEqual(networkOf('2001:db8:0:1::1'), networkOf('2001:db8:0:2::1'));
  assert.equal(networkOf('::ffff:192.0.2.1'), '::ffff:192.0.2.1');
});

test('guesses sent at the same moment all count', async () => {
  const answers = await Promise.all(Array.from({ length: 30 }, () => call('POST', '/dash/login', { password: 'no' })));
  assert.ok(answers.filter(({ status }) => status === 401).length <= 10);
  assert.ok(answers.every(({ status }) => status === 401 || status === 429));
});

test('a flood of addresses does not free the ones that are blocked', () => {
  const limiter = new FailureLimiter();
  for (let i = 0; i < 9_990; i++) limiter.fail(`early ${i}`);
  for (let i = 0; i < 10; i++) limiter.fail('guesser');
  for (let i = 0; i < 5_000; i++) limiter.fail(`late ${i}`);
  assert.equal(limiter.isBlocked('guesser'), true);
});

test('other websites cannot use the dashboard, sign its owner out, or reach a home server under their own name', async () => {
  const cookie = await signIn();
  for (const site of ['cross-site', 'same-site']) {
    const res = await call('POST', '/dash/logout', {}, { headers: { cookie, 'sec-fetch-site': site } });
    assert.equal(res.status, 403, site);
  }
  const form = await call('POST', '/dash/logout', {}, { headers: { cookie, 'content-type': 'text/plain' } });
  assert.equal(form.status, 415);
  assert.equal((await call('GET', '/dash/state', null, { headers: { cookie } })).status, 200);

  const home = await listen({ trustProxy: false });
  const at = async (host) => (await call('GET', '/health', null, { on: home, headers: { host } })).status;
  for (const host of ['evil.example', 'evil.example:8080', '192.168.1.20.evil.example', '[', 'a b']) assert.equal(await at(host), 400, host);
  for (const host of ['192.168.1.20:8080', 'localhost:8080', 'mac.local:8080', 'my-pc:8080', '[::1]:8080']) assert.equal(await at(host), 200, host);
});

test('over HTTPS the cookie is tied to this address, and browsers are told to stay on HTTPS', async () => {
  const res = await call('POST', '/dash/login', { password: PASSWORD });
  assert.match(res.headers['set-cookie'][0], /^__Host-simrelay=[\w-]+; Path=\/; HttpOnly; SameSite=Strict; Max-Age=\d+; Secure$/);
  assert.match(res.headers['strict-transport-security'], /max-age=31536000/);
  const planted = `simrelay=${cookieOf(res).split('=')[1]}`;
  assert.equal((await call('GET', '/dash/state', null, { headers: { cookie: planted } })).status, 401);
});

test('an address that makes no sense is refused quietly', async () => {
  let logged = 0;
  const app = await listen({ trustProxy: true, log: { error: () => logged++ } });
  assert.equal((await call('GET', 'http://[', null, { on: app })).status, 400);
  assert.equal((await call('GET', '//', null, { on: app })).status, 400);
  assert.equal(logged, 0);
});

test('the server proves to a phone that it is the one it was paired with', async () => {
  const nonce = '0123456789abcdef0123456789abcdef';
  const proof = (token) =>
    createHmac('sha256', createHash('sha256').update(token).digest('hex')).update(`simrelay-server:${nonce}`).digest('hex');
  assert.equal(proof('test-phone-token'), '1f96b1fcbbb1bc66d4fa80c65f6e609e0946d82145701ccd6c75c93605bce87a', 'the app expects the same');
  const hello = async (body = { nonce }) => (await call('POST', '/device/hello', body)).body;
  assert.deepEqual(await hello(), { proofs: [] });
  const first = store.pairPhone(store.createPairCode().code, 'First');
  assert.deepEqual(await hello(), { proofs: [proof(first)] });
  const second = store.pairPhone(store.createPairCode().code, 'Second');
  assert.deepEqual(await hello(), { proofs: [proof(second), proof(first)] });
  store.forgetPhone();
  assert.deepEqual(await hello(), { proofs: [proof(second)] }, 'so that a removed phone believes it');
  assert.equal((await call('POST', '/device/hello', {})).status, 400);
  assert.equal((await call('POST', '/device/hello', { nonce: { toString: 'x' } })).status, 400);
});

test('values of the wrong kind are refused, and never cause an error in the server', async () => {
  let logged = 0;
  const app = await listen({ trustProxy: true, log: { error: () => logged++ } });
  const cookie = await signIn();
  const phone = store.pairPhone(store.createPairCode().code, 'Phone');
  const token = store.createApiToken();
  for (const odd of [{ toString: 1 }, [], 5, null, true, { length: 20 }]) {
    const body = Object.fromEntries(
      ['nonce', 'code', 'name', 'id', 'error', 'password', 'current', 'next', 'origin', 'to', 'text', 'perMinute', 'perDay'].map((key) => [key, odd]),
    );
    for (const path of ['/device/hello', '/device/pair', '/dash/login']) {
      assert.ok((await call('POST', path, body, { on: app, ip: `192.0.2.1` })).status < 500, path);
    }
    for (const path of ['/dash/pair', '/dash/send', '/dash/limits', '/dash/password']) {
      if (path === '/dash/limits' && odd === 5) continue; // The one value here that is right.
      assert.equal((await call('POST', path, body, { on: app, headers: { cookie } })).status, 400, path);
    }
    const as = (secret) => ({ on: app, headers: { authorization: `Bearer ${secret}` } });
    assert.equal((await call('POST', '/api/send', body, as(token))).status, 400);
    assert.deepEqual((await call('POST', '/device/claim', body, as(phone))).body, { send: false });
    assert.deepEqual((await call('POST', '/device/report', { ...body, status: 'sent' }, as(phone))).body, { known: false });
    assert.equal((await call('POST', '/device/report', { ...body, status: odd }, as(phone))).status, 400);
  }
  assert.equal(logged, 0);
});

test('old passwords are stored again in the stronger way at the next sign-in', async () => {
  const salt = Buffer.alloc(16, 7);
  store.set('password', `${salt.toString('hex')}:${scryptSync(PASSWORD, salt, 32).toString('hex')}`);
  assert.equal((await call('POST', '/dash/login', { password: PASSWORD })).status, 200);
  assert.match(store.get('password'), /:5$/);
  assert.equal((await call('POST', '/dash/login', { password: PASSWORD })).status, 200);
});

test('deleted messages leave nothing behind in the files, and waiting ones are deleted too', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'simrelay-'));
  const file = join(folder, 'test.db');
  const disk = new Store(file, { now: () => clock });
  disk.enqueue('+9647701234567', 'a very private message');
  clock += 31 * 24 * 60 * MINUTE;
  disk.tidy();
  assert.equal(disk.recent(10).length, 0);
  for (const name of [file, `${file}-wal`]) {
    if (existsSync(name)) assert.equal(readFileSync(name).includes('a very private message'), false, name);
  }
  disk.close();
  rmSync(folder, { recursive: true });
});

test('the lock-out command leaves nothing behind that still works', async () => {
  const folder = mkdtempSync(join(tmpdir(), 'simrelay-'));
  const disk = new Store(join(folder, 'simrelay.db'));
  await disk.setPassword(PASSWORD);
  const token = disk.createApiToken();
  const phone = disk.pairPhone(disk.createPairCode().code, 'Phone');
  const { secret } = disk.createSession();
  const script = new URL('../src/reset-password.js', import.meta.url);
  const said = execFileSync(process.execPath, [fileURLToPath(script), '--lock-out'], { env: { DATA_DIR: folder }, stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  assert.deepEqual([disk.isApiToken(token), disk.isPhoneToken(phone), disk.hasSession(secret)], [false, false, false]);
  assert.equal(await disk.checkPassword(PASSWORD), false);
  assert.equal(await disk.checkPassword(/own: (\S+)/.exec(said)[1]), true);
  assert.equal(disk.mustChangePassword(), true);
  disk.close();
  rmSync(folder, { recursive: true });
});
