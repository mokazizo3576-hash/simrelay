import { existsSync, readFileSync } from 'node:fs';
import http from 'node:http';
import { isIP } from 'node:net';
import { fileURLToPath } from 'node:url';
import qrcode from 'qrcode-generator';
import { FailureLimiter, hashPassword, isEasyPassword, networkOf } from './auth.js';
import { countParts, MAX_PARTS, normalizeNumber } from './sms.js';

const MAX_BODY = 64 * 1024;
const MAX_WAIT_SECONDS = 50;
const PHONE_ONLINE_FOR = 60_000;
const FIRST_PASSWORD_WORKS_FOR = 30 * 60_000;
const MAX_CHECKS_AT_ONCE = 8; // Checking a password takes memory and time on purpose.
const MAX_CONNECTIONS = 500;
const MAX_SHOWN = 1000;
export const MAX_PER_MINUTE = 30; // Android itself stops an app that sends more than this.
const MAX_PER_DAY = 10_000;

const publicFile = (name) => fileURLToPath(new URL(`../public/${name}`, import.meta.url));
const PAGES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/pair': ['pair.html', 'text/html; charset=utf-8'],
  '/dashboard.js': ['dashboard.js', 'text/javascript; charset=utf-8'],
  '/pair.js': ['pair.js', 'text/javascript; charset=utf-8'],
  '/language.js': ['language.js', 'text/javascript; charset=utf-8'],
  '/number.js': ['number.js', 'text/javascript; charset=utf-8'],
  '/phone-field.js': ['phone-field.js', 'text/javascript; charset=utf-8'],
  '/libphonenumber.js': ['../node_modules/libphonenumber-js/bundle/libphonenumber-mobile.js', 'text/javascript; charset=utf-8'],
  '/phone-examples.json': ['../node_modules/libphonenumber-js/examples.mobile.json', 'application/json'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
  '/sim-corner.svg': ['sim-corner.svg', 'image/svg+xml'],
  '/clouds-day.webp': ['clouds-day.webp', 'image/webp'],
  '/clouds-dusk.webp': ['clouds-dusk.webp', 'image/webp'],
  '/fonts/rubik-latin.woff2': ['fonts/rubik-latin.woff2', 'font/woff2'],
  '/fonts/rubik-arabic.woff2': ['fonts/rubik-arabic.woff2', 'font/woff2'],
};
// Read once at the start, so a server that keeps running never mixes its old code with newer page files.
for (const page of Object.values(PAGES)) page.push(readFileSync(publicFile(page[0])));
const APK = publicFile('simrelay.apk');

const SECURITY_HEADERS = {
  'content-security-policy':
    "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'cache-control': 'no-store',
};

class HttpError extends Error {
  constructor(status, message, details = {}) {
    super(message);
    Object.assign(this, { status, details });
  }
}

async function readJson(req) {
  // Browsers cannot send this content type across sites without permission, which rules out forged requests.
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
    throw new HttpError(415, 'Send the body as JSON, with the header "Content-Type: application/json".');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new HttpError(413, 'The request body is too large.');
    chunks.push(chunk);
  }
  let body;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new HttpError(400, 'The request body is not valid JSON.');
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new HttpError(400, 'The request body must be a JSON object.');
  }
  return body;
}

/** For values that arrive as JSON, where anything can be in place of a text. */
const asText = (value) => (typeof value === 'string' ? value : '');
const bearer = (req) => /^Bearer\s+(\S+)$/i.exec(req.headers.authorization ?? '')?.[1] ?? null;

/** A name that no website can point at this computer. Without this, one could open a server on a home network. */
function isHomeName(host = '') {
  if (!URL.canParse(`http://${host}`)) return false;
  const name = new URL(`http://${host}`).hostname.replace(/^\[|\]$/g, '');
  return isIP(name) !== 0 || !name.includes('.') || name.endsWith('.local');
}

function qrPath(text) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const size = qr.getModuleCount();
  let path = '';
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) if (qr.isDark(y, x)) path += `M${x} ${y}h1v1h-1z`;
  }
  return { size, path };
}

export function createApp({ store, trustProxy = false, clientIpHeader, log = console }) {
  const failures = new FailureLimiter({ now: store.now });
  const startedAt = store.now();
  let openPolls = 0;
  let checks = 0;

  // Some hosts name the visitor in a header of their own, and end X-Forwarded-For with one of their own servers.
  const forwardedFor = (req) =>
    clientIpHeader ? req.headers[clientIpHeader] : req.headers['x-forwarded-for']?.split(',').at(-1);
  const clientIp = (req) => (trustProxy && forwardedFor(req)?.trim()) || req.socket.remoteAddress;
  const isHttps = (req) => trustProxy && req.headers['x-forwarded-proto'] === 'https';

  /** Runs a secret check and blocks an address after repeated wrong guesses. */
  async function guarded(req, kind, check, message) {
    const key = `${kind}:${networkOf(clientIp(req))}`;
    if (failures.isBlocked(key)) throw new HttpError(429, 'Too many wrong attempts. Try again in 15 minutes.');
    if (checks >= MAX_CHECKS_AT_ONCE) throw new HttpError(429, 'The server is busy. Try again in a moment.');
    failures.fail(key); // Before the check, so that many guesses sent at the same moment all count.
    checks += 1;
    let result;
    try {
      result = await check();
    } finally {
      checks -= 1;
    }
    if (!result) throw new HttpError(401, message);
    failures.clear(key);
    return result;
  }

  // With "__Host-", browsers refuse a cookie that another site under the same domain tries to set. It needs HTTPS.
  const cookieName = (req) => (isHttps(req) ? '__Host-simrelay' : 'simrelay');
  function sessionCookie(req) {
    const cookies = (req.headers.cookie ?? '').split(/;\s*/);
    return cookies.find((cookie) => cookie.startsWith(`${cookieName(req)}=`))?.split('=')[1] ?? null;
  }
  function setSessionCookie(req, res, value, maxAge) {
    const secure = isHttps(req) ? '; Secure' : '';
    res.setHeader('set-cookie', `${cookieName(req)}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`);
  }

  function enqueue({ to, text }) {
    const number = normalizeNumber(to);
    if (!number) {
      throw new HttpError(400, '"to" must be a phone number with 7 to 15 digits, for example "+9647701234567".');
    }
    if (typeof text !== 'string' || !text.trim()) throw new HttpError(400, '"text" must be a non-empty string.');
    if (countParts(text) > MAX_PARTS) {
      throw new HttpError(400, `"text" is too long. It would be sent as more than ${MAX_PARTS} SMS.`);
    }
    const id = store.enqueue(number, text);
    if (!id) throw new HttpError(429, 'The queue is full. Wait for the phone to send some messages first.');
    return { id, status: 'queued' };
  }

  function waitForChange(ms, signal) {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        store.off('change', done);
        signal.removeEventListener('abort', done);
        resolve();
      };
      const timer = setTimeout(done, ms);
      store.on('change', done);
      signal.addEventListener('abort', done);
    });
  }

  /** `show` is how many messages the page has room for. It asks for more as the person scrolls. */
  function state(show) {
    const count = Math.min(Math.max(Math.trunc(Number(show)) || 20, 1), MAX_SHOWN);
    const messages = store.recent(count + 1);
    const seen = Number(store.get('phone_seen'));
    const queued = store.countQueued();
    const first = store.firstQueued();
    return {
      phone: store.get('phone_token')
        ? {
            name: store.get('phone_name'),
            online: openPolls > 0 || store.now() - seen < PHONE_ONLINE_FOR,
            seenAt: seen || null,
            pairedAt: Number(store.get('phone_paired')),
          }
        : null,
      limits: { ...store.limits(), maxPerMinute: MAX_PER_MINUTE, maxPerDay: MAX_PER_DAY },
      usage: store.usage(),
      queued,
      heldBy: first ? store.blockedBy(first.parts) : null,
      apiTokenHint: store.get('api_token_hint'),
      hasApk: existsSync(APK),
      more: messages.length > count,
      maxShown: MAX_SHOWN,
      messages: messages.slice(0, count).map((m) => ({
        id: m.id,
        to: m.recipient,
        text: m.text,
        parts: m.parts,
        status: m.status,
        error: m.error,
        createdAt: m.created_at,
      })),
    };
  }

  const routes = {
    'GET /health': () => ({ ok: true }),

    // The one endpoint your own systems use.
    'POST /api/send': (req, res, { body }) => [202, enqueue(body)],

    // Used by the Android app.
    'POST /device/hello': (req, res, { body: { nonce } }) => {
      if (!/^[\w-]{16,64}$/.test(asText(nonce))) throw new HttpError(400, '"nonce" must have 16 to 64 letters or digits.');
      return { proofs: store.proofs(nonce) };
    },
    'POST /device/pair': async (req, res, { body: { code, name } }) => {
      const clean = asText(code).toUpperCase().replace(/[^A-Z0-9]/g, '');
      const phoneName = asText(name).trim().slice(0, 60) || 'Android phone';
      return {
        token: await guarded(
          req,
          'pair',
          () => store.pairPhone(clean, phoneName),
          'That code is wrong or has expired. Get a new one from the dashboard.',
        ),
      };
    },
    'GET /device/next': async (req, res, { url }) => {
      const wait = Math.min(Math.max(Number(url.searchParams.get('wait')) || 0, 0), MAX_WAIT_SECONDS) * 1000;
      const deadline = Date.now() + wait;
      const closed = new AbortController();
      res.on('close', () => closed.abort());
      store.set('phone_seen', store.now());
      openPolls += 1;
      try {
        for (;;) {
          checkAccess(req, '/device/next');
          const message = store.next();
          if (message) return { id: message.id, to: message.recipient, text: message.text };
          const left = deadline - Date.now();
          if (left <= 0 || closed.signal.aborted) return [204];
          await waitForChange(Math.min(left, 1000), closed.signal);
        }
      } finally {
        openPolls -= 1;
        if (!closed.signal.aborted && store.get('phone_token')) store.set('phone_seen', store.now());
      }
    },
    'POST /device/claim': (req, res, { body: { id } }) => ({ send: store.claim(asText(id)) }),
    'POST /device/report': (req, res, { body: { id, status, error } }) => {
      if (!['sent', 'delivered', 'failed'].includes(status)) throw new HttpError(400, 'Unknown status.');
      return { known: store.report(asText(id), status, asText(error).slice(0, 200) || null) };
    },
    'POST /device/leave': () => {
      store.forgetPhone();
      return { ok: true };
    },

    // Used by the dashboard.
    'GET /dash/first-time': () => ({ firstTime: store.hasDefaultPassword() }),
    'POST /dash/login': async (req, res, { body: { password } }) => {
      // On the internet, a server that nobody has claimed must not wait for the first stranger who knows this password.
      if (trustProxy && store.hasDefaultPassword() && store.now() - startedAt > FIRST_PASSWORD_WORKS_FOR) {
        throw new HttpError(403, 'The first password only works for 30 minutes. Restart SimRelay on your server, then sign in.');
      }
      await guarded(req, 'login', () => store.checkPassword(password), 'Wrong password.');
      const { secret, maxAge } = store.createSession();
      setSessionCookie(req, res, secret, maxAge);
      return { ok: true };
    },
    'POST /dash/logout': (req, res) => {
      store.deleteSession(sessionCookie(req));
      setSessionCookie(req, res, '', 0);
      return { ok: true };
    },
    'GET /dash/state': (req, res, { url }) => state(url.searchParams.get('show')),
    'POST /dash/send': (req, res, { body }) => [202, enqueue(body)],
    'POST /dash/token': () => ({ token: store.createApiToken() }),
    'POST /dash/pair': (req, res, { body: { origin } }) => {
      if (!URL.canParse(asText(origin))) throw new HttpError(400, 'The dashboard address is missing.');
      const pair = store.createPairCode();
      const link = `${new URL(origin).origin}/pair#${pair.code}`;
      return { ...pair, link, qr: qrPath(link) };
    },
    'POST /dash/forget-phone': () => {
      store.forgetPhone();
      return { ok: true };
    },
    'POST /dash/limits': (req, res, { body: { perMinute, perDay } }) => {
      const valid = (n, max) => Number.isInteger(n) && n >= 1 && n <= max;
      if (!valid(perMinute, MAX_PER_MINUTE)) {
        throw new HttpError(400, `Per minute must be between 1 and ${MAX_PER_MINUTE}. Android blocks anything faster.`);
      }
      if (!valid(perDay, MAX_PER_DAY)) throw new HttpError(400, `Per day must be between 1 and ${MAX_PER_DAY}.`);
      store.setLimits({ perMinute, perDay });
      return { ok: true };
    },
    'POST /dash/cancel-waiting': () => ({ cancelled: store.cancelQueued() }),
    'POST /dash/password': async (req, res, { body: { current, next } }) => {
      if (typeof next !== 'string' || next.length < 10) {
        throw new HttpError(400, 'The new password needs at least 10 characters.');
      }
      if (store.mustChangePassword()) {
        // The person has just signed in with the temporary password, so it is not asked for again.
        if (await store.checkPassword(next)) throw new HttpError(400, 'Choose a password that is different from the first one.');
      } else {
        await guarded(req, 'login', () => store.checkPassword(current), 'The current password is wrong.');
      }
      if (isEasyPassword(next)) throw new HttpError(400, 'This password is easy to guess. Choose another one.');
      const hash = await hashPassword(next);
      checkAccess(req, '/dash/password');
      store.setPasswordHash(hash);
      const { secret, maxAge } = store.createSession();
      setSessionCookie(req, res, secret, maxAge);
      return { ok: true };
    },
  };

  const OPEN_DASH = new Set(['/dash/login', '/dash/logout', '/dash/first-time']);
  const ALLOWED_BEFORE_CHANGE = new Set([...OPEN_DASH, '/dash/password']);
  const OPEN_DEVICE = new Set(['/device/hello', '/device/pair']);

  /** Asked again after everything that takes time, because access may have been taken away in the meantime. */
  function checkAccess(req, path) {
    if (path === '/api/send' && !store.isApiToken(bearer(req))) {
      throw new HttpError(401, 'The API token is missing or wrong.');
    }
    if (path.startsWith('/device/') && !OPEN_DEVICE.has(path) && !store.isPhoneToken(bearer(req))) {
      throw new HttpError(401, 'This phone is no longer connected.');
    }
    if (!path.startsWith('/dash/')) return;
    if (['cross-site', 'same-site'].includes(req.headers['sec-fetch-site'])) {
      throw new HttpError(403, 'Only the dashboard itself can do this.');
    }
    if (!OPEN_DASH.has(path) && !store.hasSession(sessionCookie(req))) throw new HttpError(401, 'Sign in first.');
    if (!ALLOWED_BEFORE_CHANGE.has(path) && store.mustChangePassword()) {
      throw new HttpError(403, 'Choose your own password first.', { choosePassword: true });
    }
  }

  function sendFile(res, file, type, extra = {}) {
    res.writeHead(200, { 'content-type': type, ...extra });
    res.end(file);
  }

  async function handle(req, res) {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
    if (isHttps(req)) res.setHeader('strict-transport-security', 'max-age=31536000');
    if (!trustProxy && !isHomeName(req.headers.host)) {
      throw new HttpError(
        400,
        'Open SimRelay through the network address of its computer, such as http://192.168.1.20:8080. If a web server with HTTPS passes requests on to it, set TRUST_PROXY=1.',
      );
    }
    if (!URL.canParse(req.url, 'http://localhost')) throw new HttpError(400, 'This address is not valid.');
    const url = new URL(req.url, 'http://localhost');
    const route = routes[`${req.method} ${url.pathname}`];

    if (!route) {
      if (req.method === 'GET' && PAGES[url.pathname]) {
        const [name, type, file] = PAGES[url.pathname];
        return sendFile(res, file, type, /^fonts|node_modules/.test(name) ? { 'cache-control': 'max-age=604800' } : {});
      }
      if (req.method === 'GET' && url.pathname === '/simrelay.apk' && existsSync(APK)) {
        return sendFile(res, readFileSync(APK), 'application/vnd.android.package-archive', {
          'content-disposition': 'attachment; filename="simrelay.apk"',
        });
      }
      throw new HttpError(404, 'There is nothing at this address.');
    }
    checkAccess(req, url.pathname);
    const body = req.method === 'POST' ? await readJson(req) : null;
    checkAccess(req, url.pathname);

    const result = await route(req, res, { url, body });
    const [status, answer] = Array.isArray(result) ? result : [200, result];
    if (answer === undefined) return res.writeHead(status).end();
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify(answer));
  }

  // A slow sender cannot hold a connection open for long. The phone's waiting is not affected: its request is complete.
  const server = http.createServer({ headersTimeout: 15_000, requestTimeout: 30_000 }, (req, res) => {
    handle(req, res).catch((error) => {
      if (res.headersSent || res.destroyed) return res.destroy();
      if (!(error instanceof HttpError)) log.error(error);
      const status = error instanceof HttpError ? error.status : 500;
      const message = error instanceof HttpError ? error.message : 'Something went wrong on the server.';
      const details = error instanceof HttpError ? error.details : {};
      res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: message, ...details }));
    });
  });
  server.maxConnections = MAX_CONNECTIONS;
  return server;
}
