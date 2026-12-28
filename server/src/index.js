import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createApp } from './app.js';
import { DEFAULT_PASSWORD } from './auth.js';
import { Store } from './store.js';

const port = Number(process.env.PORT ?? 8080);
const dataDir = process.env.DATA_DIR ?? 'data';
const database = join(dataDir, 'simrelay.db');
// It holds people's numbers and messages, so other users of this computer may not read it.
process.umask(0o077);
mkdirSync(dataDir, { recursive: true });
if (existsSync(database)) chmodSync(database, 0o600);

const store = new Store(database);
if (!store.hasPassword()) {
  await store.setPassword(DEFAULT_PASSWORD, { temporary: true });
  console.log(`First sign-in: the password is "${DEFAULT_PASSWORD}". The dashboard then asks you to choose your own.`);
}

store.tidy();
const tidying = setInterval(() => store.tidy(), 30_000);

const server = createApp({
  store,
  trustProxy: process.env.TRUST_PROXY === '1',
  clientIpHeader: process.env.CLIENT_IP_HEADER?.toLowerCase(),
});
server.listen(port, () => console.log(`SimRelay is running on port ${port}`));

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    clearInterval(tidying);
    server.close(() => {
      store.close();
      process.exit(0);
    });
    server.closeAllConnections();
  });
}
