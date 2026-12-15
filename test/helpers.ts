// Test-only. A fresh, migrated test database and an app on it, with no network port.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildApp } from '../src/app.ts';
import { loadConfig, type Config } from '../src/config.ts';
import { connect, migrate } from '../src/db.ts';
import type { Mail } from '../src/mail.ts';
import { memoryStore } from '../src/photos.ts';

// Tests need no .env: they default to the docker-compose database (an empty value in .env counts as unset). Mail is
// captured, never sent.
process.env.TEST_DATABASE_URL ||= 'postgres://wm:wm-dev-only@127.0.0.1:5544/wm_test';
for (const k of ['SMTP_HOST', 'SMTP_USER', 'SMTP_PASS']) process.env[k] ||= 'unused.invalid';
process.env.MAIL_FROM ||= 'What Matters <test@example.com>';
process.env.COMPLAINTS_TO = 'complaints@example.com'; // the test's own, whatever .env says
delete process.env.ADMIN_SIGNING_SECRET; // off unless a test turns it on (fresh({ adminSecret })), whatever .env says
// Photos go to memory in tests; the R2 settings only need to be present.
for (const k of ['R2_ACCOUNT_ID', 'R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'R2_BUCKET']) process.env[k] ||= 'unused';
/** A master key file of the tests' own, never the one in .env. */
export function testKeyFile() {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'wm-key-')), 'master.key');
  fs.writeFileSync(f, crypto.randomBytes(32).toString('base64'), { mode: 0o600 });
  return f;
}
process.env.MASTER_KEY_FILE = testKeyFile();

export async function fresh(over: Partial<Config> = {}, fetcher?: typeof fetch) {
  const cfg = { ...loadConfig('test'), ...over };
  const db = connect(cfg.databaseUrl);
  await db.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public');
  await migrate(db);
  const sent: Mail[] = [];
  const photos = memoryStore();
  const app = await buildApp(
    db,
    cfg,
    async (m) => {
      sent.push(m);
    },
    photos,
    fetcher,
  );
  app.log.level = 'silent';
  const close = async () => {
    await app.close();
    await db.end();
  };
  const call = (method: 'GET' | 'POST' | 'PUT' | 'DELETE', url: string, body?: object, token?: string) =>
    app.inject({ method, url, payload: body, headers: token ? { authorization: 'Bearer ' + token } : {} });
  /** The 6-digit code in the latest email to this address. Mail goes out after the reply, so it waits a tick first. */
  const codeFor = async (email: string) => {
    await new Promise((r) => setImmediate(r));
    const m = sent.findLast((x) => x.to === email);
    return m ? /\b(\d{6})\b/.exec(m.text)![1] : null;
  };
  /** A new account, verified with its emailed code: the signed-in tokens. */
  const register = async (email = 'alex@example.com', password = 'correct horse') => {
    await call('POST', '/auth/register', { email, password });
    return (await call('POST', '/auth/verify', { email, code: await codeFor(email) })).json();
  };
  return { app, db, cfg, call, register, codeFor, close, sent, photos };
}
