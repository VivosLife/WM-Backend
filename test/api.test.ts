import test from 'node:test';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { fresh } from './helpers.ts';
import { migrate } from '../src/db.ts';
import { createRepo } from '../src/repo.ts';
import fs from 'node:fs';
import path from 'node:path';
import { DELETE_DAYS } from '../src/auth.ts';
import { codeMail, DEFAULT_MOOD, MOODS } from '../src/mail.ts';
import { membershipOf } from '../src/membership.ts';
import tokens from '../src/design-tokens.json' with { type: 'json' };

// The workspace's handoff, when this repo sits beside it.
const HANDOFF_TOKENS = path.join(import.meta.dirname, '..', '..', 'handoff', 'tokens', 'design-tokens.json');

const env = (s: string) => Buffer.from(s).toString('base64');

test('migrations run once', async () => {
  const t = await fresh();
  try {
    assert.deepEqual(await migrate(t.db), []);
  } finally {
    await t.close();
  }
});

test('register and login; errors never say whether an email has an account', async () => {
  const t = await fresh();
  try {
    const r = await t.call('POST', '/auth/register', { email: 'Alex@Example.com ', password: 'correct horse' });
    assert.equal(r.statusCode, 400, 'trailing space is not a valid email');
    const ok = await t.call('POST', '/auth/register', { email: 'Alex@Example.com', password: 'correct horse' });
    assert.equal(ok.statusCode, 201);
    assert.deepEqual(ok.json(), { verify: true }, 'no tokens until the email is verified');
    await t.call('POST', '/auth/verify', { email: 'alex@example.com', code: await t.codeFor('alex@example.com') });
    const users = (await t.db.query<{ id: string; email: Buffer }>('SELECT id, email FROM users')).rows;
    assert.equal(users.length, 1, 'stored once');
    assert.ok(!users[0].email.includes('alex'), 'sealed in the database');
    assert.equal(await createRepo(t.db, t.cfg.keys).emailOf(users[0].id), 'alex@example.com', 'lower-cased');

    const taken = await t.call('POST', '/auth/register', { email: 'alex@example.com', password: 'another one' });
    assert.equal(taken.statusCode, 400, 'same email, other case');
    assert.deepEqual(taken.json(), { error: 'invalid_credentials' }, 'never "already registered"');

    assert.equal(
      (await t.call('POST', '/auth/login', { email: 'ALEX@example.com', password: 'correct horse' })).statusCode,
      200,
    );
    const wrong = await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'wrong horse!' });
    const nobody = await t.call('POST', '/auth/login', { email: 'sam@example.com', password: 'correct horse' });
    assert.equal(wrong.statusCode, 401);
    assert.deepEqual(wrong.json(), { error: 'invalid_credentials' });
    assert.deepEqual(nobody.json(), wrong.json(), 'same answer for a wrong password and an unknown email');
  } finally {
    await t.close();
  }
});

test('password reset: a code by email, once, then every device is signed out', async () => {
  const t = await fresh();
  try {
    const old = await t.register();
    const unknown = await t.call('POST', '/auth/forgot', { email: 'nobody@example.com' });
    const known = await t.call('POST', '/auth/forgot', { email: 'Alex@example.com' });
    assert.equal(unknown.statusCode, 202);
    assert.equal(known.statusCode, 202, 'same answer either way');
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(
      t.sent.map((m) => m.to),
      ['alex@example.com', 'alex@example.com'],
      'only the real account gets mail (after its verify code)',
    );
    const code = (await t.codeFor('alex@example.com'))!;

    const wrongCode = code === '000000' ? '111111' : '000000';
    assert.deepEqual(
      (
        await t.call('POST', '/auth/reset', { email: 'alex@example.com', code: wrongCode, password: 'new horse!' })
      ).json(),
      { error: 'invalid_code' },
    );
    const done = await t.call('POST', '/auth/reset', { email: 'alex@example.com', code, password: 'new horse!' });
    assert.equal(done.statusCode, 200);
    assert.ok(done.json().accessToken);
    assert.equal(
      (await t.call('POST', '/auth/reset', { email: 'alex@example.com', code, password: 'again horse' })).statusCode,
      400,
      'a code works once',
    );
    assert.equal((await t.call('GET', '/blobs', undefined, old.accessToken)).statusCode, 401, 'old sessions end');
    assert.equal(
      (await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'correct horse' })).statusCode,
      401,
    );
    assert.equal(
      (await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'new horse!' })).statusCode,
      200,
    );
  } finally {
    await t.close();
  }
});

test('password reset: five wrong codes end the code; an old code expires', async () => {
  const t = await fresh();
  try {
    await t.register();
    await t.call('POST', '/auth/forgot', { email: 'alex@example.com' });
    const code = (await t.codeFor('alex@example.com'))!,
      wrong = code === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++)
      await t.call('POST', '/auth/reset', { email: 'alex@example.com', code: wrong, password: 'new horse!' });
    assert.equal(
      (await t.call('POST', '/auth/reset', { email: 'alex@example.com', code, password: 'new horse!' })).statusCode,
      400,
      'the right code no longer works',
    );
  } finally {
    await t.close();
  }
  const short = await fresh({ resetMs: 1 });
  try {
    await short.call('POST', '/auth/register', { email: 'alex@example.com', password: 'correct horse' });
    await short.call('POST', '/auth/forgot', { email: 'alex@example.com' });
    await new Promise((r) => setTimeout(r, 20));
    const code = (await short.codeFor('alex@example.com'))!;
    assert.equal(
      (await short.call('POST', '/auth/reset', { email: 'alex@example.com', code, password: 'new horse!' })).statusCode,
      400,
      'expired',
    );
  } finally {
    await short.close();
  }
});

test('email verification: no sign-in until the emailed code is entered', async () => {
  const t = await fresh();
  try {
    await t.call('POST', '/auth/register', { email: 'alex@example.com', password: 'correct horse' });
    const first = (await t.codeFor('alex@example.com'))!;
    const login = () => t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'correct horse' });
    assert.equal((await login()).statusCode, 403);
    assert.deepEqual((await login()).json(), { error: 'email_unverified' });
    assert.equal(
      (await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'wrong horse!' })).statusCode,
      401,
      'a wrong password learns nothing',
    );

    // A new code replaces the old one; resend answers the same for unknown emails.
    assert.equal((await t.call('POST', '/auth/verify/resend', { email: 'nobody@example.com' })).statusCode, 202);
    assert.equal((await t.call('POST', '/auth/verify/resend', { email: 'alex@example.com' })).statusCode, 202);
    const second = (await t.codeFor('alex@example.com'))!;
    assert.equal(t.sent.length, 2, 'no mail for an unknown email');
    if (first !== second)
      assert.equal(
        (await t.call('POST', '/auth/verify', { email: 'alex@example.com', code: first })).statusCode,
        400,
        'the old code is replaced',
      );

    const ok = await t.call('POST', '/auth/verify', { email: 'alex@example.com', code: second });
    assert.equal(ok.statusCode, 200);
    assert.equal(
      (await t.call('GET', '/blobs', undefined, ok.json().accessToken)).statusCode,
      200,
      'verifying signs in',
    );
    assert.equal(
      (await t.call('POST', '/auth/verify', { email: 'alex@example.com', code: second })).statusCode,
      400,
      'a code works once',
    );
    assert.equal((await login()).statusCode, 200);
    await t.call('POST', '/auth/verify/resend', { email: 'alex@example.com' });
    assert.equal(await t.codeFor('alex@example.com'), second, 'no new code once verified');
  } finally {
    await t.close();
  }
});

test('email verification: a password reset also proves the email', async () => {
  const t = await fresh();
  try {
    await t.call('POST', '/auth/register', { email: 'alex@example.com', password: 'correct horse' });
    await t.call('POST', '/auth/forgot', { email: 'alex@example.com' });
    const code = (await t.codeFor('alex@example.com'))!;
    assert.equal(
      (await t.call('POST', '/auth/reset', { email: 'alex@example.com', code, password: 'new horse!' })).statusCode,
      200,
    );
    assert.equal(
      (await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'new horse!' })).statusCode,
      200,
    );
  } finally {
    await t.close();
  }
});

test("emails use the account's mood: the default until the phone sends one", async () => {
  const t = await fresh();
  try {
    const last = async () => {
      await new Promise((r) => setImmediate(r));
      return t.sent.at(-1)!;
    };
    const { accessToken } = await t.register();
    const first = t.sent.at(-1)!;
    assert.match(first.html!, new RegExp(tokens.moods[DEFAULT_MOOD]['--surface']));
    assert.equal((await t.call('PUT', '/account/mood', { mood: 'evergreen' })).statusCode, 401);
    assert.equal((await t.call('PUT', '/account/mood', { mood: 'neon' }, accessToken)).statusCode, 400);
    assert.equal((await t.call('PUT', '/account/mood', { mood: 'evergreen' }, accessToken)).statusCode, 204);
    await t.call('POST', '/auth/forgot', { email: 'alex@example.com' });
    const m = await last();
    assert.match(m.html!, new RegExp(tokens.moods.evergreen['--surface']));
    assert.match(m.html!, /color-scheme" content="dark"/);
    const code = /\b(\d{6})\b/.exec(m.text)![1];
    assert.ok(m.html!.includes('>' + code + '<'));
  } finally {
    await t.close();
  }
});

test('code emails: every mood draws, with the same words as the text part and never a dash', () => {
  for (const mood of MOODS)
    for (const purpose of ['verify', 'reset'] as const) {
      const m = codeMail(purpose, '123456', 15, mood);
      const words = m.html.replace(/<style>[\s\S]*?<\/style>|<[^>]+>/g, ' ').replace(/\s+/g, ' ');
      for (const s of m.text.replace(' 123456.', '').split(/\n+|(?<=\.) /))
        assert.ok(words.includes(s), mood + ' ' + purpose + ': ' + s);
      assert.ok(words.includes(' 123456 '));
      assert.doesNotMatch(m.text + words, /[\u2013\u2014]|--/);
    }
});

test("design tokens are the handoff's, unchanged", { skip: !fs.existsSync(HANDOFF_TOKENS) }, () => {
  assert.deepEqual(JSON.parse(fs.readFileSync(HANDOFF_TOKENS, 'utf8')), tokens);
});

test('account deletion: password again, then everything goes at once', async () => {
  const t = await fresh();
  try {
    const a = await t.register(),
      b = await t.register('sam@example.com');
    await t.call('PUT', '/blobs/pf', { version: 0, envelope: env('sealed') }, a.accessToken);
    await t.call('PUT', '/blobs/pf', { version: 0, envelope: env('sam') }, b.accessToken);
    const repo = createRepo(t.db, t.cfg.keys);

    assert.equal((await t.call('DELETE', '/account', { password: 'correct horse' })).statusCode, 401, 'signed in only');
    const wrong = await t.call('DELETE', '/account', { password: 'wrong horse!' }, a.accessToken);
    assert.equal(wrong.statusCode, 401);
    assert.deepEqual(wrong.json(), { error: 'invalid_credentials' });
    assert.ok(await repo.userByEmail('alex@example.com'), 'a wrong password deletes nothing');

    // The account, its sessions and its records go; other accounts are untouched.
    const del = await t.call('DELETE', '/account', { password: 'correct horse' }, a.accessToken);
    assert.equal(del.statusCode, 204);
    const left = async (sql: string) => (await t.db.query(sql)).rows.map((r) => r.n);
    assert.equal(await repo.userByEmail('alex@example.com'), null);
    assert.ok(await repo.userByEmail('sam@example.com'));
    assert.deepEqual(
      await left('SELECT count(*)::int AS n FROM blobs'),
      [1],
      'only the other account’s record is left',
    );
    assert.deepEqual(
      await left('SELECT count(*)::int AS n FROM sessions s JOIN users u ON u.id = s.user_id'),
      [1],
      'only the other account’s session is left',
    );
    assert.equal((await t.call('GET', '/blobs', undefined, a.accessToken)).statusCode, 401, 'its sessions end');
    assert.equal((await t.call('POST', '/auth/refresh', { refreshToken: a.refreshToken })).statusCode, 401);
    assert.equal(
      (await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'correct horse' })).statusCode,
      401,
    );
    assert.equal(
      (await t.call('GET', '/blobs', undefined, b.accessToken)).statusCode,
      200,
      'other accounts are untouched',
    );
  } finally {
    await t.close();
  }
});

test('register rejects short passwords, bad emails and extra fields', async () => {
  const t = await fresh();
  try {
    for (const body of [
      { email: 'a@b.co', password: 'short' },
      { email: 'not-an-email', password: 'long enough' },
      { email: 'a@b.co', password: 'long enough', admin: true },
      { email: 'a@b.co', password: 'x'.repeat(129) },
    ]) {
      assert.equal((await t.call('POST', '/auth/register', body)).statusCode, 400, JSON.stringify(body));
    }
  } finally {
    await t.close();
  }
});

test('blobs: signed-in only, versioned, opaque, and private to their owner', async () => {
  const t = await fresh();
  try {
    const a = (await t.register()).accessToken,
      b = (await t.register('sam@example.com')).accessToken;
    assert.equal((await t.call('GET', '/blobs')).statusCode, 401);
    assert.equal((await t.call('GET', '/blobs', undefined, 'made-up')).statusCode, 401);

    const first = await t.call('PUT', '/blobs/pf', { version: 0, envelope: env('sealed v1') }, a);
    assert.deepEqual(first.json(), { kind: 'pf', version: 1 });
    const stale = await t.call('PUT', '/blobs/pf', { version: 0, envelope: env('other device') }, a);
    assert.equal(stale.statusCode, 409);
    assert.deepEqual(stale.json(), { error: 'version_conflict', current: 1 });
    assert.deepEqual((await t.call('PUT', '/blobs/pf', { version: 1, envelope: env('sealed v2') }, a)).json(), {
      kind: 'pf',
      version: 2,
    });
    assert.equal((await t.call('PUT', '/blobs/pf', { version: 1, envelope: env('late') }, a)).statusCode, 409);

    const mine = (await t.call('GET', '/blobs', undefined, a)).json();
    assert.equal(mine.length, 1);
    assert.equal(Buffer.from(mine[0].envelope, 'base64').toString(), 'sealed v2', 'bytes come back exactly');
    assert.deepEqual((await t.call('GET', '/blobs', undefined, b)).json(), [], 'another user sees nothing');
    assert.deepEqual(
      (await t.call('PUT', '/blobs/pf', { version: 0, envelope: env('sam') }, b)).json(),
      { kind: 'pf', version: 1 },
      'versions are per user',
    );

    assert.equal(
      (await t.call('PUT', '/blobs/secrets', { version: 0, envelope: env('x') }, a)).statusCode,
      400,
      'unknown kind',
    );
    assert.equal(
      (await t.call('PUT', '/blobs/cfg', { version: 0, envelope: 'not base64!' }, a)).statusCode,
      400,
      'not base64',
    );
  } finally {
    await t.close();
  }
});

test('refresh rotates; reusing an old refresh token ends the session', async () => {
  const t = await fresh();
  try {
    const one = await t.register();
    const two = (await t.call('POST', '/auth/refresh', { refreshToken: one.refreshToken })).json();
    assert.ok(two.accessToken && two.accessToken !== one.accessToken);
    assert.equal(
      (await t.call('GET', '/blobs', undefined, one.accessToken)).statusCode,
      401,
      'old access token stops working',
    );
    assert.equal((await t.call('GET', '/blobs', undefined, two.accessToken)).statusCode, 200);

    // Someone replays the first refresh token after the leeway: refused, and the live session is revoked too.
    await t.db.query("UPDATE sessions SET rotated_at = rotated_at - interval '1 minute' WHERE rotated_at IS NOT NULL");
    assert.equal((await t.call('POST', '/auth/refresh', { refreshToken: one.refreshToken })).statusCode, 401);
    assert.equal((await t.call('GET', '/blobs', undefined, two.accessToken)).statusCode, 401);
    assert.equal((await t.call('POST', '/auth/refresh', { refreshToken: two.refreshToken })).statusCode, 401);
  } finally {
    await t.close();
  }
});

test('a refresh whose answer was lost can be retried for 30 seconds, without ending the session', async () => {
  const t = await fresh();
  try {
    const one = await t.register();
    const lost = (await t.call('POST', '/auth/refresh', { refreshToken: one.refreshToken })).json(); // the phone never got this
    const retry = await t.call('POST', '/auth/refresh', { refreshToken: one.refreshToken });
    assert.equal(retry.statusCode, 200, 'the same refresh token again, a moment later');
    const next = retry.json();
    assert.equal((await t.call('GET', '/blobs', undefined, next.accessToken)).statusCode, 200);
    assert.equal(
      (await t.call('GET', '/blobs', undefined, lost.accessToken)).statusCode,
      401,
      'the answer that was lost is retired, so one device never holds two live sessions',
    );
    const { devices } = (await t.call('GET', '/account/devices', undefined, next.accessToken)).json();
    assert.equal(devices.length, 1);
    // Later than that it is a replay, and ends the session.
    await t.db.query("UPDATE sessions SET rotated_at = rotated_at - interval '1 minute' WHERE rotated_at IS NOT NULL");
    assert.equal((await t.call('POST', '/auth/refresh', { refreshToken: one.refreshToken })).statusCode, 401);
    assert.equal((await t.call('GET', '/blobs', undefined, next.accessToken)).statusCode, 401);
  } finally {
    await t.close();
  }
});

test('logout ends the session; expired access tokens are refused', async () => {
  const t = await fresh();
  try {
    const s = await t.register();
    assert.equal((await t.call('POST', '/auth/logout', undefined, s.accessToken)).statusCode, 204);
    assert.equal((await t.call('GET', '/blobs', undefined, s.accessToken)).statusCode, 401);
    assert.equal((await t.call('POST', '/auth/refresh', { refreshToken: s.refreshToken })).statusCode, 401);
  } finally {
    await t.close();
  }
  const short = await fresh({ accessMs: 1 });
  try {
    const s = await short.register();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal((await short.call('GET', '/blobs', undefined, s.accessToken)).statusCode, 401);
    assert.equal(
      (await short.call('POST', '/auth/refresh', { refreshToken: s.refreshToken })).statusCode,
      200,
      'refresh still works',
    );
  } finally {
    await short.close();
  }
});

test('signed-in devices: named at sign-in, kept through refresh, one signed out from another', async () => {
  const t = await fresh();
  try {
    const login = async (device?: string) =>
      (await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'correct horse', device })).json();
    const first = await t.register(); // verify sends no name
    const ipad = await login('iPad Air'),
      phone = await login('iPhone 16 Pro');
    const ipad2 = (await t.call('POST', '/auth/refresh', { refreshToken: ipad.refreshToken })).json();
    const list = (await t.call('GET', '/account/devices', undefined, phone.accessToken)).json().devices;
    assert.deepEqual(
      list.map((d: { name: string; me: boolean }) => [d.name, d.me]),
      [
        ['iPad Air', false],
        ['iPhone 16 Pro', true],
        [null, false],
      ],
      'latest first; the refresh made the iPad latest and kept its name',
    );
    assert.ok(list.every((d: { lastUsed: string }) => !Number.isNaN(Date.parse(d.lastUsed))));

    const someone = (await t.register('sam@example.com')).accessToken;
    assert.equal((await t.call('DELETE', '/account/devices/' + list[0].id, undefined, someone)).statusCode, 404);
    assert.equal((await t.call('DELETE', '/account/devices/nope', undefined, phone.accessToken)).statusCode, 400);
    assert.equal(
      (await t.call('DELETE', '/account/devices/' + list[0].id, undefined, phone.accessToken)).statusCode,
      204,
    );
    assert.equal(
      (await t.call('GET', '/blobs', undefined, ipad2.accessToken)).statusCode,
      401,
      'its access stops at once',
    );
    assert.equal((await t.call('POST', '/auth/refresh', { refreshToken: ipad2.refreshToken })).statusCode, 401);
    assert.equal((await t.call('GET', '/blobs', undefined, first.accessToken)).statusCode, 200, 'the others stay');
    assert.equal((await t.call('GET', '/account/devices', undefined, phone.accessToken)).json().devices.length, 2);
    assert.equal(
      (
        await t.call('POST', '/auth/login', {
          email: 'alex@example.com',
          password: 'correct horse',
          device: 'x'.repeat(65),
        })
      ).statusCode,
      400,
    );
  } finally {
    await t.close();
  }
});

test('complaints: signed in only, saved with a reference, emailed to COMPLAINTS_TO, acknowledged within 30 days', async () => {
  const t = await fresh();
  try {
    const { accessToken } = await t.register();
    assert.equal((await t.call('POST', '/complaints', { text: 'x' })).statusCode, 401);
    assert.equal((await t.call('POST', '/complaints', { text: '   ' }, accessToken)).statusCode, 400);
    assert.equal((await t.call('POST', '/complaints', { text: 'x'.repeat(5001) }, accessToken)).statusCode, 400);
    const r = await t.call('POST', '/complaints', { text: '  You kept my old photo.  ' }, accessToken);
    assert.equal(r.statusCode, 201);
    const { ref, date, ack, text, replies } = r.json();
    assert.equal(text, 'You kept my old photo.');
    assert.deepEqual(replies, []);
    assert.match(ref, /^WM-[0-9A-F]{8}$/);
    assert.equal((Date.parse(ack) - Date.parse(date)) / 86_400_000, 30);
    const saved = (await t.db.query<{ ref: string; body: Buffer }>('SELECT ref, body FROM complaints')).rows;
    assert.deepEqual(
      saved.map((x) => [x.ref, x.body.includes('photo')]),
      [[ref, false]],
      'kept, sealed',
    );
    await new Promise((res) => setImmediate(res));
    const m = t.sent.findLast((x) => x.to === 'complaints@example.com')!;
    assert.equal(m.subject, 'Complaint ' + ref);
    assert.ok(m.text.includes('alex@example.com') && m.text.includes('You kept my old photo.') && !m.html);

    // Each person sees their own, newest first.
    await t.call('POST', '/complaints', { text: 'Second one.' }, accessToken);
    const mine = (await t.call('GET', '/complaints', undefined, accessToken)).json().complaints;
    assert.deepEqual(
      mine.map((c: { text: string }) => c.text),
      ['Second one.', 'You kept my old photo.'],
    );
    assert.deepEqual(mine[1], { ref, text: 'You kept my old photo.', date, ack, replies: [] });
    const sam = (await t.register('sam@example.com')).accessToken;
    assert.deepEqual((await t.call('GET', '/complaints', undefined, sam)).json().complaints, []);
    assert.equal((await t.call('GET', '/complaints')).statusCode, 401);
  } finally {
    await t.close();
  }
});

// The central admin panel's calls (src/admin.ts), signed exactly as ../admin/server/src/lib/signing.ts does.
const ADMIN_SECRET = crypto.randomBytes(32);
function adminCall(
  t: Awaited<ReturnType<typeof fresh>>,
  method: 'GET' | 'POST',
  url: string,
  body?: object,
  over: { secret?: Buffer; age?: number; id?: string } = {},
) {
  const payload = body === undefined ? '' : JSON.stringify(body);
  const id = over.id ?? crypto.randomUUID(),
    ts = String(Math.floor(Date.now() / 1000) - (over.age ?? 0));
  const mac = crypto
    .createHmac('sha256', over.secret ?? ADMIN_SECRET)
    .update(`${id}.${ts}.${method} ${url}.${payload}`)
    .digest('base64');
  return t.app.inject({
    method,
    url,
    payload: payload || undefined,
    headers: {
      'vivos-id': id,
      'vivos-timestamp': ts,
      'vivos-signature': 'v1,' + mac,
      ...(payload && { 'content-type': 'application/json' }),
    },
  });
}

test('admin: without ADMIN_SIGNING_SECRET the support routes do not exist', async () => {
  const t = await fresh();
  try {
    assert.equal((await adminCall(t, 'GET', '/admin/v1/support/tickets?status=open')).statusCode, 404);
  } finally {
    await t.close();
  }
});

test('admin: only fresh, correctly signed, never repeated requests get through', async () => {
  const t = await fresh({ adminSecret: ADMIN_SECRET });
  try {
    const url = '/admin/v1/support/tickets?status=open';
    assert.equal((await t.app.inject({ method: 'GET', url })).statusCode, 401, 'unsigned');
    assert.equal(
      (await adminCall(t, 'GET', url, undefined, { secret: crypto.randomBytes(32) })).statusCode,
      401,
      'wrong secret',
    );
    assert.equal((await adminCall(t, 'GET', url, undefined, { age: 301 })).statusCode, 401, 'too old');
    assert.equal((await adminCall(t, 'GET', url, undefined, { age: -301 })).statusCode, 401, 'from the future');
    assert.equal((await adminCall(t, 'GET', url, undefined, { id: 'once' })).statusCode, 200);
    assert.equal((await adminCall(t, 'GET', url, undefined, { id: 'once' })).statusCode, 401, 'replayed');
    // The signature covers the path and body: one signed for another request is refused.
    const signed = await adminCall(t, 'GET', url);
    assert.equal(signed.statusCode, 200);
    const id = crypto.randomUUID(),
      ts = String(Math.floor(Date.now() / 1000));
    const mac = crypto.createHmac('sha256', ADMIN_SECRET).update(`${id}.${ts}.GET ${url}.`).digest('base64');
    const moved = await t.app.inject({
      method: 'GET',
      url: '/admin/v1/support/tickets?status=closed',
      headers: { 'vivos-id': id, 'vivos-timestamp': ts, 'vivos-signature': 'v1,' + mac },
    });
    assert.equal(moved.statusCode, 401, 'signed for another path');
  } finally {
    await t.close();
  }
});

test('admin: complaints as tickets; a reply is sealed, shown on the phone and emailed; closing stops replies', async () => {
  const t = await fresh({ adminSecret: ADMIN_SECRET });
  try {
    const { accessToken } = await t.register();
    await t.call('PUT', '/account/mood', { mood: 'evergreen' }, accessToken);
    const { ref } = (await t.call('POST', '/complaints', { text: 'You kept my old address.' }, accessToken)).json();

    let list = (await adminCall(t, 'GET', '/admin/v1/support/tickets?status=open')).json().tickets;
    assert.equal(list.length, 1);
    assert.equal(list[0].ref, ref);
    assert.equal(list[0].status, 'open');
    assert.equal(list[0].replies, 0);
    assert.equal((Date.parse(list[0].dueBy) - Date.parse(list[0].receivedAt)) / 86_400_000, 30);
    assert.ok(!JSON.stringify(list).includes('address'), 'the list carries no words');

    const one = (await adminCall(t, 'GET', `/admin/v1/support/tickets/${ref}`)).json();
    assert.equal(one.text, 'You kept my old address.');
    assert.equal(one.email, 'alex@example.com');
    assert.deepEqual(one.replies, []);
    assert.equal((await adminCall(t, 'GET', '/admin/v1/support/tickets/WM-00000000')).statusCode, 404);

    assert.equal(
      (await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/replies`, { text: '  ', staffId: 's1' }))
        .statusCode,
      400,
    );
    assert.equal(
      (await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/replies`, { text: 'Hi' })).statusCode,
      400,
    );
    const r = await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/replies`, {
      text: ' Fixed it, sorry. ',
      staffId: 's1',
    });
    assert.equal(r.statusCode, 201);
    assert.equal(r.json().text, 'Fixed it, sorry.');
    assert.equal(r.json().staffId, 's1');
    assert.equal(
      (await adminCall(t, 'POST', '/admin/v1/support/tickets/WM-00000000/replies', { text: 'x', staffId: 's1' }))
        .statusCode,
      404,
    );

    const sealed = (await t.db.query<{ body: Buffer }>('SELECT body FROM complaint_replies')).rows;
    assert.equal(sealed.length, 1);
    assert.ok(!sealed[0].body.includes('Fixed'), 'reply sealed at rest');

    await new Promise((res) => setImmediate(res));
    const m = t.sent.findLast((x) => x.to === 'alex@example.com')!;
    assert.equal(m.subject, `A reply to your complaint ${ref}`);
    assert.ok(!m.text.includes('Fixed') && !m.html!.includes('Fixed'), 'the reply stays in the app');
    assert.ok(m.html!.includes(tokens.moods.evergreen['--bg']), "in the person's mood");

    const mine = (await t.call('GET', '/complaints', undefined, accessToken)).json().complaints;
    assert.deepEqual(
      mine[0].replies.map((x: { text: string }) => x.text),
      ['Fixed it, sorry.'],
    );
    assert.equal((await adminCall(t, 'GET', `/admin/v1/support/tickets/${ref}`)).json().replies[0].staffId, 's1');

    assert.equal(
      (await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/close`, {})).statusCode,
      400,
      'who closed it',
    );
    assert.equal(
      (await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/close`, { staffId: 's1' })).statusCode,
      204,
    );
    assert.equal(
      (await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/close`, { staffId: 's1' })).statusCode,
      204,
      'again: no change',
    );
    assert.equal(
      (await adminCall(t, 'POST', '/admin/v1/support/tickets/WM-00000000/close', { staffId: 's1' })).statusCode,
      404,
    );
    assert.equal(
      (await adminCall(t, 'POST', `/admin/v1/support/tickets/${ref}/replies`, { text: 'More', staffId: 's1' }))
        .statusCode,
      409,
    );
    assert.deepEqual((await adminCall(t, 'GET', '/admin/v1/support/tickets?status=open')).json().tickets, []);
    list = (await adminCall(t, 'GET', '/admin/v1/support/tickets?status=closed')).json().tickets;
    assert.deepEqual([list[0].ref, list[0].status, list[0].replies], [ref, 'closed', 1]);
  } finally {
    await t.close();
  }
});

const COPY = {
  name: 'Alex',
  day: '2 December 2026',
  sections: [
    {
      title: 'You',
      blocks: [
        {
          head: 'About you',
          rows: [
            { l: 'Name', v: 'Alex Morgan' },
            { l: 'Born', v: '1980', sub: '46' },
          ],
        },
      ],
    },
  ],
};

test('support access: the phone turns it on with a readable copy for 24 hours, sealed, and off again', async () => {
  const t = await fresh();
  try {
    const { accessToken } = await t.register();
    assert.equal((await t.call('PUT', '/account/support-access', { copy: COPY })).statusCode, 401);
    assert.deepEqual((await t.call('GET', '/account/support-access', undefined, accessToken)).json(), { until: null });
    assert.equal(
      (await t.call('PUT', '/account/support-access', { copy: { ...COPY, extra: 1 } }, accessToken)).statusCode,
      400,
    );
    assert.equal(
      (await t.call('PUT', '/account/support-access', { copy: { ...COPY, name: 'x'.repeat(201) } }, accessToken))
        .statusCode,
      400,
    );
    const on = await t.call('PUT', '/account/support-access', { copy: COPY }, accessToken);
    assert.equal(on.statusCode, 200);
    const hours = (Date.parse(on.json().until) - Date.now()) / 3_600_000;
    assert.ok(hours > 23.9 && hours <= 24, 'the server sets 24 hours');
    assert.equal(
      (await t.call('GET', '/account/support-access', undefined, accessToken)).json().until,
      on.json().until,
    );
    const stored = (await t.db.query<{ copy: Buffer }>('SELECT copy FROM support_access')).rows;
    assert.ok(stored.length === 1 && !stored[0].copy.includes('Morgan'), 'sealed at rest');
    assert.equal((await t.call('DELETE', '/account/support-access', undefined, accessToken)).statusCode, 204);
    assert.deepEqual((await t.call('GET', '/account/support-access', undefined, accessToken)).json(), { until: null });
    assert.equal((await t.db.query('SELECT 1 FROM support_access')).rowCount, 0, 'the copy is deleted');
  } finally {
    await t.close();
  }
});

test('support access: staff see the copy only while it is on, by email, and every view is kept', async () => {
  const t = await fresh({ adminSecret: ADMIN_SECRET });
  try {
    const { accessToken } = await t.register();
    await t.register('sam@example.com');
    const look = (email: string, staffId = 's1') =>
      adminCall(t, 'POST', '/admin/v1/support/access', { email, staffId });
    const off = await look('alex@example.com');
    assert.equal(off.statusCode, 404);
    assert.equal((await look('nobody@example.com')).body, off.body, 'no account looks the same as access off');
    assert.equal(
      (await adminCall(t, 'POST', '/admin/v1/support/access', { email: 'alex@example.com' })).statusCode,
      400,
    );

    await t.call('PUT', '/account/support-access', { copy: COPY }, accessToken);
    const seen = await look('  Alex@Example.com ');
    assert.equal(seen.statusCode, 200);
    assert.equal(seen.json().email, 'alex@example.com');
    assert.deepEqual(seen.json().copy, COPY);
    assert.equal((await look('sam@example.com')).statusCode, 404, "someone else's access is their own");
    const views = (await t.db.query<{ staff_id: string }>('SELECT staff_id FROM support_views')).rows;
    assert.deepEqual(
      views.map((v) => v.staff_id),
      ['s1'],
    );

    // Past its 24 hours: refused at once, and the hourly purge deletes it.
    await t.db.query("UPDATE support_access SET until = now() - interval '1 second'");
    assert.equal((await look('alex@example.com')).statusCode, 404);
    const repo = createRepo(t.db, t.cfg.keys);
    assert.equal(await repo.purgeSupportAccess(), 1);
    assert.equal((await t.db.query('SELECT 1 FROM support_access')).rowCount, 0);
  } finally {
    await t.close();
  }
});

test('admin account help: find by email, sign devices out, resend the code, schedule and cancel deletion', async () => {
  const t = await fresh({ adminSecret: ADMIN_SECRET });
  try {
    const act = (path: string, body: object = { staffId: 's1' }) => adminCall(t, 'POST', path, body);
    const phone = await t.register();
    const laptop = (
      await t.call('POST', '/auth/login', { email: 'alex@example.com', password: 'correct horse' })
    ).json();
    assert.equal(
      (await act('/admin/v1/accounts/lookup', { email: 'nobody@example.com', staffId: 's1' })).statusCode,
      404,
    );
    assert.equal(
      (await act('/admin/v1/accounts/lookup', { email: 'alex@example.com' })).statusCode,
      400,
      'who is asking',
    );
    const a = (await act('/admin/v1/accounts/lookup', { email: ' ALEX@example.com ', staffId: 's1' })).json();
    assert.equal(a.email, 'alex@example.com');
    assert.equal(a.verified, true);
    assert.equal(a.deleteAt, null);
    assert.equal(a.devices.length, 2);
    // The household (phase 15 I5): none before the first sync (looking never makes one), then its members and invitation.
    assert.equal(a.household, null);
    assert.equal((await t.db.query('SELECT count(*)::int AS n FROM households')).rows[0].n, 0, 'lookup made none');
    await t.call(
      'POST',
      '/household/invite',
      { email: 'Sam@example.com', name: 'Alex', shares: ['cash'] },
      phone.accessToken,
    );
    const h = (await act('/admin/v1/accounts/lookup', { email: 'alex@example.com', staffId: 's1' })).json().household;
    assert.deepEqual(h.members, [{ accountId: a.id, email: 'alex@example.com', role: 'owner', shares: [] }]);
    assert.deepEqual([h.invite.to, h.invite.shares], ['sam@example.com', ['cash']]);

    // One device signed out: its token stops working, the other keeps going.
    const devices = (await t.call('GET', '/account/devices', undefined, phone.accessToken)).json().devices;
    const laptopId = devices.find((d: { me: boolean }) => !d.me).id;
    assert.equal((await act(`/admin/v1/accounts/${a.id}/devices/${laptopId}/sign-out`)).statusCode, 204);
    assert.equal((await t.call('GET', '/account/devices', undefined, laptop.accessToken)).statusCode, 401);
    assert.equal((await t.call('GET', '/account/devices', undefined, phone.accessToken)).statusCode, 200);
    assert.equal((await act(`/admin/v1/accounts/${a.id}/devices/${laptopId}/sign-out`)).statusCode, 404, 'already out');
    assert.equal((await act(`/admin/v1/accounts/${a.id}/sign-out-all`)).statusCode, 204);
    assert.equal((await t.call('GET', '/account/devices', undefined, phone.accessToken)).statusCode, 401);

    // A verified account needs no code; a new one gets a fresh code in its own mood.
    assert.equal((await act(`/admin/v1/accounts/${a.id}/verification-code`)).statusCode, 409);
    await t.call('POST', '/auth/register', { email: 'sam@example.com', password: 'correct horse' });
    const sam = (await act('/admin/v1/accounts/lookup', { email: 'sam@example.com', staffId: 's1' })).json();
    assert.equal(sam.verified, false);
    const first = await t.codeFor('sam@example.com');
    assert.equal((await act(`/admin/v1/accounts/${sam.id}/verification-code`)).statusCode, 204);
    const second = await t.codeFor('sam@example.com');
    assert.ok(second && second !== first, 'a new code was emailed');
    assert.equal((await t.call('POST', '/auth/verify', { email: 'sam@example.com', code: second })).statusCode, 200);

    // Deletion on request: 30 days, the same as the person's own, and it can be stopped.
    const del = (await act(`/admin/v1/accounts/${a.id}/delete`)).json();
    assert.equal(Math.round((Date.parse(del.deleteAt) - Date.now()) / 86_400_000), DELETE_DAYS);
    assert.equal(
      (await act('/admin/v1/accounts/lookup', { email: 'alex@example.com', staffId: 's1' })).json().deleteAt,
      del.deleteAt,
    );
    assert.equal((await act(`/admin/v1/accounts/${a.id}/keep`)).statusCode, 204);
    assert.equal(
      (await act('/admin/v1/accounts/lookup', { email: 'alex@example.com', staffId: 's1' })).json().deleteAt,
      null,
    );
    assert.equal((await act('/admin/v1/accounts/not-a-uuid/keep')).statusCode, 404);
    assert.equal((await act(`/admin/v1/accounts/${crypto.randomUUID()}/keep`)).statusCode, 404);
  } finally {
    await t.close();
  }
});

test('membership: free until one day for everyone, then paid or read-only; off until that day is set', () => {
  const free = new Date('2026-04-10T12:00:00Z'),
    at = (iso: string) => new Date(iso);
  assert.deepEqual(membershipOf(at('2030-01-01T00:00:00Z'), null, null), {
    status: 'off',
    freeUntil: null,
    paidUntil: null,
    canAdd: true,
  });
  assert.equal(membershipOf(at('2026-03-01T00:00:00Z'), free, null).status, 'trial');
  assert.equal(membershipOf(at('2026-04-05T00:00:00Z'), free, null).status, 'ending', 'the last 7 days');
  const ended = membershipOf(at('2026-04-11T00:00:00Z'), free, null);
  assert.deepEqual([ended.status, ended.canAdd], ['ended', false]);
  const paid = { until: at('2026-05-10T12:00:00Z'), willRenew: true, store: 'app_store', product: 'wm_monthly' };
  assert.equal(membershipOf(at('2026-04-20T00:00:00Z'), free, paid).status, 'member');
  assert.equal(membershipOf(at('2026-04-20T00:00:00Z'), free, { ...paid, willRenew: false }).status, 'cancelled');
  assert.equal(
    membershipOf(at('2026-05-11T00:00:00Z'), free, { ...paid, willRenew: false }).canAdd,
    false,
    'paid time over',
  );
});

test('membership terms: off says so to anyone, so the phone shows nothing about it', async () => {
  const t = await fresh({ freeUntil: null });
  try {
    assert.deepEqual((await t.call('GET', '/membership/terms')).json(), { freeUntil: null });
  } finally {
    await t.close();
  }
});

test('membership: the server asks RevenueCat itself, after a purchase or a signed webhook', async () => {
  const asked: string[] = [];
  let entitlement: object | null = null;
  const fakeRevenueCat = (async (url: string, init: RequestInit) => {
    asked.push(url);
    assert.equal((init.headers as Record<string, string>).authorization, 'Bearer sk_test');
    const sub = { expires_date: '2099-01-01T00:00:00Z', unsubscribe_detected_at: null, store: 'app_store' };
    return new Response(
      JSON.stringify({
        subscriber: { entitlements: entitlement ? { member: entitlement } : {}, subscriptions: { wm_monthly: sub } },
      }),
    );
  }) as typeof fetch;
  const freeUntil = new Date(Date.now() + 90 * 86_400_000);
  const t = await fresh(
    { freeUntil, revenueCat: { secretKey: 'sk_test', webhookAuth: 'hook-secret' } },
    fakeRevenueCat,
  );
  try {
    const { accessToken } = await t.register();
    let m = (await t.call('GET', '/account/membership', undefined, accessToken)).json();
    assert.equal(m.status, 'trial');
    assert.equal(m.canAdd, true);
    assert.match(m.appUserId, /^[0-9a-f-]{36}$/);

    // The terms, before sign-in: on, and free until that day.
    assert.deepEqual((await t.call('GET', '/membership/terms')).json(), { freeUntil: freeUntil.toISOString() });

    // The free period is over, for everyone at once: read-only.
    freeUntil.setTime(Date.now() - 1000);
    m = (await t.call('GET', '/account/membership', undefined, accessToken)).json();
    assert.deepEqual([m.status, m.canAdd], ['ended', false]);

    // A purchase on the phone: the phone asks for a check, the server asks RevenueCat.
    entitlement = { expires_date: '2099-01-01T00:00:00Z', product_identifier: 'wm_monthly' };
    m = (await t.call('POST', '/account/membership/refresh', undefined, accessToken)).json();
    assert.deepEqual([m.status, m.canAdd], ['member', true]);
    assert.ok(asked.at(-1)!.endsWith('/v1/subscribers/' + m.appUserId));

    // The webhook: refused without its header value; with it, the named person is checked again.
    const hook = (auth: string, event: object) =>
      t.app.inject({
        method: 'POST',
        url: '/webhooks/revenuecat',
        headers: { authorization: auth },
        payload: { event },
      });
    entitlement = null;
    assert.equal((await hook('wrong', { app_user_id: m.appUserId })).statusCode, 401);
    assert.equal(
      (await t.call('GET', '/account/membership', undefined, accessToken)).json().status,
      'member',
      'unchanged',
    );
    assert.equal((await hook('hook-secret', { type: 'EXPIRATION', app_user_id: m.appUserId })).statusCode, 200);
    assert.equal((await t.call('GET', '/account/membership', undefined, accessToken)).json().status, 'ended');
    const before = asked.length;
    assert.equal((await hook('hook-secret', { app_user_id: '$RCAnonymousID:abc' })).statusCode, 200);
    assert.equal(asked.length, before, 'anonymous ids are not looked up');
  } finally {
    await t.close();
  }
});

test('login is rate limited', async () => {
  const t = await fresh();
  try {
    const codes = [];
    for (let i = 0; i < 11; i++)
      codes.push(
        // A new email each time: this is the per-address limit, not the per-email one.
        (await t.call('POST', '/auth/login', { email: `x${i}@example.com`, password: 'guess number ' + i })).statusCode,
      );
    assert.deepEqual(codes.slice(0, 10), Array(10).fill(401));
    assert.equal(codes[10], 429);
  } finally {
    await t.close();
  }
});

test('health', async () => {
  const t = await fresh();
  try {
    assert.deepEqual((await t.call('GET', '/health')).json(), { ok: true });
  } finally {
    await t.close();
  }
});

test('behind nginx, each visitor has their own sign-in limit (the proxy on this server says who they are)', async () => {
  const t = await fresh();
  try {
    let n = 0; // a new email each time: this is the per-address limit, not the per-email one
    const login = (ip: string) =>
      t.app.inject({
        method: 'POST',
        url: '/auth/login',
        payload: { email: `nobody${++n}@example.com`, password: 'wrong password' },
        headers: { 'x-forwarded-for': ip },
        remoteAddress: '127.0.0.1',
      });
    for (let i = 0; i < 10; i++) await login('203.0.113.1');
    assert.equal((await login('203.0.113.1')).statusCode, 429, 'one visitor hits the limit');
    assert.notEqual((await login('203.0.113.2')).statusCode, 429, 'another visitor still can sign in');
    // Only the local proxy is believed: a forwarded address from anywhere else is ignored.
    const far = (ip: string) =>
      t.app.inject({
        method: 'POST',
        url: '/auth/login',
        payload: { email: `nobody${++n}@example.com`, password: 'wrong password' },
        headers: { 'x-forwarded-for': ip },
        remoteAddress: '198.51.100.7',
      });
    for (let i = 0; i < 10; i++) await far('203.0.113.' + (10 + i));
    assert.equal((await far('203.0.113.99')).statusCode, 429, 'a made-up forwarded address doesn’t dodge the limit');
  } finally {
    await t.close();
  }
});

test('a complaint’s day is the UK day: half past midnight in British Summer Time is that day, not the UTC one', async () => {
  const { ukDay } = await import('../src/complaints.ts');
  assert.equal(ukDay(new Date('2026-07-01T23:30:00Z')), '2026-07-02');
  assert.equal(ukDay(new Date('2026-12-02T23:30:00Z')), '2026-12-02', 'in winter the UK day is the UTC day');
});

test('sign-in: 5 wrong passwords for one email, from any addresses, and it waits 15 minutes; the same with no account', async () => {
  const t = await fresh();
  try {
    await t.register();
    let n = 0;
    // Each try from its own address, so only the count per email can stop them (the per-address limit never does).
    const login = (email: string, password: string) =>
      t.app.inject({
        method: 'POST',
        url: '/auth/login',
        payload: { email, password },
        headers: { 'x-forwarded-for': `198.51.100.${++n}` },
      });
    for (let i = 0; i < 5; i++) assert.equal((await login('alex@example.com', 'wrong guess')).statusCode, 401);
    const right = await login('alex@example.com', 'correct horse');
    assert.equal(right.statusCode, 429, 'the right password waits too, so the wait gives nothing away');
    assert.deepEqual(right.json(), { error: 'too_many_tries' });
    for (let i = 0; i < 5; i++) assert.equal((await login('nobody@example.com', 'wrong guess')).statusCode, 401);
    assert.equal(
      (await login('nobody@example.com', 'wrong guess')).statusCode,
      429,
      'an email with no account waits the same',
    );
    await t.call('POST', '/auth/register', { email: 'sam@example.com', password: 'correct horse' });
    assert.notEqual((await login('sam@example.com', 'correct horse')).statusCode, 429, 'other emails are not held up');
    // The 15 minutes pass: the right password signs in and the count starts again.
    await t.db.query("UPDATE sign_in_tries SET since = since - interval '16 minutes'");
    assert.equal((await login('alex@example.com', 'correct horse')).statusCode, 200);
    assert.deepEqual(
      (
        await t.db.query(
          "SELECT count(*)::int AS n FROM sign_in_tries WHERE tries >= 5 AND since > now() - interval '15 minutes'",
        )
      ).rows,
      [{ n: 0 }],
    );
  } finally {
    await t.close();
  }
});
