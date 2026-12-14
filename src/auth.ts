// Accounts and sessions. Passwords: argon2id. Tokens: 32 random bytes, sent once, stored only as SHA-256.
// Access lasts minutes; refresh rotates, and reusing an old one revokes the session. A new account signs in only after the
// 6-digit code sent to its email is entered; password reset uses the same kind of code. Deleting an account from the
// phone removes it at once with its photos (App Review 5.1.1(v)); one scheduled by the support team (src/admin.ts) works
// as before until its date, can be kept, and purgeDeleted (run by the server) removes it after.
// Errors never say whether an email has an account.
import { createHash, randomBytes, randomInt, randomUUID } from 'node:crypto';
import { hash, verify } from '@node-rs/argon2';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { Config } from './config.ts';
import type { CodePurpose, NewSession, Repo } from './repo.ts';
import { codeMail, MOODS, type Mailer } from './mail.ts';
import { userPrefix, type PhotoStore } from './photos.ts';

const sha256 = (t: string) => createHash('sha256').update(t).digest();
const token = () => randomBytes(32).toString('base64url');

/** One address, one account: trimmed and lower-cased (the users table enforces the same). */
export const normEmail = (email: string) => email.trim().toLowerCase();
const INVALID = { error: 'invalid_credentials' };
/** Five wrong passwords for one email in 15 minutes and sign-in waits out the 15 minutes, right password or not, from any
 *  address; counted for any email, so the wait never tells whether an account has it (developer, 14 Dec 2026). */
export const SIGN_IN_TRIES = 5,
  SIGN_IN_REST_MINUTES = 15;

// Verifying against this when the email is unknown keeps login equally slow either way, so timing doesn't reveal accounts.
const DUMMY = await hash('no account has this password');

/** Days between the support team scheduling a deletion (asked for by email) and the deletion, which the person can stop. */
export const DELETE_DAYS = 30;

export type Tokens = { accessToken: string; refreshToken: string; accessExpiresAt: string };

/** A fresh token pair: the tokens for the phone, their hashes for the database. */
function pair(cfg: Config) {
  const a = token(),
    r = token(),
    now = Date.now();
  const row: NewSession = {
    accessHash: sha256(a),
    accessExpires: new Date(now + cfg.accessMs),
    refreshHash: sha256(r),
    refreshExpires: new Date(now + cfg.refreshMs),
  };
  const tokens: Tokens = { accessToken: a, refreshToken: r, accessExpiresAt: row.accessExpires.toISOString() };
  return { row, tokens };
}
/** device: the name the phone gives itself, shown in Signed-in devices. */
async function issue(repo: Repo, cfg: Config, userId: string, device?: string): Promise<Tokens> {
  const p = pair(cfg);
  await repo.createSession(userId, randomUUID(), p.row, device || null);
  return p.tokens;
}
const bearer = (req: FastifyRequest) => /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1];

/** The signed-in user for a request's Bearer token, or null. */
export async function userOf(repo: Repo, req: FastifyRequest): Promise<string | null> {
  const t = bearer(req);
  return t ? repo.sessionUser(sha256(t)) : null;
}

const device = { type: 'string', maxLength: 64 } as const;
// NCSC: length over complexity rules. The upper bound keeps hashing cheap for an attacker's huge inputs.
const credentials = {
  type: 'object',
  required: ['email', 'password'],
  additionalProperties: false,
  properties: {
    email: { type: 'string', format: 'email', maxLength: 254 },
    password: { type: 'string', minLength: 8, maxLength: 128 },
    device,
  },
} as const;
const refreshBody = {
  type: 'object',
  required: ['refreshToken'],
  additionalProperties: false,
  properties: { refreshToken: { type: 'string', maxLength: 64 } },
} as const;
type Creds = { email: string; password: string; device?: string };
const email = { type: 'string', format: 'email', maxLength: 254 } as const,
  password = credentials.properties.password;
const emailBody = { type: 'object', required: ['email'], additionalProperties: false, properties: { email } } as const;
const code = { type: 'string', pattern: '^[0-9]{6}$' } as const;
const resetBody = {
  type: 'object',
  required: ['email', 'code', 'password'],
  additionalProperties: false,
  properties: { email, code, password, device },
} as const;
const verifyBody = {
  type: 'object',
  required: ['email', 'code'],
  additionalProperties: false,
  properties: { email, code, device },
} as const;
const moodBody = {
  type: 'object',
  required: ['mood'],
  additionalProperties: false,
  properties: { mood: { type: 'string', enum: MOODS } },
} as const;
const deleteBody = {
  type: 'object',
  required: ['password'],
  additionalProperties: false,
  properties: { password },
} as const;

/** A fresh 6-digit code for the purpose, emailed after the reply (so its timing reveals nothing). A new one replaces the
 *  last. The email is in the account's mood (null: the default). Also used by the admin panel's account help (src/admin.ts). */
export const codeSender =
  (repo: Repo, cfg: Config, mail: Mailer) =>
  async (req: FastifyRequest, userId: string, to: string, purpose: CodePurpose, mood: string | null) => {
    const code = String(randomInt(0, 1_000_000)).padStart(6, '0'),
      minutes = Math.round(cfg.resetMs / 60_000);
    await repo.putCode(userId, purpose, sha256(code), new Date(Date.now() + cfg.resetMs));
    mail({ to, ...codeMail(purpose, code, minutes, mood) }).catch((e: Error) =>
      req.log.error({ err: e.message }, purpose + ' email failed'),
    );
  };

export function authRoutes(app: FastifyInstance, repo: Repo, cfg: Config, mail: Mailer, photos: PhotoStore) {
  // Tight limits on the routes a password guesser would use.
  const limited = { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } };
  const sendCode = codeSender(repo, cfg, mail);

  app.post<{ Body: Creds }>('/auth/register', { ...limited, schema: { body: credentials } }, async (req, reply) => {
    const id = await repo.createUser(normEmail(req.body.email), await hash(req.body.password));
    // A taken email gets the same answer as bad credentials, never "already registered".
    if (!id) return reply.code(400).send(INVALID);
    // No tokens yet: the account signs in once the emailed code is entered (/auth/verify).
    await sendCode(req, id, normEmail(req.body.email), 'verify', null);
    return reply.code(201).send({ verify: true });
  });

  app.post<{ Body: { email: string; code: string; device?: string } }>(
    '/auth/verify',
    { ...limited, schema: { body: verifyBody } },
    async (req, reply) => {
      const userId = await repo.useCode(normEmail(req.body.email), 'verify', sha256(req.body.code));
      if (!userId) return reply.code(400).send({ error: 'invalid_code' });
      await repo.verifyEmail(userId);
      return issue(repo, cfg, userId, req.body.device);
    },
  );

  // A new verify code. Always 202, so the answer never reveals an account or whether it is verified.
  app.post<{ Body: { email: string } }>(
    '/auth/verify/resend',
    { ...limited, schema: { body: emailBody } },
    async (req, reply) => {
      const email = normEmail(req.body.email),
        u = await repo.userByEmail(email);
      if (u && !u.verified) await sendCode(req, u.id, email, 'verify', u.mood);
      return reply.code(202).send();
    },
  );

  app.post<{ Body: Creds }>('/auth/login', { ...limited, schema: { body: credentials } }, async (req, reply) => {
    const email = normEmail(req.body.email);
    if (await repo.signInResting(email, SIGN_IN_TRIES, SIGN_IN_REST_MINUTES))
      return reply.code(429).send({ error: 'too_many_tries' });
    const u = await repo.userByEmail(email);
    const ok = await verify(u?.passwordHash ?? DUMMY, req.body.password);
    if (!u || !ok) {
      await repo.signInFailed(email, SIGN_IN_REST_MINUTES);
      return reply.code(401).send(INVALID);
    }
    await repo.signInCleared(email);
    // Only someone with the right password learns this; the app then asks for the emailed code.
    if (!u.verified) return reply.code(403).send({ error: 'email_unverified' });
    return issue(repo, cfg, u.id, req.body.device);
  });

  app.post<{ Body: { refreshToken: string } }>(
    '/auth/refresh',
    { ...limited, schema: { body: refreshBody } },
    async (req, reply) => {
      const p = pair(cfg);
      if (!(await repo.rotateSession(sha256(req.body.refreshToken), p.row)))
        return reply.code(401).send({ error: 'session_ended' });
      return p.tokens;
    },
  );

  app.post('/auth/logout', async (req, reply) => {
    const t = bearer(req);
    if (t) await repo.endSessionOf(sha256(t));
    return reply.code(204).send();
  });

  // Always 202, sent or not, and the email goes out after the reply, so neither the answer nor its timing reveals an account.
  app.post<{ Body: { email: string } }>(
    '/auth/forgot',
    { ...limited, schema: { body: emailBody } },
    async (req, reply) => {
      const email = normEmail(req.body.email),
        u = await repo.userByEmail(email);
      if (u) await sendCode(req, u.id, email, 'reset', u.mood);
      return reply.code(202).send();
    },
  );

  // The code works once, for RESET_CODE_MINUTES, and 5 wrong tries end it. A new password signs out every device.
  app.post<{ Body: { email: string; code: string; password: string; device?: string } }>(
    '/auth/reset',
    { ...limited, schema: { body: resetBody } },
    async (req, reply) => {
      const userId = await repo.useCode(normEmail(req.body.email), 'reset', sha256(req.body.code));
      if (!userId) return reply.code(400).send({ error: 'invalid_code' });
      await repo.resetPassword(userId, await hash(req.body.password));
      await repo.signInCleared(normEmail(req.body.email));
      return issue(repo, cfg, userId, req.body.device);
    },
  );

  // The account: when the support team has scheduled its deletion (null when it isn't). The app shows Keep my account while it is.
  app.get('/account', async (req, reply) => {
    const userId = await userOf(repo, req);
    if (!userId) return reply.code(401).send({ error: 'signed_out' });
    return { deleteAt: (await repo.deleteAt(userId))?.toISOString() ?? null };
  });

  // Deletes the account at once, after the password is entered again: sessions, codes and records cascade from its row.
  // Photos first, so a failure there leaves the account whole for the phone to try again.
  app.delete<{ Body: { password: string } }>(
    '/account',
    { ...limited, schema: { body: deleteBody } },
    async (req, reply) => {
      const userId = await userOf(repo, req);
      if (!userId) return reply.code(401).send({ error: 'signed_out' });
      const h = await repo.passwordHashOf(userId);
      if (!h || !(await verify(h, req.body.password))) return reply.code(401).send(INVALID);
      await photos.deleteAll(userPrefix(userId));
      await repo.deleteUser(userId);
      return reply.code(204).send();
    },
  );

  // The colour mood chosen in the app, so emails match it. The phone sends it when it changes.
  app.put<{ Body: { mood: string } }>('/account/mood', { schema: { body: moodBody } }, async (req, reply) => {
    const userId = await userOf(repo, req);
    if (!userId) return reply.code(401).send({ error: 'signed_out' });
    await repo.setMood(userId, req.body.mood);
    return reply.code(204).send();
  });

  // Signed-in devices: each sign-in that hasn't ended, latest first; me marks the one asking.
  app.get('/account/devices', async (req, reply) => {
    const userId = await userOf(repo, req);
    if (!userId) return reply.code(401).send({ error: 'signed_out' });
    const devices = await repo.devicesOf(userId, sha256(bearer(req)!));
    return { devices: devices.map((d) => ({ ...d, lastUsed: d.lastUsed.toISOString() })) };
  });

  // Signs out one device: its tokens stop working at once, and the phone forgets its household the next time it connects.
  app.delete<{ Params: { id: string } }>(
    '/account/devices/:id',
    { schema: { params: { type: 'object', properties: { id: { type: 'string', format: 'uuid' } } } } },
    async (req, reply) => {
      const userId = await userOf(repo, req);
      if (!userId) return reply.code(401).send({ error: 'signed_out' });
      if (!(await repo.endFamily(userId, req.params.id))) return reply.code(404).send({ error: 'not_found' });
      return reply.code(204).send();
    },
  );

  // Keep my account: cancels a scheduled deletion.
  app.post('/account/keep', async (req, reply) => {
    const userId = await userOf(repo, req);
    if (!userId) return reply.code(401).send({ error: 'signed_out' });
    await repo.scheduleDelete(userId, null);
    return reply.code(204).send();
  });
}
