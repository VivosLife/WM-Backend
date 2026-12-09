// Every read and write of the database goes through this file: no other file runs SQL (test/repo.test.ts checks).
// That makes it the one place to add encryption at rest, the server-side twin of the phone's vault (mobile/src/store/vault.ts).
//
// The at-rest lock: lock() seals every sensitive value on its way into the database with its account's data key (src/crypto.ts),
// unlock() opens it on the way out; each names its place (the aad), so a value moved between accounts or columns won't open.
// Sealed: the email (found by its HMAC, email_hash), device names, complaints, household records and photos. Not sealed: what
// the server must compare or schedule by (ids, hashes of tokens and codes, dates, the mood).
import crypto from 'node:crypto';
import type { Db } from './db.ts';
import { emailHash, newDataKey, open, seal, unwrapDataKey, type Keys } from './crypto.ts';

/** How long a refresh token that was just used may be used again (the phone never got the answer: signal lost, app closed). */
const RETRY_SECONDS = 30;
export type NewSession = { accessHash: Buffer; accessExpires: Date; refreshHash: Buffer; refreshExpires: Date };
/** A signed-in device: one session family. lastUsed is its latest refresh (or sign-in). */
export type Device = { id: string; name: string | null; lastUsed: Date; me: boolean };
export type CodePurpose = 'reset' | 'verify';
export type Blob = { kind: string; version: number; envelope: Buffer; updatedAt: Date };

export function createRepo(db: Db, keys: Keys) {
  // ponytail: unwraps the account's key on every call (one query and a microsecond of AES); cache per request if it shows.
  async function keyOf(userId: string): Promise<Buffer> {
    const { rows } = await db.query<{ data_key: Buffer }>('SELECT data_key FROM users WHERE id = $1', [userId]);
    if (!rows[0]?.data_key) throw new Error('No data key for this account');
    return unwrapDataKey(keys, rows[0].data_key, userId);
  }
  const lock = async (userId: string, place: string, b: Buffer) => seal(await keyOf(userId), b, place + ':' + userId);
  const unlock = async (userId: string, place: string, b: Buffer) => open(await keyOf(userId), b, place + ':' + userId);
  const lockText = (userId: string, place: string, s: string) => lock(userId, place, Buffer.from(s, 'utf8'));
  const unlockText = async (userId: string, place: string, b: Buffer) =>
    (await unlock(userId, place, b)).toString('utf8');
  /** Runs fn in one transaction. */
  async function tx<T>(fn: (q: Db['query']) => Promise<T>): Promise<T> {
    const c = await db.connect();
    try {
      await c.query('BEGIN');
      const out = await fn(c.query.bind(c) as Db['query']);
      await c.query('COMMIT');
      return out;
    } catch (e) {
      await c.query('ROLLBACK');
      throw e;
    } finally {
      c.release();
    }
  }
  // device is already locked (a refresh copies it from the row it replaces).
  const insertSession = (q: Db['query'], userId: string, family: string, s: NewSession, device: Buffer | null) =>
    q(
      'INSERT INTO sessions (user_id, family, access_hash, access_expires, refresh_hash, refresh_expires, device) VALUES ($1, $2, $3, $4, $5, $6, $7)',
      [userId, family, s.accessHash, s.accessExpires, s.refreshHash, s.refreshExpires, device],
    );

  return {
    health: () => db.query('SELECT 1'),

    // ---- Accounts
    /** The new user's id, or null if the email already has an account. */
    async createUser(email: string, passwordHash: string): Promise<string | null> {
      // The id is made here so the email can be sealed for it in the same insert.
      const id = crypto.randomUUID(),
        k = newDataKey(keys, id);
      const { rows } = await db.query<{ id: string }>(
        `INSERT INTO users (id, email, email_hash, data_key, password_hash) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (email_hash) DO NOTHING RETURNING id`,
        [id, seal(k.key, Buffer.from(email, 'utf8'), 'email:' + id), emailHash(keys, email), k.wrapped, passwordHash],
      );
      return rows[0]?.id ?? null;
    },
    async userByEmail(
      email: string,
    ): Promise<{ id: string; passwordHash: string; verified: boolean; mood: string | null } | null> {
      const { rows } = await db.query<{ id: string; password_hash: string; verified: boolean; mood: string | null }>(
        'SELECT id, password_hash, verified_at IS NOT NULL AS verified, mood FROM users WHERE email_hash = $1',
        [emailHash(keys, email)],
      );
      const r = rows[0];
      return r ? { id: r.id, passwordHash: r.password_hash, verified: r.verified, mood: r.mood } : null;
    },
    /** The colour mood the person chose in the app, which their emails use. */
    setMood: (userId: string, mood: string) => db.query('UPDATE users SET mood = $2 WHERE id = $1', [userId, mood]),
    async emailOf(userId: string): Promise<string | null> {
      const { rows } = await db.query<{ email: Buffer }>('SELECT email FROM users WHERE id = $1', [userId]);
      return rows[0] ? unlockText(userId, 'email', rows[0].email) : null;
    },
    async passwordHashOf(userId: string): Promise<string | null> {
      const { rows } = await db.query<{ password_hash: string }>('SELECT password_hash FROM users WHERE id = $1', [
        userId,
      ]);
      return rows[0]?.password_hash ?? null;
    },
    /** The email is confirmed: the account can sign in. Its verify code is spent. */
    verifyEmail: (userId: string) =>
      tx(async (q) => {
        await q('UPDATE users SET verified_at = coalesce(verified_at, now()) WHERE id = $1', [userId]);
        await q("DELETE FROM codes WHERE user_id = $1 AND purpose = 'verify'", [userId]);
      }),
    /** When the account is due to be deleted, or null. */
    async deleteAt(userId: string): Promise<Date | null> {
      const { rows } = await db.query<{ delete_at: Date | null }>('SELECT delete_at FROM users WHERE id = $1', [
        userId,
      ]);
      return rows[0]?.delete_at ?? null;
    },
    /** Schedules deletion `days` from now, or cancels it (null). Asking again keeps the first date. The date, or null. */
    async scheduleDelete(userId: string, days: number | null): Promise<Date | null> {
      const { rows } = await db.query<{ delete_at: Date | null }>(
        days === null
          ? 'UPDATE users SET delete_at = NULL WHERE id = $1 RETURNING delete_at'
          : 'UPDATE users SET delete_at = coalesce(delete_at, now() + make_interval(days => $2)) WHERE id = $1 RETURNING delete_at',
        days === null ? [userId] : [userId, days],
      );
      return rows[0]?.delete_at ?? null;
    },
    /** Deletes one account now, with everything that cascades from it. */
    async deleteUser(userId: string) {
      await db.query('DELETE FROM users WHERE id = $1', [userId]);
    },
    /** Deletes every account whose date has come: sessions, codes and household records go with it (ON DELETE CASCADE).
     *  The ids deleted, so their photos can go too. */
    async purgeDeleted(): Promise<string[]> {
      const { rows } = await db.query<{ id: string }>('DELETE FROM users WHERE delete_at <= now() RETURNING id');
      return rows.map((r) => r.id);
    },

    // ---- Sessions
    createSession: async (userId: string, family: string, s: NewSession, device: string | null) =>
      insertSession(
        db.query.bind(db) as Db['query'],
        userId,
        family,
        s,
        device === null ? null : await lockText(userId, 'device', device),
      ),
    async sessionUser(accessHash: Buffer): Promise<string | null> {
      const { rows } = await db.query<{ user_id: string }>(
        'SELECT user_id FROM sessions WHERE access_hash = $1 AND access_expires > now() AND rotated_at IS NULL AND revoked_at IS NULL',
        [accessHash],
      );
      return rows[0]?.user_id ?? null;
    },
    /** Swaps a refresh token for `next`. A rotated token presented again after RETRY_SECONDS was copied: its whole session
     *  family is revoked. Within them it is a retry of an answer that was lost on the way, and gets a new pair. */
    rotateSession: (refreshHash: Buffer, next: NewSession) =>
      tx(async (q) => {
        const { rows } = await q<{
          id: string;
          user_id: string;
          family: string;
          device: Buffer | null;
          rotated: boolean;
          recent: boolean;
          live: boolean;
        }>(
          `SELECT id, user_id, family, device, rotated_at IS NOT NULL AS rotated,
                  rotated_at > now() - interval '${RETRY_SECONDS} seconds' AS recent,
                  revoked_at IS NULL AND refresh_expires > now() AS live
           FROM sessions WHERE refresh_hash = $1 FOR UPDATE`,
          [refreshHash],
        );
        const s = rows[0];
        if (!s) return false;
        if (s.rotated && !s.recent) {
          await q('UPDATE sessions SET revoked_at = now() WHERE family = $1 AND revoked_at IS NULL', [s.family]);
          return false;
        }
        if (!s.live) return false;
        // Inside the retry window a rotated token is the phone asking again because the answer never reached it: give a new
        // pair, and retire the one that was lost so the device still has a single live session.
        if (s.rotated)
          await q(
            'UPDATE sessions SET rotated_at = now() WHERE family = $1 AND rotated_at IS NULL AND revoked_at IS NULL',
            [s.family],
          );
        else await q('UPDATE sessions SET rotated_at = now() WHERE id = $1', [s.id]);
        await insertSession(q, s.user_id, s.family, next, s.device);
        return true;
      }),
    endSessionOf: (accessHash: Buffer) =>
      db.query(
        'UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL AND family = (SELECT family FROM sessions WHERE access_hash = $1)',
        [accessHash],
      ),

    /** The user's signed-in devices, latest first; me is the one holding accessHash. Each live family has one current row. */
    async devicesOf(userId: string, accessHash: Buffer): Promise<Device[]> {
      const { rows } = await db.query<{ family: string; device: Buffer | null; created_at: Date; me: boolean }>(
        `SELECT family, device, created_at, access_hash = $2 AS me FROM sessions
         WHERE user_id = $1 AND rotated_at IS NULL AND revoked_at IS NULL AND refresh_expires > now()
         ORDER BY created_at DESC`,
        [userId, accessHash],
      );
      return Promise.all(
        rows.map(async (r) => ({
          id: r.family,
          name: r.device === null ? null : await unlockText(userId, 'device', r.device),
          lastUsed: r.created_at,
          me: r.me,
        })),
      );
    },
    /** Signs out every one of the user's devices (account help). */
    endAllFamilies: (userId: string) =>
      db.query('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]),
    /** Signs out one of the user's devices. false if it isn't theirs or is already signed out. */
    async endFamily(userId: string, family: string): Promise<boolean> {
      const r = await db.query(
        'UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND family = $2 AND revoked_at IS NULL',
        [userId, family],
      );
      return (r.rowCount ?? 0) > 0;
    },

    // ---- Complaints
    /** Saves a complaint under its reference: when it was received. */
    async addComplaint(userId: string, ref: string, body: string): Promise<Date> {
      const { rows } = await db.query<{ created_at: Date }>(
        'INSERT INTO complaints (user_id, ref, body) VALUES ($1, $2, $3) RETURNING created_at',
        [userId, ref, await lockText(userId, 'complaint', body)],
      );
      return rows[0].created_at;
    },
    /** The user's complaints, newest first, each with the team's replies, oldest first. */
    async complaintsOf(
      userId: string,
    ): Promise<{ ref: string; body: string; at: Date; replies: { at: Date; body: string }[] }[]> {
      const { rows } = await db.query<{ id: string; ref: string; body: Buffer; created_at: Date }>(
        'SELECT id, ref, body, created_at FROM complaints WHERE user_id = $1 ORDER BY created_at DESC',
        [userId],
      );
      const replies = (
        await db.query<{ complaint_id: string; body: Buffer; created_at: Date }>(
          `SELECT r.complaint_id, r.body, r.created_at FROM complaint_replies r JOIN complaints c ON c.id = r.complaint_id
           WHERE c.user_id = $1 ORDER BY r.created_at`,
          [userId],
        )
      ).rows;
      return Promise.all(
        rows.map(async (r) => ({
          ref: r.ref,
          body: await unlockText(userId, 'complaint', r.body),
          at: r.created_at,
          replies: await Promise.all(
            replies
              .filter((x) => x.complaint_id === r.id)
              .map(async (x) => ({ at: x.created_at, body: await unlockText(userId, 'complaint-reply', x.body) })),
          ),
        })),
      );
    },

    // ---- Complaints, for the central admin panel (src/admin.ts). Every account's, so only signed admin requests reach these.
    /** Open (or closed) complaints, newest first: no words, only what a list shows. */
    async complaintList(closed: boolean): Promise<{ ref: string; at: Date; closedAt: Date | null; replies: number }[]> {
      const { rows } = await db.query<{ ref: string; created_at: Date; closed_at: Date | null; replies: number }>(
        `SELECT c.ref, c.created_at, c.closed_at, count(r.id)::int AS replies
         FROM complaints c LEFT JOIN complaint_replies r ON r.complaint_id = c.id
         WHERE (c.closed_at IS NOT NULL) = $1 GROUP BY c.id ORDER BY c.created_at DESC LIMIT 1000`,
        [closed],
      );
      return rows.map((r) => ({ ref: r.ref, at: r.created_at, closedAt: r.closed_at, replies: r.replies }));
    },
    /** One complaint by its reference, opened, with its replies and whose it is; null if there's none. */
    async complaintByRef(ref: string): Promise<{
      userId: string;
      ref: string;
      body: string;
      at: Date;
      closedAt: Date | null;
      replies: { at: Date; body: string; staffId: string }[];
    } | null> {
      const { rows } = await db.query<{
        id: string;
        user_id: string;
        body: Buffer;
        created_at: Date;
        closed_at: Date | null;
      }>('SELECT id, user_id, body, created_at, closed_at FROM complaints WHERE ref = $1', [ref]);
      const c = rows[0];
      if (!c) return null;
      const replies = (
        await db.query<{ body: Buffer; staff_id: string; created_at: Date }>(
          'SELECT body, staff_id, created_at FROM complaint_replies WHERE complaint_id = $1 ORDER BY created_at',
          [c.id],
        )
      ).rows;
      return {
        userId: c.user_id,
        ref,
        body: await unlockText(c.user_id, 'complaint', c.body),
        at: c.created_at,
        closedAt: c.closed_at,
        replies: await Promise.all(
          replies.map(async (r) => ({
            at: r.created_at,
            body: await unlockText(c.user_id, 'complaint-reply', r.body),
            staffId: r.staff_id,
          })),
        ),
      };
    },
    /** Adds the team's reply to an open complaint: when it was saved and whose complaint it is, or why not. */
    async addComplaintReply(
      ref: string,
      body: string,
      staffId: string,
    ): Promise<{ at: Date; userId: string } | 'missing' | 'closed'> {
      return tx(async (q) => {
        // FOR UPDATE: a close at the same moment waits, so a reply never lands on a closed complaint.
        const { rows } = await q<{ id: string; user_id: string; closed_at: Date | null }>(
          'SELECT id, user_id, closed_at FROM complaints WHERE ref = $1 FOR UPDATE',
          [ref],
        );
        const c = rows[0];
        if (!c) return 'missing';
        if (c.closed_at) return 'closed';
        const saved = await q<{ created_at: Date }>(
          'INSERT INTO complaint_replies (complaint_id, body, staff_id) VALUES ($1, $2, $3) RETURNING created_at',
          [c.id, await lockText(c.user_id, 'complaint-reply', body), staffId],
        );
        return { at: saved.rows[0].created_at, userId: c.user_id };
      });
    },
    /** Closes a complaint; closing a closed one changes nothing. False if there's no such complaint. */
    async closeComplaint(ref: string): Promise<boolean> {
      const { rows } = await db.query(
        'UPDATE complaints SET closed_at = coalesce(closed_at, now()) WHERE ref = $1 RETURNING ref',
        [ref],
      );
      return rows.length > 0;
    },
    /** True the first time a signed admin request's id is seen; ids older than 10 minutes are forgotten (a signature
     *  lasts 5). */
    async firstAdminRequest(id: string): Promise<boolean> {
      await db.query("DELETE FROM admin_requests WHERE seen_at < now() - interval '10 minutes'");
      const { rows } = await db.query(
        'INSERT INTO admin_requests (id) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id',
        [id],
      );
      return rows.length > 0;
    },
    // ---- Support access: a readable copy of the plan the person chose to show support, for 24 hours.
    /** Keeps the copy (JSON) sealed and starts or restarts the 24 hours: when access ends. */
    async startSupportAccess(userId: string, copy: string): Promise<Date> {
      const { rows } = await db.query<{ until: Date }>(
        `INSERT INTO support_access (user_id, copy, until) VALUES ($1, $2, now() + interval '24 hours')
         ON CONFLICT (user_id) DO UPDATE SET copy = $2, until = now() + interval '24 hours' RETURNING until`,
        [userId, await lockText(userId, 'support-copy', copy)],
      );
      return rows[0].until;
    },
    endSupportAccess: (userId: string) => db.query('DELETE FROM support_access WHERE user_id = $1', [userId]),
    /** When the person's support access ends, or null when it's off. */
    async supportUntil(userId: string): Promise<Date | null> {
      const { rows } = await db.query<{ until: Date }>(
        'SELECT until FROM support_access WHERE user_id = $1 AND until > now()',
        [userId],
      );
      return rows[0]?.until ?? null;
    },
    /** For support (src/admin.ts): the copy of the account with this email while its access is on, the view kept with who
     *  looked; null when there's no such account or its access is off (support can't tell which). */
    async supportCopyFor(email: string, staffId: string): Promise<{ until: Date; copy: string } | null> {
      const { rows } = await db.query<{ id: string; copy: Buffer; until: Date }>(
        `SELECT u.id, a.copy, a.until FROM users u JOIN support_access a ON a.user_id = u.id
         WHERE u.email_hash = $1 AND a.until > now()`,
        [emailHash(keys, email)],
      );
      const r = rows[0];
      if (!r) return null;
      await db.query('INSERT INTO support_views (user_id, staff_id) VALUES ($1, $2)', [r.id, staffId]);
      return { until: r.until, copy: await unlockText(r.id, 'support-copy', r.copy) };
    },
    /** Copies whose 24 hours are over are deleted (reads already ignore them): the count. */
    async purgeSupportAccess(): Promise<number> {
      return (await db.query('DELETE FROM support_access WHERE until <= now()')).rowCount ?? 0;
    },

    /** An account as account help shows it (src/admin.ts), or null. */
    async accountOf(userId: string): Promise<{
      email: string;
      mood: string | null;
      createdAt: Date;
      verified: boolean;
      deleteAt: Date | null;
    } | null> {
      const { rows } = await db.query<{
        email: Buffer;
        mood: string | null;
        created_at: Date;
        verified: boolean;
        delete_at: Date | null;
      }>('SELECT email, mood, created_at, verified_at IS NOT NULL AS verified, delete_at FROM users WHERE id = $1', [
        userId,
      ]);
      const r = rows[0];
      return r
        ? {
            email: await unlockText(userId, 'email', r.email),
            mood: r.mood,
            createdAt: r.created_at,
            verified: r.verified,
            deleteAt: r.delete_at,
          }
        : null;
    },
    // ---- Membership: paid state as RevenueCat last reported it (src/membership.ts).
    async paidOf(
      userId: string,
    ): Promise<{ until: Date | null; willRenew: boolean; store: string | null; product: string | null } | null> {
      const { rows } = await db.query<{
        paid_until: Date | null;
        will_renew: boolean;
        store: string | null;
        product: string | null;
      }>('SELECT paid_until, will_renew, store, product FROM memberships WHERE user_id = $1', [userId]);
      const r = rows[0];
      return r ? { until: r.paid_until, willRenew: r.will_renew, store: r.store, product: r.product } : null;
    },
    setPaid: (
      userId: string,
      p: { until: Date | null; willRenew: boolean; store: string | null; product: string | null },
    ) =>
      db.query(
        `INSERT INTO memberships (user_id, paid_until, will_renew, store, product) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (user_id) DO UPDATE SET paid_until = $2, will_renew = $3, store = $4, product = $5, checked_at = now()`,
        [userId, p.until, p.willRenew, p.store, p.product],
      ),
    /** Where and how to email an account: its address and mood. */
    async contactOf(userId: string): Promise<{ email: string; mood: string | null } | null> {
      const { rows } = await db.query<{ email: Buffer; mood: string | null }>(
        'SELECT email, mood FROM users WHERE id = $1',
        [userId],
      );
      return rows[0] ? { email: await unlockText(userId, 'email', rows[0].email), mood: rows[0].mood } : null;
    },

    // ---- Emailed codes (reset a password, verify an email)
    putCode: (userId: string, purpose: CodePurpose, codeHash: Buffer, expires: Date) =>
      db.query(
        `INSERT INTO codes (user_id, purpose, code_hash, expires_at) VALUES ($1, $2, $3, $4)
                ON CONFLICT (user_id, purpose) DO UPDATE SET code_hash = $3, expires_at = $4, attempts = 0`,
        [userId, purpose, codeHash, expires],
      ),
    /** Checks a code; a wrong one uses up a try. The user's id when the code is right and still live, else null. */
    async useCode(email: string, purpose: CodePurpose, codeHash: Buffer): Promise<string | null> {
      const { rows } = await db.query<{ user_id: string; ok: boolean; live: boolean }>(
        `SELECT c.user_id, c.code_hash = $3 AS ok, c.expires_at > now() AND c.attempts < 5 AS live
           FROM codes c JOIN users u ON u.id = c.user_id WHERE u.email_hash = $1 AND c.purpose = $2`,
        [emailHash(keys, email), purpose, codeHash],
      );
      const r = rows[0];
      if (r && r.live && !r.ok)
        await db.query('UPDATE codes SET attempts = attempts + 1 WHERE user_id = $1 AND purpose = $2', [
          r.user_id,
          purpose,
        ]);
      return r && r.live && r.ok ? r.user_id : null;
    },
    /** New password, codes spent, every session ended: all or nothing. The code came by email, so the email counts as verified. */
    resetPassword: (userId: string, passwordHash: string) =>
      tx(async (q) => {
        await q('UPDATE users SET password_hash = $2, verified_at = coalesce(verified_at, now()) WHERE id = $1', [
          userId,
          passwordHash,
        ]);
        await q('DELETE FROM codes WHERE user_id = $1', [userId]);
        await q('UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]);
      }),

    // ---- Household records (sealed on the phone)
    async blobs(userId: string): Promise<Blob[]> {
      const { rows } = await db.query<{ kind: string; version: number; envelope: Buffer; updated_at: Date }>(
        'SELECT kind, version, envelope, updated_at FROM blobs WHERE user_id = $1 ORDER BY kind',
        [userId],
      );
      return Promise.all(
        rows.map(async (r) => ({
          kind: r.kind,
          version: r.version,
          envelope: await unlock(userId, 'blob ' + r.kind, r.envelope),
          updatedAt: r.updated_at,
        })),
      );
    },
    /** Saves over exactly `version` (0 for the first save). The new version, or the current one as a conflict. */
    async putBlob(
      userId: string,
      kind: string,
      version: number,
      envelope: Buffer,
    ): Promise<{ version: number } | { conflict: number }> {
      const sealed = await lock(userId, 'blob ' + kind, envelope);
      const { rowCount } =
        version === 0
          ? await db.query(
              'INSERT INTO blobs (user_id, kind, version, envelope) VALUES ($1, $2, 1, $3) ON CONFLICT DO NOTHING',
              [userId, kind, sealed],
            )
          : await db.query(
              'UPDATE blobs SET version = $4, envelope = $3, updated_at = now() WHERE user_id = $1 AND kind = $2 AND version = $5',
              [userId, kind, sealed, version + 1, version],
            );
      if (rowCount) return { version: version + 1 };
      const cur = await db.query<{ version: number }>('SELECT version FROM blobs WHERE user_id = $1 AND kind = $2', [
        userId,
        kind,
      ]);
      return { conflict: cur.rows[0]?.version ?? 0 };
    },

    // ---- Photos (kept in R2 by src/photos.ts, sealed here with the account's key)
    sealPhoto: (userId: string, id: string, jpeg: Buffer) => lock(userId, 'photo ' + id, jpeg),
    openPhoto: (userId: string, id: string, b: Buffer) => unlock(userId, 'photo ' + id, b),
  };
}
export type Repo = ReturnType<typeof createRepo>;
