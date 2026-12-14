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
export type Role = 'owner' | 'member';
/** What a member shares with the other: the invite sheet's four choices. */
export const SHARES = ['cash', 'cover', 'people', 'docs'] as const;
export type Share = (typeof SHARES)[number];
export type Member = { id: string; role: Role; shares: Share[] };
export type Household = { id: string; member: string; role: Role; members: Member[] };
/** The invitation a household has waiting, as its owner sees it. */
export type Invite = { to: string; from: string; shares: Share[]; expiresAt: Date; at: Date };
export type JoinResult = 'joined' | 'in_household' | 'has_member' | 'gone';
export type Rec = { part: string; version: number; envelope: Buffer; updatedAt: Date };

export function createRepo(db: Db, keys: Keys) {
  // ponytail: unwraps the account's key on every call (one query and a microsecond of AES); cache per request if it shows.
  async function keyOf(userId: string): Promise<Buffer> {
    const { rows } = await db.query<{ data_key: Buffer }>('SELECT data_key FROM users WHERE id = $1', [userId]);
    if (!rows[0]?.data_key) throw new Error('No data key for this account');
    return unwrapDataKey(keys, rows[0].data_key, userId);
  }
  /** A household's own data key (households.data_key), wrapped by the master key as an account's is. q: inside a transaction. */
  async function householdKey(householdId: string, q: Db['query'] = db.query.bind(db) as Db['query']): Promise<Buffer> {
    const { rows } = (await q('SELECT data_key FROM households WHERE id = $1', [householdId])) as {
      rows: { data_key: Buffer }[];
    };
    if (!rows[0]) throw new Error('No such household');
    return unwrapDataKey(keys, rows[0].data_key, 'household ' + householdId);
  }
  const recPlace = (householdId: string, part: string) => 'record ' + part + ':' + householdId;
  /** A new household with its own key, owned by userId: its id. */
  async function newHousehold(q: Db['query'], userId: string) {
    const id = crypto.randomUUID(),
      { wrapped } = newDataKey(keys, 'household ' + id);
    await q('INSERT INTO households (id, owner_id, data_key) VALUES ($1, $2, $3)', [id, userId, wrapped]);
    return id;
  }
  /** Copies a record to another household or part, sealed again for its new place; a record already there goes up a
   *  version, so every phone takes the new copy. Nothing to copy, nothing done. */
  async function copyRecord(q: Db['query'], from: [string, string], to: [string, string]) {
    const { rows } = (await q('SELECT envelope FROM records WHERE household_id = $1 AND part = $2', from)) as {
      rows: { envelope: Buffer }[];
    };
    if (!rows[0]) return;
    const plain = open(await householdKey(from[0], q), rows[0].envelope, recPlace(...from));
    await q(
      `INSERT INTO records (household_id, part, version, envelope) VALUES ($1, $2, 1, $3)
       ON CONFLICT (household_id, part) DO UPDATE SET version = records.version + 1, envelope = excluded.envelope, updated_at = now()`,
      [to[0], to[1], seal(await householdKey(to[0], q), plain, recPlace(...to))],
    );
  }
  /** A member leaves (or is removed): their details stay in the household as the owner's entries about the partner, and
   *  they start a household of one with their own records and the same member id. */
  async function leaveIn(q: Db['query'], m: { id: string; user_id: string; household_id: string }) {
    const own = ['me:' + m.id, 'self:' + m.id];
    await copyRecord(q, [m.household_id, 'self:' + m.id], [m.household_id, 'self:partner']);
    const fresh = await newHousehold(q, m.user_id);
    for (const p of own) await copyRecord(q, [m.household_id, p], [fresh, p]);
    await q('DELETE FROM records WHERE household_id = $1 AND part = ANY($2)', [m.household_id, own]);
    await q("UPDATE members SET household_id = $2, role = 'owner', shares = '{}' WHERE id = $1", [m.id, fresh]);
    await q("UPDATE members SET shares = '{}' WHERE household_id = $1", [m.household_id]);
  }
  /** The account's member row when it is a member (not the owner) of a household. */
  const memberRow = async (q: Db['query'], userId: string) =>
    (
      (await q("SELECT id, user_id, household_id FROM members WHERE user_id = $1 AND role = 'member'", [userId])) as {
        rows: { id: string; user_id: string; household_id: string }[];
      }
    ).rows[0];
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
    /** Deletes one account now, with everything that cascades from it. A member leaves their household first; an owner's
     *  household goes with them (ownership is handed over first, if at all). */
    async deleteUser(userId: string) {
      await tx(async (q) => {
        const m = await memberRow(q, userId);
        if (m) await leaveIn(q, m);
        await q('DELETE FROM users WHERE id = $1', [userId]);
      });
    },
    /** Deletes every account whose date has come, as deleteUser does: sessions, codes and household records go with it
     *  (ON DELETE CASCADE). The ids deleted, so their photos can go too. */
    async purgeDeleted(): Promise<string[]> {
      const { rows } = await db.query<{ id: string }>('SELECT id FROM users WHERE delete_at <= now()');
      for (const r of rows) await this.deleteUser(r.id);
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

    // ---- Sign-in tries (src/auth.ts): wrong passwords per email, whether or not an account has it.
    /** Whether this email has had max wrong passwords in the last minutes, so sign-in waits. */
    async signInResting(email: string, max: number, minutes: number): Promise<boolean> {
      const { rowCount } = await db.query(
        'SELECT 1 FROM sign_in_tries WHERE email_hash = $1 AND tries >= $2 AND since > now() - make_interval(mins => $3)',
        [emailHash(keys, email), max, minutes],
      );
      return !!rowCount;
    },
    /** One more wrong password; the count starts again once its minutes are over. */
    async signInFailed(email: string, minutes: number) {
      await db.query(
        `INSERT INTO sign_in_tries (email_hash, tries) VALUES ($1, 1)
         ON CONFLICT (email_hash) DO UPDATE SET
           tries = CASE WHEN sign_in_tries.since > now() - make_interval(mins => $2) THEN sign_in_tries.tries + 1 ELSE 1 END,
           since = CASE WHEN sign_in_tries.since > now() - make_interval(mins => $2) THEN sign_in_tries.since ELSE now() END`,
        [emailHash(keys, email), minutes],
      );
    },
    /** The right password, or a new one: the count is gone. */
    async signInCleared(email: string) {
      await db.query('DELETE FROM sign_in_tries WHERE email_hash = $1', [emailHash(keys, email)]);
    },
    /** Counts whose minutes are over are deleted. */
    async purgeSignInTries(minutes: number) {
      await db.query('DELETE FROM sign_in_tries WHERE since <= now() - make_interval(mins => $1)', [minutes]);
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

    // ---- Households (src/households.ts): records by part, sealed with the household's key
    /** The account's household, made as a household of one the first time: its id, this account's member id and role, and
     *  every member. */
    async householdOf(userId: string): Promise<Household> {
      const find = () =>
        db.query<{ household_id: string; id: string; role: Role; shares: Share[]; me: boolean }>(
          'SELECT m.household_id, m.id, m.role, m.shares, m.user_id = $1 AS me FROM members m WHERE m.household_id = (SELECT household_id FROM members WHERE user_id = $1) ORDER BY m.joined_at',
          [userId],
        );
      let { rows } = await find();
      if (!rows.length) {
        // Two first calls at once: one makes it, the other's insert fails on the one owner each and finds it.
        await tx(async (q) => {
          const id = await newHousehold(q, userId);
          await q("INSERT INTO members (household_id, user_id, role) VALUES ($1, $2, 'owner')", [id, userId]);
        }).catch((e: { code?: string }) => {
          if (e.code !== '23505') throw e;
        });
        ({ rows } = await find());
      }
      const me = rows.find((r) => r.me)!;
      return {
        id: me.household_id,
        member: me.id,
        role: me.role,
        members: rows.map((r) => ({ id: r.id, role: r.role, shares: r.shares })),
      };
    },
    /** The account's household as support sees it (admin account help), without making one: each member's account, role
     *  and what they share. null for an account that never synced. */
    async householdFor(userId: string): Promise<{ id: string; members: (Member & { userId: string })[] } | null> {
      const { rows } = await db.query<{
        household_id: string;
        id: string;
        user_id: string;
        role: Role;
        shares: Share[];
      }>(
        'SELECT household_id, id, user_id, role, shares FROM members WHERE household_id = (SELECT household_id FROM members WHERE user_id = $1) ORDER BY joined_at',
        [userId],
      );
      if (!rows.length) return null;
      return {
        id: rows[0].household_id,
        members: rows.map((r) => ({ id: r.id, userId: r.user_id, role: r.role, shares: r.shares })),
      };
    },
    /** The household's records the reader may see (may), opened. A record it may not see is never opened. */
    async records(householdId: string, may: (part: string) => boolean): Promise<Rec[]> {
      const { rows } = await db.query<{ part: string; version: number; envelope: Buffer; updated_at: Date }>(
        'SELECT part, version, envelope, updated_at FROM records WHERE household_id = $1 ORDER BY part',
        [householdId],
      );
      const key = await householdKey(householdId);
      return rows
        .filter((r) => may(r.part))
        .map((r) => ({
          part: r.part,
          version: r.version,
          envelope: open(key, r.envelope, 'record ' + r.part + ':' + householdId),
          updatedAt: r.updated_at,
        }));
    },
    /** Saves over exactly `version` (0 for the first save). The new version, or the current one as a conflict. */
    async putRecord(
      householdId: string,
      part: string,
      version: number,
      envelope: Buffer,
    ): Promise<{ version: number } | { conflict: number }> {
      const sealed = seal(await householdKey(householdId), envelope, 'record ' + part + ':' + householdId);
      const { rowCount } =
        version === 0
          ? await db.query(
              'INSERT INTO records (household_id, part, version, envelope) VALUES ($1, $2, 1, $3) ON CONFLICT DO NOTHING',
              [householdId, part, sealed],
            )
          : await db.query(
              'UPDATE records SET version = $4, envelope = $3, updated_at = now() WHERE household_id = $1 AND part = $2 AND version = $5',
              [householdId, part, sealed, version + 1, version],
            );
      if (rowCount) return { version: version + 1 };
      const cur = await db.query<{ version: number }>(
        'SELECT version FROM records WHERE household_id = $1 AND part = $2',
        [householdId, part],
      );
      return { conflict: cur.rows[0]?.version ?? 0 };
    },

    // ---- Invites (src/households.ts): the address and the inviter's name sealed with the household key
    /** Replaces the household's invitation. 'self' when the address is the owner's own. */
    async putInvite(
      householdId: string,
      ownerId: string,
      email: string,
      from: string,
      shares: Share[],
      codeHash: Buffer,
      expiresAt: Date,
    ): Promise<'ok' | 'self'> {
      const hash = emailHash(keys, email),
        { rows } = await db.query<{ email_hash: Buffer }>('SELECT email_hash FROM users WHERE id = $1', [ownerId]);
      if (rows[0]?.email_hash.equals(hash)) return 'self';
      const key = await householdKey(householdId);
      await db.query(
        `INSERT INTO invites (household_id, email, email_hash, from_name, shares, code_hash, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (household_id) DO UPDATE SET email = $2, email_hash = $3, from_name = $4, shares = $5, code_hash = $6,
           expires_at = $7, attempts = 0, created_at = now()`,
        [
          householdId,
          seal(key, Buffer.from(email), 'invite email:' + householdId),
          hash,
          seal(key, Buffer.from(from), 'invite from:' + householdId),
          shares,
          codeHash,
          expiresAt,
        ],
      );
      return 'ok';
    },
    /** The household's waiting invitation, or null. */
    async inviteOf(householdId: string): Promise<Invite | null> {
      const { rows } = await db.query<{
        email: Buffer;
        from_name: Buffer;
        shares: Share[];
        expires_at: Date;
        created_at: Date;
      }>('SELECT email, from_name, shares, expires_at, created_at FROM invites WHERE household_id = $1', [householdId]);
      if (!rows[0]) return null;
      const key = await householdKey(householdId),
        r = rows[0];
      return {
        to: open(key, r.email, 'invite email:' + householdId).toString(),
        from: open(key, r.from_name, 'invite from:' + householdId).toString(),
        shares: r.shares,
        expiresAt: r.expires_at,
        at: r.created_at,
      };
    },
    /** A new code for the waiting invitation (wrong tries start again). false when there is none. */
    async newInviteCode(householdId: string, codeHash: Buffer, expiresAt: Date): Promise<boolean> {
      const { rowCount } = await db.query(
        'UPDATE invites SET code_hash = $2, expires_at = $3, attempts = 0 WHERE household_id = $1',
        [householdId, codeHash, expiresAt],
      );
      return !!rowCount;
    },
    async cancelInvite(householdId: string): Promise<boolean> {
      return !!(await db.query('DELETE FROM invites WHERE household_id = $1', [householdId])).rowCount;
    },
    /** The latest invitation to this account's address whose code matches and is still good: its household, who sent it
     *  and what they share. A wrong code counts a try against every live invitation to the address. */
    async inviteFor(
      userId: string,
      codeHash: Buffer,
    ): Promise<{ householdId: string; from: string; shares: Share[] } | null> {
      const { rows } = await db.query<{ household_id: string; from_name: Buffer; shares: Share[]; ok: boolean }>(
        `SELECT i.household_id, i.from_name, i.shares, i.code_hash = $2 AS ok FROM invites i JOIN users u ON u.email_hash = i.email_hash
         WHERE u.id = $1 AND i.expires_at > now() AND i.attempts < 5 ORDER BY i.created_at DESC`,
        [userId, codeHash],
      );
      const hit = rows.find((r) => r.ok);
      if (!hit) {
        if (rows.length)
          await db.query('UPDATE invites SET attempts = attempts + 1 WHERE household_id = ANY($1)', [
            rows.map((r) => r.household_id),
          ]);
        return null;
      }
      const from = open(await householdKey(hit.household_id), hit.from_name, 'invite from:' + hit.household_id);
      return { householdId: hit.household_id, from: from.toString(), shares: hit.shares };
    },
    /** Joins the invitation's household as its member, sharing `shares`. The joiner keeps their own records (me, self) and
     *  member id; their household of one, with its joint records, goes. The owner shares what the invitation said. */
    async join(userId: string, householdId: string, shares: Share[]): Promise<JoinResult> {
      return tx(async (q) => {
        const cur = (
          (await q(
            'SELECT m.id, m.household_id, m.role, (SELECT count(*) FROM members x WHERE x.household_id = m.household_id)::int AS n FROM members m WHERE m.user_id = $1',
            [userId],
          )) as { rows: { id: string; household_id: string; role: Role; n: number }[] }
        ).rows[0]!;
        if (cur.household_id === householdId || cur.role === 'member') return 'in_household';
        if (cur.n > 1) return 'has_member';
        const inv = (
          (await q(
            'SELECT i.shares, (SELECT count(*) FROM members x WHERE x.household_id = i.household_id)::int AS n FROM invites i WHERE i.household_id = $1 FOR UPDATE',
            [householdId],
          )) as { rows: { shares: Share[]; n: number }[] }
        ).rows[0];
        if (!inv || inv.n > 1) return 'gone';
        for (const p of ['me:' + cur.id, 'self:' + cur.id])
          await copyRecord(q, [cur.household_id, p], [householdId, p]);
        await q("UPDATE members SET household_id = $2, role = 'member', shares = $3 WHERE id = $1", [
          cur.id,
          householdId,
          shares,
        ]);
        await q("UPDATE members SET shares = $2 WHERE household_id = $1 AND role = 'owner'", [householdId, inv.shares]);
        await q('DELETE FROM households WHERE id = $1', [cur.household_id]);
        await q('DELETE FROM invites WHERE household_id = $1', [householdId]);
        return 'joined';
      });
    },
    /** What this member shares with the other. */
    async setShares(memberId: string, shares: Share[]) {
      await db.query('UPDATE members SET shares = $2 WHERE id = $1', [memberId, shares]);
    },
    /** The member leaves, or the owner removes them: see leaveIn. false when the household has no member. */
    async endMembership(householdId: string): Promise<boolean> {
      return tx(async (q) => {
        const m = (
          (await q("SELECT id, user_id, household_id FROM members WHERE household_id = $1 AND role = 'member'", [
            householdId,
          ])) as { rows: { id: string; user_id: string; household_id: string }[] }
        ).rows[0];
        if (!m) return false;
        await leaveIn(q, m);
        return true;
      });
    },
    /** The member becomes the owner, and the owner a member. false when the household has no member. */
    async handOver(householdId: string): Promise<boolean> {
      return tx(async (q) => {
        const { rows } = (await q("SELECT user_id FROM members WHERE household_id = $1 AND role = 'member'", [
          householdId,
        ])) as { rows: { user_id: string }[] };
        if (!rows[0]) return false;
        await q(
          "UPDATE members SET role = CASE role WHEN 'owner' THEN 'member' ELSE 'owner' END WHERE household_id = $1",
          [householdId],
        );
        await q('UPDATE households SET owner_id = $2 WHERE id = $1', [householdId, rows[0].user_id]);
        return true;
      });
    },

    // ---- Photos (kept in R2 by src/photos.ts, sealed here with the account's key)
    sealPhoto: (userId: string, id: string, jpeg: Buffer) => lock(userId, 'photo ' + id, jpeg),
    openPhoto: (userId: string, id: string, b: Buffer) => unlock(userId, 'photo ' + id, b),
  };
}
export type Repo = ReturnType<typeof createRepo>;
