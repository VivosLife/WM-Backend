// The household's records by part (partner sharing, ../mobile/PLAN.md phase 15 I; the parts: mobile/src/store/parts.ts),
// and the routes that make a household of two. The server never opens an envelope's contents; it checks who may read or
// write each part and its version. What each member shares (the invite sheet's four choices) decides what the other reads:
// Cash flow and What-ifs give the joint money and the sharer's own figures (self), People and records the people part,
// Documents the docs part. A part not shared never leaves the server. The owner's entries about the partner
// (self:partner) stay in use until the partner shares their own. The old /blobs routes stay for phones without this update.
import { createHash, randomInt } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { normEmail, userOf } from './auth.ts';
import { MAX_ENVELOPE, putBody } from './blobs.ts';
import { inviteMail, type Mailer } from './mail.ts';
import { SHARES, type Household, type Member, type Repo, type Share } from './repo.ts';

/** The partner's records before they share their own: the owner's entries about them. */
export const NO_PARTNER = 'partner';
/** An invitation's code: 8 characters from letters and digits that can't be mistaken for each other. It lasts an hour. */
const CODE_ABC = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789',
  CODE_MS = 60 * 60_000;
const newCode = () => Array.from({ length: 8 }, () => CODE_ABC[randomInt(CODE_ABC.length)]).join('');
const codeHash = (code: string) => createHash('sha256').update(code.toUpperCase().replace(/\s/g, '')).digest();

const sharesWith = (m: Member | undefined, ...k: Share[]) => !!m && k.some((x) => m.shares.includes(x));
const SEES: Record<string, Share[]> = { money: ['cash', 'cover'], people: ['people'], docs: ['docs'] };

/** Whether this member may read or write the part. */
export function mayRead(h: Household, part: string) {
  const [kind, who] = part.split(':'),
    other = h.members.find((m) => m.id !== h.member);
  if (kind === 'me') return who === h.member;
  // us: who is in the couple (whether there is a partner, married, each person's name and year of birth); every member
  // reads it whatever is shared, so neither phone shows a blank or missing partner (developer, 14 Dec 2026).
  if (part === 'us') return true;
  if (kind === 'self') {
    if (who === h.member) return true;
    if (who === NO_PARTNER) return h.role === 'owner';
    return other?.id === who && sharesWith(other, 'cash', 'cover');
  }
  if (who !== undefined || !SEES[part]) return false;
  return h.role === 'owner' || (other?.role === 'owner' && sharesWith(other, ...SEES[part]));
}
/** Who this phone's partner is in the parts: the other member when they share their own figures, else the owner's
 *  entries about them. */
const otherOf = (h: Household) => {
  const other = h.members.find((m) => m.id !== h.member);
  return other && (h.role === 'member' || sharesWith(other, 'cash', 'cover')) ? other.id : NO_PARTNER;
};

const sharesBody = { type: 'array', items: { enum: SHARES }, uniqueItems: true, maxItems: SHARES.length } as const;
const code = { type: 'string', minLength: 8, maxLength: 12 } as const;

export const householdRoutes = (repo: Repo, mail: Mailer) => async (app: FastifyInstance) => {
  app.addHook('preHandler', async (req, reply) => {
    const user = await userOf(repo, req);
    if (!user) return reply.code(401).send({ error: 'signed_out' });
    req.user = user;
  });
  const limited = { rateLimit: { max: 10, timeWindow: '1 minute' } };

  /** This account's household (a household of one the first time), who it is in it, what each shares, the invitation
   *  waiting (owner), and the records it may read. */
  app.get('/household', async (req) => {
    const h = await repo.householdOf(req.user),
      other = h.members.find((m) => m.id !== h.member),
      inv = h.role === 'owner' && !other ? await repo.inviteOf(h.id) : null;
    return {
      member: h.member,
      role: h.role,
      other: otherOf(h),
      // The parts this phone keeps (mobile/src/store/parts.ts) that it may read and write; the others it shows blank.
      may: ['me:' + h.member, 'self:' + h.member, 'self:' + otherOf(h), 'money', 'people', 'docs', 'us'].filter((p) =>
        mayRead(h, p),
      ),
      partner: other ? { role: other.role, shares: other.shares } : null,
      shares: h.members.find((m) => m.id === h.member)!.shares,
      invite: inv && {
        to: inv.to,
        shares: inv.shares,
        at: inv.at.toISOString(),
        expiresAt: inv.expiresAt.toISOString(),
      },
      records: (await repo.records(h.id, (p) => mayRead(h, p))).map((r) => ({
        part: r.part,
        version: r.version,
        envelope: r.envelope.toString('base64'),
        updatedAt: r.updatedAt.toISOString(),
      })),
    };
  });

  app.put<{ Params: { part: string }; Body: { version: number; envelope: string } }>(
    '/household/records/:part',
    { schema: { body: putBody } },
    async (req, reply) => {
      const h = await repo.householdOf(req.user);
      if (!mayRead(h, req.params.part)) return reply.code(403).send({ error: 'not_yours' });
      const env = Buffer.from(req.body.envelope, 'base64');
      if (env.length > MAX_ENVELOPE) return reply.code(413).send({ error: 'too_large' });
      const r = await repo.putRecord(h.id, req.params.part, req.body.version, env);
      if ('conflict' in r) return reply.code(409).send({ error: 'version_conflict', current: r.conflict });
      return { part: req.params.part, version: r.version };
    },
  );

  // ---- The owner invites, sends a new code, or cancels.
  const owner = async (userId: string) => {
    const h = await repo.householdOf(userId);
    return h.role === 'owner' && h.members.length === 1 ? h : null;
  };
  /** Emails the code after the reply, in the inviter's mood. */
  const mailCode = async (
    req: { log: FastifyInstance['log'] },
    userId: string,
    to: string,
    from: string,
    c: string,
  ) => {
    const contact = await repo.contactOf(userId);
    mail({ to, ...inviteMail(from, c, CODE_MS / 60_000, contact?.mood) }).catch((e: Error) =>
      req.log.error({ err: e.message }, 'invite email failed'),
    );
  };
  const expiry = () => new Date(Date.now() + CODE_MS);

  app.post<{ Body: { email: string; name: string; shares: Share[] } }>(
    '/household/invite',
    {
      config: limited,
      schema: {
        body: {
          type: 'object',
          required: ['email', 'name', 'shares'],
          additionalProperties: false,
          properties: {
            email: { type: 'string', format: 'email', maxLength: 254 },
            name: { type: 'string', minLength: 1, maxLength: 60 },
            shares: { ...sharesBody, minItems: 1 },
          },
        },
      },
    },
    async (req, reply) => {
      const h = await owner(req.user);
      if (!h) return reply.code(409).send({ error: 'has_member' });
      const to = normEmail(req.body.email),
        from = req.body.name.trim(),
        c = newCode();
      if ((await repo.putInvite(h.id, req.user, to, from, req.body.shares, codeHash(c), expiry())) === 'self')
        return reply.code(400).send({ error: 'own_email' });
      await mailCode(req, req.user, to, from, c);
      return reply.code(204).send();
    },
  );

  /** A new code, emailed to the same address, when the last one ran out or was lost. */
  app.post('/household/invite/code', { config: limited }, async (req, reply) => {
    const h = await owner(req.user),
      inv = h && (await repo.inviteOf(h.id));
    if (!h || !inv) return reply.code(404).send({ error: 'no_invite' });
    const c = newCode();
    await repo.newInviteCode(h.id, codeHash(c), expiry());
    await mailCode(req, req.user, inv.to, inv.from, c);
    return reply.code(204).send();
  });

  app.delete('/household/invite', async (req, reply) => {
    const h = await owner(req.user);
    if (!h || !(await repo.cancelInvite(h.id))) return reply.code(404).send({ error: 'no_invite' });
    return reply.code(204).send();
  });

  // ---- The partner looks at an invitation, then joins.
  /** Who invited this account's address and what they share, and whether joining replaces this account's own joint
   *  records. Every wrong code counts a try; five end the code. */
  app.post<{ Body: { code: string } }>(
    '/household/join/preview',
    {
      config: limited,
      schema: { body: { type: 'object', required: ['code'], additionalProperties: false, properties: { code } } },
    },
    async (req, reply) => {
      const inv = await repo.inviteFor(req.user, codeHash(req.body.code));
      if (!inv) return reply.code(400).send({ error: 'invalid_code' });
      const h = await repo.householdOf(req.user);
      if (h.role === 'member' || h.members.length > 1)
        return reply.code(409).send({ error: h.role === 'member' ? 'in_household' : 'has_member' });
      const own = await repo.records(h.id, (p) => p in SEES);
      return { from: inv.from, shares: inv.shares, replaces: own.length > 0 };
    },
  );

  app.post<{ Body: { code: string; shares: Share[] } }>(
    '/household/join',
    {
      config: limited,
      schema: {
        body: {
          type: 'object',
          required: ['code', 'shares'],
          additionalProperties: false,
          properties: { code, shares: sharesBody },
        },
      },
    },
    async (req, reply) => {
      const inv = await repo.inviteFor(req.user, codeHash(req.body.code));
      if (!inv) return reply.code(400).send({ error: 'invalid_code' });
      await repo.householdOf(req.user); // a household of one to leave, if this account never synced
      const r = await repo.join(req.user, inv.householdId, req.body.shares);
      if (r === 'gone') return reply.code(400).send({ error: 'invalid_code' });
      if (r !== 'joined') return reply.code(409).send({ error: r });
      return reply.code(204).send();
    },
  );

  // ---- Either member changes what they share; the member leaves; the owner removes them or hands over.
  app.put<{ Body: { shares: Share[] } }>(
    '/household/shares',
    {
      schema: {
        body: { type: 'object', required: ['shares'], additionalProperties: false, properties: { shares: sharesBody } },
      },
    },
    async (req, reply) => {
      const h = await repo.householdOf(req.user);
      await repo.setShares(h.member, req.body.shares);
      return reply.code(204).send();
    },
  );

  app.post('/household/leave', async (req, reply) => {
    const h = await repo.householdOf(req.user);
    if (h.role !== 'member') return reply.code(409).send({ error: 'not_member' });
    await repo.endMembership(h.id);
    return reply.code(204).send();
  });

  app.delete('/household/member', async (req, reply) => {
    const h = await repo.householdOf(req.user);
    if (h.role !== 'owner' || !(await repo.endMembership(h.id))) return reply.code(404).send({ error: 'no_member' });
    return reply.code(204).send();
  });

  app.post('/household/owner', async (req, reply) => {
    const h = await repo.householdOf(req.user);
    if (h.role !== 'owner' || !(await repo.handOver(h.id))) return reply.code(404).send({ error: 'no_member' });
    return reply.code(204).send();
  });
};
