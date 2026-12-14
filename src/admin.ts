// The central Vivos admin panel's support contract (../admin/server/src/modules/support/contract.ts): complaints as
// tickets. Every request carries the panel's signature (../admin/server/src/lib/signing.ts) made with this app's secret
// (ADMIN_SIGNING_SECRET), is under 5 minutes old and is never seen twice; anything else is refused before a route runs.
// In production nginx also keeps /admin/ off the internet: the panel calls this app on the same server.
import crypto from 'node:crypto';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { codeSender, DELETE_DAYS, normEmail } from './auth.ts';
import { ACK_DAYS } from './complaints.ts';
import { membershipOf } from './membership.ts';
import type { Config } from './config.ts';
import { complaintReplyMail, type Mailer } from './mail.ts';
import type { Repo } from './repo.ts';

const MAX_AGE_SECONDS = 300;
const REF = /^[A-Z0-9-]{3,40}$/;
const iso = (d: Date) => d.toISOString();
const dueBy = (at: Date) => iso(new Date(at.getTime() + ACK_DAYS * 86_400_000));
/** The JSON body the parser below kept as the signed string, or null. */
const json = (req: FastifyRequest): Record<string, unknown> | null => {
  try {
    const v = JSON.parse(req.body as string);
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
};
const staffIdOf = (b: Record<string, unknown> | null) =>
  typeof b?.staffId === 'string' && b.staffId.length > 0 && b.staffId.length <= 64 ? b.staffId : null;

export const adminRoutes = (repo: Repo, cfg: Config, mail: Mailer) => async (app: FastifyInstance) => {
  const secret = cfg.adminSecret;
  if (!secret) return; // no secret set: these routes don't exist (404)

  // The signature covers the exact bytes sent, so the body is kept as a string here and parsed by each route.
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (_req, body, done) => done(null, body));
  app.addHook('preHandler', async (req, reply) => {
    const id = req.headers['vivos-id'],
      ts = req.headers['vivos-timestamp'],
      sig = req.headers['vivos-signature'];
    const fresh = typeof ts === 'string' && Math.abs(Date.now() / 1000 - Number(ts)) <= MAX_AGE_SECONDS;
    if (typeof id !== 'string' || id.length > 100 || !fresh || typeof sig !== 'string' || !sig.startsWith('v1,')) {
      return reply.code(401).send({ error: 'unsigned' });
    }
    const body = typeof req.body === 'string' ? req.body : '';
    const want = crypto.createHmac('sha256', secret).update(`${id}.${ts}.${req.method} ${req.url}.${body}`).digest();
    const got = Buffer.from(sig.slice(3), 'base64');
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want))
      return reply.code(401).send({ error: 'unsigned' });
    // Checked last, so only correctly signed requests ever reach the table.
    if (!(await repo.firstAdminRequest(id))) return reply.code(401).send({ error: 'replayed' });
  });

  app.get<{ Querystring: { status?: string } }>('/admin/v1/support/tickets', async (req) => ({
    tickets: (await repo.complaintList(req.query.status === 'closed')).map((c) => ({
      ref: c.ref,
      status: c.closedAt ? 'closed' : 'open',
      receivedAt: iso(c.at),
      dueBy: dueBy(c.at),
      replies: c.replies,
    })),
  }));

  app.get<{ Params: { ref: string } }>('/admin/v1/support/tickets/:ref', async (req, reply) => {
    const c = REF.test(req.params.ref) ? await repo.complaintByRef(req.params.ref) : null;
    if (!c) return reply.code(404).send({ error: 'not_found' });
    return {
      ref: c.ref,
      status: c.closedAt ? 'closed' : 'open',
      receivedAt: iso(c.at),
      dueBy: dueBy(c.at),
      text: c.body,
      email: (await repo.contactOf(c.userId))?.email ?? '',
      replies: c.replies.map((r) => ({ at: iso(r.at), text: r.body, staffId: r.staffId })),
    };
  });

  // The team's reply: kept for the phone (GET /complaints) and the person is emailed that there is one.
  app.post<{ Params: { ref: string } }>('/admin/v1/support/tickets/:ref/replies', async (req, reply) => {
    const b = json(req),
      staffId = staffIdOf(b),
      text = typeof b?.text === 'string' ? b.text.trim() : '';
    if (!staffId || !text || text.length > 5000) return reply.code(400).send({ error: 'invalid' });
    if (!REF.test(req.params.ref)) return reply.code(404).send({ error: 'not_found' });
    const saved = await repo.addComplaintReply(req.params.ref, text, staffId);
    if (saved === 'missing') return reply.code(404).send({ error: 'not_found' });
    if (saved === 'closed') return reply.code(409).send({ error: 'closed' });
    const to = await repo.contactOf(saved.userId);
    if (to) {
      mail({ to: to.email, ...complaintReplyMail(req.params.ref, to.mood) }).catch((e: Error) =>
        req.log.error({ err: e.message, ref: req.params.ref }, 'complaint reply email failed'),
      );
    }
    return reply.code(201).send({ at: iso(saved.at), text, staffId });
  });

  app.post<{ Params: { ref: string } }>('/admin/v1/support/tickets/:ref/close', async (req, reply) => {
    if (!staffIdOf(json(req))) return reply.code(400).send({ error: 'invalid' });
    if (!REF.test(req.params.ref) || !(await repo.closeComplaint(req.params.ref))) {
      return reply.code(404).send({ error: 'not_found' });
    }
    return reply.code(204).send();
  });

  // Support access: the readable copy of the plan the person chose to show, while their 24 hours last. One answer for an
  // unknown email and for access that's off, so support can't use this to learn who has an account. Each view is kept.
  app.post('/admin/v1/support/access', async (req, reply) => {
    const b = json(req),
      staffId = staffIdOf(b),
      email = typeof b?.email === 'string' ? normEmail(b.email) : '';
    if (!staffId || !email || email.length > 320) return reply.code(400).send({ error: 'invalid' });
    const found = await repo.supportCopyFor(email, staffId);
    if (!found) return reply.code(404).send({ error: 'no_access' });
    req.log.info({ staffId }, 'support access view');
    return { email, until: iso(found.until), copy: JSON.parse(found.copy) };
  });

  // ---- Account help: find an account by email, see it and its devices, and act on the person's behalf. Every action
  // names who did it (staffId) in this log; the panel's own audit log holds the rest.
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const sendCode = codeSender(repo, cfg, mail);
  const accountView = async (id: string) => {
    const a = await repo.accountOf(id);
    if (!a) return null;
    const devices = await repo.devicesOf(id, Buffer.alloc(0));
    return {
      id,
      email: a.email,
      createdAt: iso(a.createdAt),
      verified: a.verified,
      deleteAt: a.deleteAt ? iso(a.deleteAt) : null,
      devices: devices.map((d) => ({ id: d.id, name: d.name, lastUsed: iso(d.lastUsed) })),
      // Membership state, as the phone sees it (src/membership.ts).
      membership: (({ status, freeUntil, paidUntil }) => ({
        status,
        freeUntil: freeUntil && iso(freeUntil),
        paidUntil: paidUntil && iso(paidUntil),
      }))(membershipOf(new Date(), cfg.freeUntil, await repo.paidOf(id))),
      household: await householdView(id),
    };
  };
  // The account's household (phase 15 I5): each member's account and email, role and what they share, and a waiting
  // invitation; never the records. null before the account's first sync.
  const householdView = async (id: string) => {
    const h = await repo.householdFor(id);
    if (!h) return null;
    const invite = await repo.inviteOf(h.id);
    return {
      members: await Promise.all(
        h.members.map(async (m) => ({
          accountId: m.userId,
          email: (await repo.accountOf(m.userId))?.email ?? null,
          role: m.role,
          shares: m.shares,
        })),
      ),
      invite: invite && { to: invite.to, shares: invite.shares, expiresAt: iso(invite.expiresAt) },
    };
  };
  /** The account in the path and the staff member in the body, or a refusal already sent. */
  const target = async (req: FastifyRequest<{ Params: { id: string } }>, reply: FastifyReply) => {
    const staffId = staffIdOf(json(req));
    if (!staffId) return void reply.code(400).send({ error: 'invalid' });
    const account = UUID.test(req.params.id) ? await repo.accountOf(req.params.id) : null;
    if (!account) return void reply.code(404).send({ error: 'not_found' });
    return { id: req.params.id, staffId, account };
  };

  app.post('/admin/v1/accounts/lookup', async (req, reply) => {
    const b = json(req),
      email = typeof b?.email === 'string' ? normEmail(b.email) : '';
    if (!staffIdOf(b) || !email || email.length > 320) return reply.code(400).send({ error: 'invalid' });
    const u = await repo.userByEmail(email);
    const view = u && (await accountView(u.id));
    return view ?? reply.code(404).send({ error: 'not_found' });
  });

  app.post<{ Params: { id: string; device: string } }>(
    '/admin/v1/accounts/:id/devices/:device/sign-out',
    async (req, reply) => {
      const t = await target(req, reply);
      if (!t) return;
      if (!UUID.test(req.params.device) || !(await repo.endFamily(t.id, req.params.device))) {
        return reply.code(404).send({ error: 'not_found' });
      }
      req.log.info({ staffId: t.staffId }, 'account help: device signed out');
      return reply.code(204).send();
    },
  );

  app.post<{ Params: { id: string } }>('/admin/v1/accounts/:id/sign-out-all', async (req, reply) => {
    const t = await target(req, reply);
    if (!t) return;
    await repo.endAllFamilies(t.id);
    req.log.info({ staffId: t.staffId }, 'account help: every device signed out');
    return reply.code(204).send();
  });

  // A new email code for someone whose first one never arrived or ran out. Only before the email is confirmed.
  app.post<{ Params: { id: string } }>('/admin/v1/accounts/:id/verification-code', async (req, reply) => {
    const t = await target(req, reply);
    if (!t) return;
    if (t.account.verified) return reply.code(409).send({ error: 'already_verified' });
    await sendCode(req, t.id, t.account.email, 'verify', t.account.mood);
    req.log.info({ staffId: t.staffId }, 'account help: verification code sent');
    return reply.code(204).send();
  });

  // Deletion asked for outside the app (by email to support): scheduled DELETE_DAYS out, so the person can still stop it
  // if the email wasn't theirs. In the app it is immediate (src/auth.ts).
  app.post<{ Params: { id: string } }>('/admin/v1/accounts/:id/delete', async (req, reply) => {
    const t = await target(req, reply);
    if (!t) return;
    const at = await repo.scheduleDelete(t.id, DELETE_DAYS);
    req.log.info({ staffId: t.staffId }, 'account help: deletion scheduled');
    return { deleteAt: iso(at!) };
  });

  app.post<{ Params: { id: string } }>('/admin/v1/accounts/:id/keep', async (req, reply) => {
    const t = await target(req, reply);
    if (!t) return;
    await repo.scheduleDelete(t.id, null);
    req.log.info({ staffId: t.staffId }, 'account help: deletion cancelled');
    return reply.code(204).send();
  });
};
