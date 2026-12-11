// The HTTP app, built from a database and config so tests can run it without a network port.
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { adminRoutes } from './admin.ts';
import { authRoutes } from './auth.ts';
import { blobRoutes } from './blobs.ts';
import { complaintRoutes } from './complaints.ts';
import { householdRoutes } from './households.ts';
import type { Config } from './config.ts';
import type { Db } from './db.ts';
import { createRepo } from './repo.ts';
import type { Mailer } from './mail.ts';
import { membershipRoutes } from './membership.ts';
import { photoRoutes, type PhotoStore } from './photos.ts';
import { supportRoutes } from './support.ts';

export async function buildApp(db: Db, cfg: Config, mail: Mailer, photos: PhotoStore, fetcher: typeof fetch = fetch) {
  // Logs never carry request bodies or headers: passwords, tokens and envelopes stay out of them (the Monzo PIN-in-logs lesson).
  const app = Fastify({
    logger: { level: 'info', serializers: { req: (r) => ({ method: r.method, url: r.url }) } },
    bodyLimit: 1_500_000,
    // nginx on this server passes on who the visitor is (X-Forwarded-For); believe it from that one hop only. Without it every
    // request looks like 127.0.0.1 and one shared sign-in limit locks everyone out together.
    trustProxy: '127.0.0.1',
    // Reject fields the API doesn't know, rather than silently dropping them.
    ajv: { customOptions: { removeAdditional: false } },
  });
  await app.register(rateLimit, { global: false });
  const repo = createRepo(db, cfg.keys);
  app.get('/health', async () => {
    await repo.health();
    return { ok: true };
  });
  authRoutes(app, repo, cfg, mail, photos);
  await app.register(blobRoutes(repo));
  await app.register(householdRoutes(repo, mail));
  await app.register(complaintRoutes(repo, cfg, mail));
  await app.register(photoRoutes(repo, photos));
  await app.register(supportRoutes(repo));
  await app.register(membershipRoutes(repo, cfg, fetcher));
  await app.register(adminRoutes(repo, cfg, mail));
  return app;
}
