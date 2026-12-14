# Backend plan

The API for What Matters: Node 24 + TypeScript run directly, Fastify, PostgreSQL. Rules: `../AGENTS.md` (Backend). Mode
and what's next: `../PLAN.md`.

## Where it stands (9 Dec 2026)

Everything the app needs is built and tested (`npm test`, real database) and runs on the VPS at
`https://wmapi.vivos-life.com`. **Next:** the AWS move (photos to S3, the master key to KMS, London) once the AWS project
is shared with the developer.

| # | Phase | Status |
| --- | --- | --- |
| 1 | Accounts and sessions | done |
| 2 | Household records sync | done |
| 3 | Account deletion | done; immediate since 9 Dec 2026 |
| 4 | Own photos | done (R2); moving to S3 London |
| 5 | Email | done; live from `hello@vivos-life.com` (7 Dec 2026) |
| 6 | Deployment and backups | running on the VPS; before launch: its own bucket, an offline copy of the backup key |
| 7 | Encryption at rest | done; master key moving to KMS |
| 8 | Server for the held-back screens | done (devices, complaints) |
| 9 | Membership and billing | built; off while `MEMBERSHIP_FREE_UNTIL` is empty |
| 10 | After the phone app | open |
| 11 | Admin routes for the central Vivos panel | complaints, support access, account help built; membership open |
| 12 | Households (partner sharing) | records by part (I2) and invites (I3) built 11 Dec 2026; admin lookup shows the household (I5) 14 Dec |

### 1. Accounts and sessions

`src/auth.ts`: register, verify (6 digit code by email before the first sign-in), resend, login, refresh, logout, forgot
and reset. Passwords argon2id, 8 to 128 characters; access tokens 15 minutes; refresh tokens rotate (`RETRY_SECONDS`).

### 2. Household records sync

`src/blobs.ts`: `GET /blobs`, `PUT /blobs/:kind` for `cfg`, `pf`, `plan`; opaque sealed envelopes, a version each (409 on
conflict).

### 3. Account deletion

`DELETE /account` (password again) deletes the account and its photos at once. A deletion the support team schedules from
the admin panel waits `DELETE_DAYS` (30); `POST /account/keep` stops it, and the hourly purge removes due ones. Backups
are kept at most 35 days, so a deleted account leaves them within 35 days.

### 4. Own photos

`src/photos.ts`: `PUT/GET/DELETE /photos/:id`, JPEG up to 1 MB, sealed with the account's key, under `u/<user id>/` in a
private bucket through `s3Store` (S3-compatible, so the move to AWS is env values). `npm run r2:check` tries the bucket.

### 5. Email

`src/mail.ts`: SMTP through nodemailer; HTML in the person's mood (`users.mood`, `PUT /account/mood`) plus plain text.
`npm run mail:preview` writes all 18; `npm run mail:check -- <email> [mood|all]` sends them. Microsoft turns password
sending off at the end of Dec 2026 (`../AGENTS.md`).

### 6. Deployment and backups

`src/backup.ts` (`npm run backup`, `npm run restore -- <database url> [name]`): pg_dump sealed with its own backup key,
sent to an S3-compatible bucket (`BACKUP_S3_*`), kept at most 35 days. `deploy/`: pm2, crontab (nightly 03:15), nginx
with HTTPS only and `/admin/` off the internet. On the VPS: `/root/what-matters/WM-Backend`, pm2 `what-matters-api` on
127.0.0.1:3100, Let's Encrypt (GoDaddy DNS), keys in `/root/what-matters/.keys/`; a backup restored into an empty
database (4 Dec 2026).

### 7. Encryption at rest

`src/crypto.ts`: AES-256-GCM, a data key per account (`users.data_key`) wrapped by the master key (`MASTER_KEY_FILE`;
moving to KMS changes `loadKeys` only). `src/repo.ts` `lock()`/`unlock()` seal the email (found by `email_hash`), device
names, complaints, household records and photos. Local debugging: `../tools/household.ts`.

### 8. Server for the held-back screens

Signed-in devices (`GET /account/devices`, `DELETE /account/devices/:id`) and complaints (`src/complaints.ts`:
`POST /complaints` emails `COMPLAINTS_TO`; `GET /complaints` with the team's `replies`). Build the rest with each screen.

### 9. Membership and billing

`src/membership.ts`: status from `MEMBERSHIP_FREE_UNTIL` and the paid state from RevenueCat's API (`GET /membership/terms`,
`GET /account/membership`, `POST /account/membership/refresh`, `POST /webhooks/revenuecat`), migration 010.

### 10. After the phone app

Data shared with the other Vivos apps through APIs; Ask What Matters; monitoring; CI (none yet, developer's call).

### 11. Admin routes for the central Vivos panel

`src/admin.ts`, called by `../admin/` with signed requests (`ADMIN_SIGNING_SECRET`, 5 minute window, replay refused in
`admin_requests`; no secret, no routes): support tickets (`/admin/v1/support/tickets`), support access (`src/support.ts`,
the person's readable copy for 24 hours, each view in `support_views`), account help (`/admin/v1/accounts`: find by email,
sign devices out, a new code, schedule or cancel deletion). Next: membership state.

### 12. Households (partner sharing): records built, invites next

Built (I2): `src/households.ts`, migration 011. `GET /household` makes a household of one the first time (its data key
needs the master key, so not in SQL) and gives the member id, the partner's (`partner` until they have a login) and the
records the member may read; `PUT /household/records/:part` saves over a version. A member never reads or writes another's
`me:` record. The phone moves old `/blobs` into parts itself, once; the server never opens them.

Built (I3): migration 012, the routes below in `src/households.ts`, the invite email in `src/mail.ts`. An invite is a code
only (8 characters, an hour, five tries); `GET /household` also gives `may`, the parts the phone may read and write. The
design this followed:


Design in `../mobile/PLAN.md` phase 15 I. Server side: `households` (owner), `members` (role, what they share),
`invites` (address sealed and hashed, what is shared, a hashed one-time token, expiry), `records` (household, kind, owner
member where personal, version, envelope); a data key per household; every record read and write checks the member may
see that part, with tests that unshared records never leave the server; routes to invite, cancel, preview and accept an
invite, change what is shared, remove, leave and make owner; deleting the owner's account deletes the household unless
ownership moved first. Invite by mobile number (SMS) is postponed by the owner until further notice (14 Dec 2026).

Built (I5, 14 Dec 2026): `/admin/v1/accounts/lookup` gives `household` (each member's account, email, role and what they
share, and a waiting invitation; never the records; null before the first sync, and looking never makes one) through
`repo.householdFor`; the panel's contract and Accounts page show it. Support access needs nothing here: the phone sends
a copy of only what the person can read.

Built 14 Dec 2026: the `us` record (who is in the couple, names and years of birth) every member reads and writes
whatever is shared (`mayRead`, migration 013 widens the records' part check).

Sign-in tries (14 Dec 2026, migration 014): five wrong passwords for one email in 15 minutes and `/auth/login` answers
`too_many_tries` (429) until the 15 minutes are up, right password or not, from any address; counted by the email's
HMAC for any email, so it never tells whether an account exists. The right password or a reset clears it; the hourly
purge deletes old counts. The per-address limit (10 a minute) stays.
