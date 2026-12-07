# Backend plan

The API for What Matters: Node 24 + TypeScript run directly, Fastify, PostgreSQL. How it's built and the rules it keeps are
in `../AGENTS.md` (Backend). Whether it's testing or development time, and what both repos share, is in `../PLAN.md`.

## Where it stands (25 Nov 2026)

Everything the phone app needs locally is built and tested (`npm test`, real database): accounts with email verification,
password reset, sessions, the three sealed household records, the person's own photos in Cloudflare R2, account deletion with
30 days to change your mind, and code emails styled in the person's mood. It runs only on the developer's laptop: nothing is
deployed, nothing is backed up, and email goes to Mailtrap.

**Next:** phase 6 (deployment and backups), so the app can be tested away from the laptop's Wi-Fi. It needs two owner
decisions first (see `../PLAN.md`, Owner decisions): the VPS, and the live email sender.

## Phases

Status: **done** (built and tested), **built** (built, waiting for a phone test), **open** (not started), **blocked** (waits
for a decision).

| # | Phase | Status |
| --- | --- | --- |
| 1 | Accounts and sessions | done |
| 2 | Household records sync | done |
| 3 | Account deletion | done (removal from backups waits for phase 6) |
| 4 | Own photos (R2) | done |
| 5 | Email | done (live from `hello@vivos-life.com` on the VPS, passed on the Samsung 7 Dec 2026) |
| 6 | Deployment and backups | built; running on the VPS (4 Dec 2026), waiting for the phone test off Wi-Fi |
| 7 | Encryption at rest | done; the dev database sealed 1 Dec 2026 |
| 8 | Server for the held-back screens | done (devices, complaints; the notifications list reads complaint replies from `GET /complaints`, no new route) |
| 9 | Membership and billing | built (RevenueCat; purchases tested only once the development build and store products exist) |
| 10 | After the phone app | open |
| 11 | Admin routes for the central Vivos panel | complaints, support access and account help built (test sections Complaint replies, Support access, Account help); membership open |

### 1. Accounts and sessions: done

`src/auth.ts`. Register, verify (6-digit code by email before the first sign-in), resend, login, refresh, logout, forgot and
reset. Passwords argon2id, 8 to 128 characters; access tokens 15 minutes; refresh tokens rotate, and a reused one revokes the
session; sign-in and sign-up errors are always `invalid_credentials`; reset and verify codes share the `codes` table.

### 2. Household records sync: done

`src/blobs.ts`: `GET /blobs`, `PUT /blobs/:kind` for `cfg`, `pf`, `plan`. Opaque sealed envelopes with a version each (409 on
conflict). The server never reads household data.

### 3. Account deletion: done

`GET /account`, `DELETE /account` (password again), `POST /account/keep`. Deletion is scheduled 30 days out; the server purges
due accounts at start and hourly, photos included. Not built: removal from backups within a further 35 days (phase 6).

### 4. Own photos: done

`src/photos.ts`: `PUT/GET/DELETE /photos/:id`, signed in only, JPEG up to 1 MB, kept under `u/<user id>/` in the private R2
bucket (EU jurisdiction). `npm run r2:check` tries the real bucket. A replaced photo is deleted by the phone
(`DELETE /photos/:id`); one it couldn't reach the server for stays until the account goes.

### 5. Email: done locally

`src/mail.ts`: SMTP through nodemailer (Mailtrap locally). Code emails are HTML in the person's mood (`users.mood`, set by
`PUT /account/mood`; the default mood for sign-up) plus the same words as plain text. `npm run mail:preview` writes all 18 to
`mail-preview/`; `npm run mail:check -- <email> [mood|all]` sends them, one every 10 seconds. Live sender decided 4 Dec 2026: the Vivos
Microsoft 365 mailbox `hello@vivos-life.com` (`.env.example`); not yet sent through. The wording is not in the handoff and waits for owner review.

### 6. Deployment and backups: built, waiting to be run on the VPS

Built 3 Dec 2026: backups (`src/backup.ts`, `npm run backup` and `npm run restore -- <database url> [name]`): pg_dump,
sealed with its own backup key (AES-256-GCM; never the master key, never stored with the backups), sent to any
S3-compatible bucket (`BACKUP_S3_*`; photos and backups share one S3 client, `s3Store` in `src/photos.ts`, so moving
either is env values only), kept at most 35 days so a deleted account leaves every backup within 35 days. Tested end to
end on the test database (back up, delete the account, restore, sign in). `deploy/`: pm2 for the API, like the other sites on
the VPS (`pm2 start deploy/pm2.json && pm2 save`; it migrates at every start), and crontab for the nightly backup
(`deploy/crontab.txt`) (owner, 3 Dec 2026), nginx with HTTPS only and `/admin/` kept
off the internet. Fixed on the way: behind nginx every request looked like 127.0.0.1, so one sign-in limit would have
locked everyone out at once (`trustProxy`, test seen failing first).

Running on the VPS since 4 Dec 2026 (owner ran the steps): `/root/what-matters/WM-Backend` (owner's choice of path), pm2
`what-matters-api` on 127.0.0.1:3100, nginx with Let's Encrypt at `https://wmapi.vivos-life.com` (GoDaddy DNS), Postgres
on the VPS, nightly backup at 03:15; a backup restored into an empty database (11 tables). Its own master and backup keys
in `/root/what-matters/.keys/`. For testing only, until launch (owner, 4 Dec 2026): email through Mailtrap, photos and
backups in the laptop's R2 bucket with its token (backups under `backups/`), no offline copy of either key yet. Before
launch: the live SMTP values, a bucket and token of its own (backups apart from photos), offline copies of both keys.
Done when the app on a phone off the laptop's Wi-Fi signs in and syncs.

### 7. Encryption at rest: done

Decided 28 Nov 2026, built 1 Dec 2026 (`../AGENTS.md`). `src/crypto.ts`: AES-256-GCM, a data key per account (`users.data_key`)
wrapped by the master key from `MASTER_KEY_FILE`, with the master key's id so the wrong file is named, not guessed. `src/repo.ts`
`lock()`/`unlock()` seal the email (found by an HMAC, `email_hash`), device names, complaints, household records and photos (in
R2), each bound to its account and place. Migration 006 turned the text columns into bytes; the dev database's rows and its
one photo in R2 were sealed in place (1 Dec 2026), then migration 007 made `data_key` and `email_hash` required and the
start-up sealing step was removed. Left, only if ISO 27001 or a partner asks: a keyring to rotate the master key, or the key
held by a key management service (`../PLAN.md`); either changes `loadKeys` only. The VPS disk and backups are
encrypted in phase 6; the key file stays out of backups. Local debugging: `../tools/household.ts` (outside the repo).

### 8. Server for the held-back screens: open

What the phone's held-back screens still need (see `../mobile/PLAN.md`): emails for server events, such as a complaint reply
(no push, `../AGENTS.md` Notifications); reminders need no server. Build each with its screen.

Built: signed-in devices (`GET /account/devices`, `DELETE /account/devices/:id`; a device is a session family, named at
sign-in, last used at its latest refresh); complaints (`src/complaints.ts`: `POST /complaints` saves one with a reference and
emails it to `COMPLAINTS_TO`; `GET /complaints` lists the person's own, newest first, each with the team's `replies` from
the admin panel, phase 11). Download your data and Move to a new phone need nothing
here: the phone holds the household, and signing in moves it.

### 9. Membership and billing: built

Free for everyone until one day, three months after launch, then £4.99 a month; two-tap cancel, read-only after it ends
(owner, 3 Dec 2026). Billing is RevenueCat (`../AGENTS.md`). Built 2 Dec 2026, changed 3 Dec 2026 to one day for everyone:
`src/membership.ts` (status from `MEMBERSHIP_FREE_UNTIL` and the paid state; `GET /membership/terms` for anyone; `GET /account/membership`, `POST /account/membership/refresh`, `POST /webhooks/revenuecat` with its
Authorization header), migration 010 (`memberships`), membership shown in the admin panel's account help. Off until
`MEMBERSHIP_FREE_UNTIL` is set. The reminder 7 days before the end is scheduled on the phone.

### 10. After the phone app: open

Data shared with the other Vivos apps through APIs each app builds as needed; Ask What Matters (an AI provider, opt-in);
monitoring; CI (the owner's call: none yet).

### 11. Admin routes for the central Vivos panel: complaints built

Decided (28 Nov 2026, `../AGENTS.md` Admin): staff sign-in and roles, separate from people's accounts; complaints (list, reply,
which emails the person and fills `replies`, close); support access (a read-only plan while the person's 24 hour consent is on);
account help (find by email, devices, sessions, deletion, verification code); membership state (with phase 9); an audit log of
every admin action. The panel is `../admin/` (central, confirmed 1 Dec 2026); it signs staff in and calls this backend with signed requests (`../admin/AGENTS.md`). Built there (1 Dec 2026): the app registry, signed calls and the support contract this backend must implement for complaints (`../admin/server/src/modules/support/contract.ts`: `/admin/v1/support/tickets`, list, one, reply, close; the request signature recipe in `../admin/server/src/lib/signing.ts`).

Built (2 Dec 2026): complaints as the admin's support tickets, `src/admin.ts` (`/admin/v1/support/tickets`: list by open or
closed, one with the person's words and email, reply, close). Each request is checked against the panel's signature with
`ADMIN_SIGNING_SECRET`, refused when over 5 minutes old or already seen (`admin_requests`), and the routes don't exist without
the secret. Replies are sealed like complaints (migration 008), shown on the phone, and the person is emailed in their mood
that there is one (the reply itself stays in the app). Checked against the real admin panel's calls.

Support access (2 Dec 2026, `src/support.ts`, migration 009): turning on Let support see my plan sends the phone's readable
copy (Download your data's), kept sealed for 24 hours by the server's clock; off deletes it, and the hourly purge removes
expired ones. The panel asks `POST /admin/v1/support/access` by email: the copy while it lasts, else one 404 for no account
and access off; each view is kept in `support_views`.

Account help (2 Dec 2026, `src/admin.ts`): `/admin/v1/accounts` finds an account by email (made, email confirmed,
deletion date, signed-in devices), signs one device or every device out, emails a new verification code (the same
`codeSender` as sign-up), and schedules deletion (the person's own 30 days) or cancels it. Next here: membership state, with
RevenueCat.
