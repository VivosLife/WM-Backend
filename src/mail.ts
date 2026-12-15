// Outgoing email. The app takes a Mailer, so tests capture messages and production sends through SMTP (Mailtrap locally, Resend or similar live).
import nodemailer from 'nodemailer';
import type { Config } from './config.ts';
import type { CodePurpose } from './repo.ts';
import tokens from './design-tokens.json' with { type: 'json' };

export type Mail = { to: string; subject: string; text: string; html?: string };
export type Mailer = (m: Mail) => Promise<void>;

export function smtpMailer(cfg: Config): Mailer {
  const { host, port, user, pass } = cfg.smtp;
  // Port 465 speaks TLS from the start; 587 and 2525 upgrade to it (STARTTLS), and requireTLS refuses to send without it.
  const t = nodemailer.createTransport({
    host,
    port,
    secure: port === 465,
    requireTLS: port !== 465,
    auth: { user, pass },
  });
  return async (m) => {
    await t.sendMail({ from: cfg.mailFrom, ...m });
  };
}

/** The handoff's nine colour moods (design-tokens.json, copied unchanged). Emails use the person's, or the default. */
export type Mood = keyof typeof tokens.moods;
export const MOODS = Object.keys(tokens.moods) as Mood[];
/** The prototype's default mood, as the app's. */
export const DEFAULT_MOOD: Mood = 'mauve';
const moodOf = (m: string | null | undefined): Mood => (m && m in tokens.moods ? (m as Mood) : DEFAULT_MOOD);

// Wording not in the handoff: for owner review. One copy for both the text and the HTML part.
const CODE_COPY: Record<CodePurpose, (minutes: number) => { body: string; note: string }> = {
  reset: (minutes) => ({
    body: `It works for ${minutes} minutes.`,
    note: "If you didn't ask for it, you can ignore this email; nothing has changed.",
  }),
  verify: (minutes) => ({
    body: `Enter it in the app to confirm your email. It works for ${minutes} minutes.`,
    note: "If you didn't create an account, you can ignore this email.",
  }),
};

/** A dark mood (light words on a dark page), so mail apps that recolour for dark mode know the email already is. */
const isDark = (hex: string) => {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 128;
};

// The reader's own fonts: nothing is fetched when an email opens (no Google Fonts, test/mail.test.ts). DM Sans and Manrope
// still come first for anyone who has them installed.
const SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";

/** A page in the mood's colours, for every email to a person. It keeps to what mail apps draw reliably: tables, inline
 *  styles, a solid colour under the hero gradient (Outlook draws no gradients) and system fonts behind Manrope and DM Sans
 *  (most apps load no web fonts). inner is the email's own HTML; it must hold nothing the person typed. */
function moodPage(mood: string | null | undefined, title: string, inner: (c: Record<string, string>) => string) {
  const c = Object.fromEntries(Object.entries(tokens.moods[moodOf(mood)]).map(([k, v]) => [k.slice(2), v])) as Record<
    string,
    string
  >;
  const scheme = isDark(c.bg) ? 'dark' : 'light';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="${scheme}">
<meta name="supported-color-schemes" content="${scheme}">
<title>${title}</title>
<style>:root{color-scheme:${scheme};supported-color-schemes:${scheme}}body{margin:0;padding:0}@media (max-width:520px){.wm-pad{padding:28px 22px!important}.wm-code{font-size:32px!important;letter-spacing:6px!important}}</style>
</head>
<body style="margin:0;padding:0;background:${c.bg};">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="${c.bg}" style="background:${c.bg};">
<tr><td align="center" style="padding:32px 16px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:480px;border-collapse:separate;">
<tr><td bgcolor="${c.hA}" style="background-color:${c.hA};background-image:linear-gradient(160deg,${c.hA} 0%,${c.hB} 55%,${c.hC} 100%);border-radius:28px 28px 0 0;padding:26px 32px;">
<span style="font-family:Manrope,${SANS};font-weight:800;font-size:21px;letter-spacing:-1px;color:${c.hink};">What Matters</span>
</td></tr>
<tr><td class="wm-pad" bgcolor="${c.surface}" style="background:${c.surface};border:1px solid ${c.line};border-top:0;border-radius:0 0 28px 28px;padding:32px;font-family:'DM Sans',${SANS};font-size:16px;line-height:1.5;color:${c.ink};">
${inner(c)}
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>`;
}

/** The emailed 6-digit code, as plain text and as HTML in the mood's colours. The code and minutes are the only values
 *  in it, both digits. */
export function codeMail(purpose: CodePurpose, code: string, minutes: number, mood?: string | null) {
  const { body, note } = CODE_COPY[purpose](minutes);
  const lead = 'Your What Matters code is';
  const html = moodPage(
    mood,
    'Your What Matters code',
    (c) => `<p style="margin:0 0 14px;color:${c.ink};">${lead}</p>
<div class="wm-code" style="background:${c.wash};border-radius:18px;padding:20px 12px;text-align:center;font-family:Manrope,${SANS};font-weight:800;font-size:38px;line-height:1.1;letter-spacing:8px;color:${c.ink};">${code}</div>
<p style="margin:24px 0 0;color:${c.ink};">${body}</p>
<p style="margin:14px 0 0;font-size:14px;color:${c.muted};">${note}</p>`,
  );
  return { subject: 'Your What Matters code', text: `${lead} ${code}.\n\n${body} ${note}`, html };
}

// Wording not in the handoff: for owner review. The reply itself stays in the app (email isn't sealed); only the
// reference is here, and it is letters, digits and a hyphen.
const REPLY_COPY = {
  subject: (ref: string) => `A reply to your complaint ${ref}`,
  lead: (ref: string) => `We've replied to your complaint ${ref}.`,
  where:
    'To read it, open What Matters and go to You, then Settings and privacy, then Privacy & your data, then Make a complaint.',
  note: 'You can always send us another message there.',
};

/** Tells the person the team has replied to their complaint (from the admin panel), in their mood. */
export function complaintReplyMail(ref: string, mood?: string | null) {
  const lead = REPLY_COPY.lead(ref);
  const html = moodPage(
    mood,
    REPLY_COPY.subject(ref),
    (c) => `<p style="margin:0;color:${c.ink};">${lead}</p>
<p style="margin:14px 0 0;color:${c.ink};">${REPLY_COPY.where}</p>
<p style="margin:14px 0 0;font-size:14px;color:${c.muted};">${REPLY_COPY.note}</p>`,
  );
  return { subject: REPLY_COPY.subject(ref), text: `${lead}\n\n${REPLY_COPY.where} ${REPLY_COPY.note}`, html };
}

/** A complaint, to the team's inbox (COMPLAINTS_TO): plain text, so nothing the person typed is ever drawn as HTML. */
export function complaintMail(ref: string, from: string, received: string, ackBy: string, text: string) {
  return {
    subject: `Complaint ${ref}`,
    text: `Reference: ${ref}\nAccount: ${from}\nReceived: ${received}\nAcknowledge by: ${ackBy}\n\n${text}`,
  };
}

// Wording not in the handoff: for owner review. name is the inviter's first name as their phone has it.
const INVITE_COPY = {
  subject: (name: string) => `${name} has invited you to What Matters`,
  lead: (name: string) => `${name} has invited you to share a household plan in What Matters. Your code is`,
  how: 'Open What Matters, sign in or create an account with this email address, then go to You and choose Join a household. Enter the code there.',
  note: (minutes: number) =>
    `It works for ${minutes} minutes. If it runs out, ask for a new one. If you weren't expecting this, you can ignore this email.`,
};
const esc = (s: string) =>
  s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!);

/** An invitation to join a household (src/households.ts), with its 8 character code, in the inviter's mood. The only
 *  typed value is the inviter's name, escaped wherever it is drawn as HTML. */
export function inviteMail(name: string, code: string, minutes: number, mood?: string | null) {
  const html = moodPage(
    mood,
    esc(INVITE_COPY.subject(name)),
    (c) => `<p style="margin:0 0 14px;color:${c.ink};">${esc(INVITE_COPY.lead(name))}</p>
<div class="wm-code" style="background:${c.wash};border-radius:18px;padding:20px 12px;text-align:center;font-family:Manrope,${SANS};font-weight:800;font-size:34px;line-height:1.1;letter-spacing:6px;color:${c.ink};">${code}</div>
<p style="margin:24px 0 0;color:${c.ink};">${INVITE_COPY.how}</p>
<p style="margin:14px 0 0;font-size:14px;color:${c.muted};">${INVITE_COPY.note(minutes)}</p>`,
  );
  return {
    subject: INVITE_COPY.subject(name),
    text: `${INVITE_COPY.lead(name)} ${code}.\n\n${INVITE_COPY.how}\n\n${INVITE_COPY.note(minutes)}`,
    html,
  };
}
