// The emails load nothing from another site: opening one must not tell anyone (a font host, a tracker) the reader's
// address. A link the reader taps is fine; a stylesheet, image or font fetched on opening is not.
import test from 'node:test';
import assert from 'node:assert/strict';
import { codeMail, complaintReplyMail, inviteMail, MOODS } from '../src/mail.ts';

test('no email loads a remote stylesheet, image or font when it is opened', () => {
  for (const mood of MOODS) {
    const mails = {
      verify: codeMail('verify', '123456', 15, mood),
      reset: codeMail('reset', '123456', 15, mood),
      reply: complaintReplyMail('WM-4F2A91', mood),
      invite: inviteMail('Alex', 'K7PM2QXA', 60, mood),
    };
    for (const [name, m] of Object.entries(mails)) {
      const html = m.html ?? '';
      assert.ok(html.length > 0, `${name} (${mood}) has an HTML version`);
      assert.doesNotMatch(html, /<link\b/i, `${name} (${mood}): no <link> (it fetched Google Fonts)`);
      assert.doesNotMatch(html, /\bsrc\s*=\s*["']?https?:/i, `${name} (${mood}): no remote image or script`);
      assert.doesNotMatch(html, /url\(\s*["']?https?:/i, `${name} (${mood}): no remote CSS url()`);
      assert.doesNotMatch(html, /@import/i, `${name} (${mood}): no CSS @import`);
    }
  }
});
