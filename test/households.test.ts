// Households and their records by part (src/households.ts). Invites come in phase I3, so a partner joins here by SQL.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fresh } from './helpers.ts';

const env = (s: string) => Buffer.from(s).toString('base64');
const text = (b64: string) => Buffer.from(b64, 'base64').toString();

test('every account has a household of one, made the first time it asks', async () => {
  const t = await fresh();
  try {
    const a = (await t.register()).accessToken;
    assert.equal((await t.call('GET', '/household')).statusCode, 401, 'signed in only');
    // Two first asks at once make one household.
    const [one, two] = await Promise.all([
      t.call('GET', '/household', undefined, a),
      t.call('GET', '/household', undefined, a),
    ]);
    assert.equal(one.statusCode, 200);
    assert.deepEqual(one.json(), two.json());
    const h = one.json();
    assert.equal(h.role, 'owner');
    assert.equal(h.other, 'partner', 'no partner login yet: the owner’s entries about them');
    assert.deepEqual(h.records, []);
    assert.deepEqual((await t.db.query('SELECT count(*)::int AS n FROM households')).rows, [{ n: 1 }]);
    const user = (await t.db.query('SELECT id FROM users')).rows[0].id;
    assert.notEqual(h.member, user, 'the member id is not the account id');
  } finally {
    await t.close();
  }
});

test('records: versioned, sealed with the household key, and only known parts', async () => {
  const t = await fresh();
  try {
    const a = (await t.register()).accessToken,
      { member } = (await t.call('GET', '/household', undefined, a)).json();
    const put = (part: string, version: number, s: string) =>
      t.call('PUT', '/household/records/' + part, { version, envelope: env(s) }, a);
    assert.deepEqual((await put('money', 0, 'm1')).json(), { part: 'money', version: 1 });
    assert.equal((await put('money', 0, 'other phone')).statusCode, 409, 'a stale version is a conflict');
    assert.deepEqual((await put('money', 0, 'x')).json(), { error: 'version_conflict', current: 1 });
    assert.equal((await put('money', 1, 'm2')).statusCode, 200);
    assert.equal((await put(`me:${member}`, 0, 'mine')).statusCode, 200);
    assert.equal((await put('self:partner', 0, 'about sam')).statusCode, 200);
    for (const bad of ['cfg', 'money:x', 'me:someone-else', 'self:someone-else', 'secrets'])
      assert.equal((await put(bad, 0, 'x')).statusCode, 403, bad);
    const got = (await t.call('GET', '/household', undefined, a)).json().records;
    assert.deepEqual(
      got.map((r: { part: string; version: number; envelope: string }) => [r.part, r.version, text(r.envelope)]),
      [
        [`me:${member}`, 1, 'mine'],
        ['money', 2, 'm2'],
        ['self:partner', 1, 'about sam'],
      ],
    );
    const raw = (await t.db.query("SELECT envelope FROM records WHERE part = 'money'")).rows[0].envelope as Buffer;
    assert.ok(!raw.toString('latin1').includes('m2'), 'sealed at rest');
  } finally {
    await t.close();
  }
});

// ---- Invitations
async function two(t: Awaited<ReturnType<typeof fresh>>, shares = ['cash', 'cover', 'people']) {
  const a = (await t.register()).accessToken,
    b = (await t.register('sam@example.com')).accessToken;
  const get = async (tok: string) => (await t.call('GET', '/household', undefined, tok)).json();
  const put = (tok: string, part: string, v: number, s: string) =>
    t.call('PUT', '/household/records/' + part, { version: v, envelope: env(s) }, tok);
  const alex = await get(a),
    sam0 = await get(b);
  await put(a, 'money', 0, 'joint');
  await put(a, 'people', 0, 'kids');
  await put(a, 'docs', 0, 'photos');
  await put(a, `me:${alex.member}`, 0, 'alex only');
  await put(a, `self:${alex.member}`, 0, 'alex figures');
  await put(a, 'self:partner', 0, 'what alex entered about sam');
  await put(a, 'us', 0, 'who we are');
  await put(b, `me:${sam0.member}`, 0, 'sam settings');
  await put(b, `self:${sam0.member}`, 0, 'sam figures');
  await put(b, 'money', 0, 'sam’s old money');
  const sent = await t.call('POST', '/household/invite', { email: 'Sam@Example.com', name: 'Alex', shares }, a);
  assert.equal(sent.statusCode, 204);
  const code = await codeOf(t, 'sam@example.com');
  return { a, b, alex, sam0, get, put, code };
}
/** The 8 character code in the latest invitation email to this address. */
async function codeOf(t: Awaited<ReturnType<typeof fresh>>, to: string) {
  await new Promise((r) => setImmediate(r));
  const m = t.sent.findLast((x) => x.to === to)!;
  return /\b([A-Z2-9]{8})\b/.exec(m.text)![1];
}
const parts = (h: { records: { part: string; envelope: string }[] }, ids: Record<string, string>) =>
  h.records.map((r) => {
    let p = r.part;
    for (const [k, v] of Object.entries(ids)) p = p.replace(v, k);
    return p + '=' + text(r.envelope);
  });

test('an invitation: emailed code, preview, join; each reads only what the other shares', async () => {
  const t = await fresh();
  try {
    const { a, b, alex, sam0, get, put, code } = await two(t);
    const m = t.sent.findLast((x) => x.to === 'sam@example.com')!;
    assert.match(m.subject, /^Alex has invited you/);
    assert.ok(!/[—–]|--/.test(m.text), 'no dash in the email');
    assert.equal(code.length, 8);
    const owner = await get(a);
    assert.equal(owner.invite.to, 'sam@example.com');
    assert.deepEqual(owner.invite.shares, ['cash', 'cover', 'people']);
    assert.ok(Date.parse(owner.invite.expiresAt) - Date.now() > 59 * 60_000, 'an hour');
    assert.equal(
      (await t.call('POST', '/household/invite', { email: 'alex@example.com', name: 'A', shares: ['cash'] }, a))
        .statusCode,
      400,
      'not your own address',
    );

    const pre = await t.call('POST', '/household/join/preview', { code: code.toLowerCase() }, b);
    assert.deepEqual(pre.json(), { from: 'Alex', shares: ['cash', 'cover', 'people'], replaces: true });
    assert.equal(
      (await t.call('POST', '/household/join/preview', { code }, a)).statusCode,
      400,
      'only the invited address',
    );
    assert.equal((await t.call('POST', '/household/join', { code, shares: ['cash'] }, b)).statusCode, 204);

    const sam = await get(b),
      ids = { A: alex.member, S: sam0.member };
    assert.equal(sam.member, sam0.member, 'the joiner keeps their member id');
    assert.equal(sam.role, 'member');
    assert.equal(sam.other, alex.member);
    assert.deepEqual(
      sam.may.map((p: string) => p.replace(alex.member, 'A').replace(sam0.member, 'S')),
      ['me:S', 'self:S', 'self:A', 'money', 'people', 'us'],
    );
    assert.deepEqual(parts(sam, ids).sort(), [
      'me:S=sam settings',
      'money=joint',
      'people=kids',
      'self:A=alex figures',
      'self:S=sam figures',
      'us=who we are',
    ]);
    const al = await get(a);
    assert.equal(al.other, sam.member, 'Sam shares Cash flow, so his own figures replace Alex’s entries');
    assert.equal(al.invite, null);
    assert.deepEqual(al.partner, { role: 'member', shares: ['cash'] });
    assert.ok(parts(al, ids).includes('self:S=sam figures'));
    assert.ok(parts(al, ids).includes('self:partner=what alex entered about sam'));
    assert.equal((await put(b, 'docs', 1, 'x')).statusCode, 403, 'documents not shared');
    assert.equal((await put(b, 'self:partner', 1, 'x')).statusCode, 403);
    assert.equal((await put(b, 'money', 1, 'edited by sam')).statusCode, 200, 'a shared part can be edited');
    assert.deepEqual((await t.db.query('SELECT count(*)::int AS n FROM households')).rows, [{ n: 1 }]);

    // Either changes what they share.
    assert.equal((await t.call('PUT', '/household/shares', { shares: [] }, b)).statusCode, 204);
    const al2 = await get(a);
    assert.equal(al2.other, 'partner', 'not shared: Alex’s own entries again');
    assert.ok(!parts(al2, ids).some((p) => p.startsWith('self:S')), 'never leaves the server');
    assert.equal((await t.call('PUT', '/household/shares', { shares: ['docs'] }, a)).statusCode, 204);
    // us is every member's, whatever is shared: who is in the couple.
    assert.ok(parts(await get(b), ids).includes('us=who we are'), 'the member reads us with only Documents shared');
    assert.equal((await put(b, 'us', 1, 'sam’s name added')).statusCode, 200, 'and writes it');
    assert.deepEqual(parts(await get(b), ids).sort(), [
      'docs=photos',
      'me:S=sam settings',
      'self:S=sam figures',
      'us=sam’s name added',
    ]);
  } finally {
    await t.close();
  }
});

test('codes: an hour, five wrong tries, a new code replaces the old one, cancelling ends it', async () => {
  const t = await fresh();
  try {
    const { a, b, code } = await two(t);
    const pre = (c: string) => t.call('POST', '/household/join/preview', { code: c }, b);
    for (let i = 0; i < 5; i++) assert.equal((await pre('WRONGONE')).statusCode, 400);
    assert.equal((await pre(code)).statusCode, 400, 'five wrong tries end it');
    assert.equal((await t.call('POST', '/household/invite/code', undefined, a)).statusCode, 204);
    const c2 = await codeOf(t, 'sam@example.com');
    assert.notEqual(c2, code);
    assert.equal((await pre(code)).statusCode, 400, 'the old code is gone');
    assert.equal((await pre(c2)).statusCode, 200);
    await t.db.query("UPDATE invites SET expires_at = now() - interval '1 second'");
    assert.equal((await pre(c2)).statusCode, 400, 'after an hour');
    await t.call('POST', '/household/invite/code', undefined, a);
    const c3 = await codeOf(t, 'sam@example.com');
    assert.equal((await t.call('DELETE', '/household/invite', undefined, a)).statusCode, 204);
    assert.equal((await pre(c3)).statusCode, 400, 'cancelled');
    assert.equal((await t.call('POST', '/household/invite/code', undefined, a)).statusCode, 404);
  } finally {
    await t.close();
  }
});

test('leave, remove, hand over; deleting an account', async () => {
  const t = await fresh();
  try {
    const { a, b, alex, sam0, get, code } = await two(t);
    const ids = { A: alex.member, S: sam0.member };
    await t.call('POST', '/household/join', { code, shares: ['cash'] }, b);
    assert.equal(
      (await t.call('POST', '/household/invite', { email: 'x@example.com', name: 'A', shares: ['cash'] }, a))
        .statusCode,
      409,
      'one partner',
    );

    // Sam leaves: his figures stay as Alex's entries about him; he starts again with his own records.
    assert.equal((await t.call('POST', '/household/leave', undefined, a)).statusCode, 409, 'the owner can’t leave');
    assert.equal((await t.call('POST', '/household/leave', undefined, b)).statusCode, 204);
    const al = await get(a),
      sam = await get(b);
    assert.ok(parts(al, ids).includes('self:partner=sam figures'));
    assert.equal(al.records.find((r: { part: string }) => r.part === 'self:partner').version, 2);
    assert.equal(al.other, 'partner');
    assert.equal(sam.role, 'owner');
    assert.equal(sam.member, sam0.member);
    assert.deepEqual(parts(sam, ids).sort(), ['me:S=sam settings', 'self:S=sam figures']);

    // Joined again, then removed by Alex: the same.
    await t.call('POST', '/household/invite', { email: 'sam@example.com', name: 'Alex', shares: ['cash'] }, a);
    await t.call('POST', '/household/join', { code: await codeOf(t, 'sam@example.com'), shares: [] }, b);
    assert.equal((await t.call('DELETE', '/household/member', undefined, b)).statusCode, 404, 'owner only');
    assert.equal((await t.call('DELETE', '/household/member', undefined, a)).statusCode, 204);
    assert.equal((await get(b)).role, 'owner');

    // Joined again; Alex makes Sam the owner, then deletes his account: Sam keeps the household.
    await t.call('POST', '/household/invite', { email: 'sam@example.com', name: 'Alex', shares: ['cash'] }, a);
    await t.call('POST', '/household/join', { code: await codeOf(t, 'sam@example.com'), shares: ['cash'] }, b);
    assert.equal((await t.call('POST', '/household/owner', undefined, b)).statusCode, 404, 'owner only');
    assert.equal((await t.call('POST', '/household/owner', undefined, a)).statusCode, 204);
    assert.equal((await get(a)).role, 'member');
    assert.equal((await get(b)).role, 'owner');
    assert.equal((await t.call('DELETE', '/account', { password: 'correct horse' }, a)).statusCode, 204);
    const s2 = await get(b);
    assert.equal(s2.partner, null);
    assert.ok(parts(s2, ids).includes('money=joint'), 'the household stays with Sam');
    assert.ok(parts(s2, ids).includes('self:partner=alex figures'), 'Alex leaves as Sam’s entries about him');
  } finally {
    await t.close();
  }
});

test("deleting the owner's account deletes the household; the member starts again", async () => {
  const t = await fresh();
  try {
    const { a, b, code, get } = await two(t);
    await t.call('POST', '/household/join', { code, shares: ['cash'] }, b);
    assert.equal((await t.call('DELETE', '/account', { password: 'correct horse' }, a)).statusCode, 204);
    const n = async (table: string) => (await t.db.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n;
    assert.deepEqual([await n('households'), await n('members'), await n('records')], [0, 0, 0]);
    const again = await get(b);
    assert.equal(again.role, 'owner', 'a household of one');
    assert.deepEqual(again.records, []);
  } finally {
    await t.close();
  }
});
