// The 2FA page and its factors: what the page says, who may add a factor, and what wrong answers lock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ApprovalEngine, TwoFactorStore, base32Decode, computeTotp } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { DropLinkRegistry } from '../src/plugin/drop-guard.mjs';
import { maskApprovalCodes } from '../src/plugin/swipe-answers.mjs';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import { makeTempDir } from './helpers/index.mjs';
import { softPasskey } from './helpers/passkey.mjs';

const T0 = 1_700_000_010_000;
const MIN = 60_000;

/** A store with one TOTP factor, the engine and the page. `clock.ms` moves all three. */
async function setup(t, { server = {} } = {}) {
  const dir = makeTempDir(t);
  const clock = { ms: T0 };
  const now = () => clock.ms;
  const path = join(dir, '2fa.json');
  const store = new TwoFactorStore(path, { now });
  store.load();
  const begun = store.beginTotpEnrollment({ label: 'phone' });
  const seed = base32Decode(begun.secretBase32);
  const code = () => computeTotp(seed, Math.floor(clock.ms / 30_000));
  store.confirmTotpEnrollment({ enrollmentId: begun.enrollmentId, code: code() });
  clock.ms += 30_000;
  const engine = new ApprovalEngine({ twoFactorStore: store, now });
  const web = new Auth2faServer({ approvalEngine: engine, twoFactorStore: store, port: 0, ...server });
  const base = await web.start();
  t.after(() => web.stop());
  let n = 0;
  const h = { dir, path, clock, now, store, engine, web, base, code };
  /** A new request, each from another profile, so the limit for requests does not count. */
  h.ask = (o = {}) => {
    const p = engine.createPending({ action: 'web-login', profile: `p${n++}`, chatKey: 'whatsapp:10000000009', args: ['auto'], required: ['ask-2fa'], ...o });
    const token = /\/2fa\/([0-9a-f]{64})/.exec(engine.renderNotice(p.id, { base2faUrl: base }))[1];
    return { id: p.id, url: `${base}/2fa/${token}` };
  };
  h.post = async (url, body) => {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, json: await r.json() };
  };
  h.totp = (req, value) => h.post(`${req.url}/verify`, { kind: 'totp', code: value });
  return h;
}

test('the 2FA page says what the message says: the site, the entry, the page and what the yes opens', async (t) => {
  const h = await setup(t);
  const login = (host, title) => h.ask({
    view: { type: 'login', host, entries: [{ title, user: '', group: '', site: '' }], args: [], scope: { type: 'once' },
      page: { address: `${host}/login`, isNew: true, hosts: ['evil.example'], moreHosts: 0, unread: false, hidden: 0, fragment: '' } },
    required: ['ask', 'ask-2fa'],
  });
  const bank = login('hb2.bankleumi.co.il', 'Bank <b>');
  const other = login('site.example', 'Site');
  const page = async (req, lang) => (await fetch(req.url, { headers: { 'accept-language': lang } })).text();
  const html = await page(bank, 'en-US');
  for (const there of ['wants to log in to Leumi', 'Bank &lt;b&gt;', 'New page: ⁨`hb2.bankleumi.co.il/login`', 'sends to another host: ⁨`evil.example`', 'Your yes: for one login only']) assert.ok(html.includes(there), there);
  assert.doesNotMatch(html, /\/secret approve|<b>/, 'not the code for the chat, and no markup from the vault');
  assert.match(await page(other, 'en'), /wants to log in to ⁨site\.example/);
  assert.match(await page(bank, 'he-IL,he;q=0.9'), /מבקש להיכנס ללאומי/);
});

test('wrong codes lock 2FA for 15 minutes, also over a restart; then it works again by itself', async (t) => {
  const alerts = [];
  const h = await setup(t, { server: { onSecurityAlert: (a) => alerts.push(a) } });
  for (let i = 0; i < 5; i++) assert.equal((await h.totp(h.ask(), '000000')).status, i < 4 ? 401 : 429);
  assert.equal(alerts.length, 1);
  assert.match(alerts[0].texts.en, /locked for 15 minutes[^]*works again by itself/);
  assert.match(alerts[0].texts.he, /נעול ל-15 דקות/);
  h.clock.ms += 14 * MIN;
  assert.match((await h.totp(h.ask(), h.code())).json.error, /works again in 1 min/);
  const again = new TwoFactorStore(h.path, { now: h.now });
  again.load();
  assert.equal(again.isLockedOut(), true, 'a restart does not end it');
  assert.equal(again.verifyFactor({ kind: 'totp', code: h.code() }).status, 429);
  h.clock.ms += MIN;
  assert.equal(again.isLockedOut(), false);
  assert.equal((await h.totp(h.ask(), h.code())).status, 200, 'no terminal needed');
});

test('a lock that an earlier version wrote ends too, and a wrong clock cannot make one longer', async (t) => {
  const h = await setup(t);
  const doc = JSON.parse(readFileSync(h.path, 'utf8'));
  const load = (lockout) => {
    writeFileSync(h.path, JSON.stringify({ ...doc, lockout }), { mode: 0o600 });
    const s = new TwoFactorStore(h.path, { now: h.now });
    s.load();
    return s;
  };
  const old = load({ failedAttempts: 5, windowStartMs: h.clock.ms, lockedHard: true, lockedAt: h.clock.ms - MIN });
  const wrong = load({ lockedUntil: h.clock.ms + 1000 * MIN });
  assert.deepEqual([old.isLockedOut(), wrong.isLockedOut()], [true, true]);
  h.clock.ms += 14 * MIN;
  assert.deepEqual([old.isLockedOut(), wrong.isLockedOut()], [false, true]);
  h.clock.ms += MIN;
  assert.equal(wrong.isLockedOut(), false);
});

test('an unknown passkey locks only the request it was sent for', async (t) => {
  const h = await setup(t);
  const bad = h.ask();
  const other = h.ask();
  for (let i = 0; i < 6; i++) {
    const r = await h.post(`${bad.url}/verify`, { kind: 'passkey', credentialId: `nobody${i}` });
    assert.equal(r.status, i < 4 ? 401 : 429);
  }
  assert.equal(h.engine.getPending(bad.id).status, 'locked');
  assert.equal((await h.totp(bad, h.code())).status, 429, 'also with a right code');
  assert.equal(h.store.isLockedOut(), false);
  assert.equal((await h.totp(other, h.code())).status, 200);
});

test('guessing codes: at most 20 wrong ones in a day, whatever the pace and also after a right one', async (t) => {
  const alerts = [];
  const h = await setup(t, { server: { onSecurityAlert: (a) => alerts.push(a) } });
  const start = h.clock.ms;
  let wrong = 0;
  // Four tries, then a pause that is long enough for the short counter; the owner logs in between.
  for (let round = 0; round < 8; round++) {
    for (let i = 0; i < 4; i++) if (h.store.verifyFactor({ kind: 'totp', code: '000000' }).status === 401) wrong++;
    h.clock.ms += 16 * MIN;
    if (round === 1) assert.equal(h.store.verifyFactor({ kind: 'totp', code: h.code() }).ok, true);
  }
  assert.equal(wrong, 20);
  const r = await h.totp(h.ask(), h.code());
  assert.equal(r.status, 429);
  assert.match(r.json.error, /last 24 hours; use a passkey/);
  h.clock.ms = start + 24 * 60 * MIN + 1;
  assert.equal((await h.totp(h.ask(), h.code())).status, 200);
  // The owner hears of the twentieth, and the reset ends this limit too.
  h.store.resetLockout();
  for (let i = 0; i < 20; i++) {
    await h.totp(h.ask(), '000000');
    h.clock.ms += 6 * MIN;
  }
  assert.match(alerts.at(-1).texts.en, /codes from the app are refused for up to 24 hours/);
  h.store.resetLockout();
  assert.equal((await h.totp(h.ask(), h.code())).status, 200);
});

/** The admin routes of a real broker around the store of `h`, as the terminal command uses them. */
async function admin(t, h) {
  const vault = new LocalAesVault(join(h.dir, 'v.enc'), { kdf: { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 } });
  const broker = new BrokerCore({
    policy: parseAndValidatePolicy(`version: 1\nowners: ["whatsapp:10000000001"]\nvault: {backend: local-aes, path: ${join(h.dir, 'v.enc')}, unlock: sealed}\nactions: {}\nprofiles: {}\n`),
    vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(h.dir, 'staging'), twoFactorStore: h.store, approvalEngine: h.engine, auth2faServer: h.web,
    enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, onNotice: (n) => h.notices.push(n), now: h.now,
  });
  h.notices = [];
  t.after(() => broker.shutdown());
  h.broker = broker;
  h.cli = async (args, { answer, onText, wait }) => {
    const out = [];
    const code = await runAdminCli(args, {
      requestFn: (method, path, body) => broker.handleAdminRequest(method, path, body), pollMs: 5, readSecret: async () => { await wait?.(); return answer; },
      stdout: (s) => { out.push(s); onText?.(s); }, stderr: (s) => out.push(s),
    });
    return { code, text: out.join('') };
  };
}

test('a passkey link alone adds nothing: the admin confirms the id, and the owner is told', async (t) => {
  const h = await setup(t);
  const origin = h.base.replace('127.0.0.1', 'localhost');
  h.web.updateConfig({ origin });
  await admin(t, h);
  const flags = ['--label', 'yubi', '--origin', origin];
  const enroll = async (answer, key) => {
    let page;
    let posted;
    const r = await h.cli(['2fa', 'enroll-passkey', ...flags], {
      answer, wait: () => posted, // the admin answers after everything below
      onText: (s) => {
        const link = /http\S+\/2fa\/enroll\/([0-9a-f]{64})/.exec(s);
        if (!link) return;
        const view = h.store.getPasskeyEnrollmentView(link[1]);
        posted = h.post(`${link[0]}/finish`, key.create(view)).then(async (x) => {
          page = x;
          h.link = link[0];
          h.second = await h.post(`${link[0]}/finish`, softPasskey('second').create(view));
          h.approves = await (async () => {
            const req = h.ask();
            const v = h.engine.get2faChallengeViewByToken(req.url.slice(-64));
            return h.post(`${req.url.replace('127.0.0.1', 'localhost')}/verify`, key.get({ challenge: v.webauthnChallenge, origin, rpId: 'localhost' }));
          })();
        });
      },
    });
    return { ...r, page };
  };
  // Somebody else used the link: the page of the owner shows an error, so the admin says no.
  const stranger = softPasskey('stranger');
  const no = await enroll('no', stranger);
  assert.equal(no.page.json.status, 'waiting');
  assert.equal(no.code, 1);
  assert.match(no.text, /Never paste this link into a chat/);
  assert.ok(no.text.includes(`\n${stranger.credentialId}\n`), 'the terminal shows the id that the page shows');
  assert.equal(no.page.json.credentialId, stranger.credentialId);
  assert.match(h.second.json.error, /used already/);
  assert.equal(h.approves.status, 401, 'it approves nothing while it waits');
  assert.equal(h.store.summary().passkeyCount, 0);
  assert.equal(h.notices.length, 0);

  const own = softPasskey('own');
  const yes = await enroll('yes', own);
  assert.equal(yes.code, 0);
  assert.deepEqual(h.store.summary().passkeys.map((p) => p.credentialId), [own.credentialId]);
  const [n] = h.notices;
  assert.match(n.texts.en, /a new passkey was added for 2FA: ⁨yubi⁩[^]*If this was not you/);
  assert.match(n.texts.he, /נוסף מפתח גישה/);
  assert.doesNotMatch(JSON.stringify(n), /2fa\/enroll|[0-9a-f]{64}/, 'no link in it');
  assert.match(await (await fetch(h.link)).text(), /used already/);
});

test('a passkey that nobody confirms expires with its link', async (t) => {
  const h = await setup(t);
  const begun = h.store.beginPasskeyEnrollment({ origin: 'http://localhost:9443' });
  const key = softPasskey();
  h.store.completePasskeyEnrollment(begun.enrollToken, key.create(begun));
  assert.throws(() => h.store.confirmPasskeyEnrollment({ enrollmentId: begun.enrollmentId, credentialId: 'other' }), /not the id/);
  h.clock.ms += 10 * MIN + 1;
  assert.deepEqual(h.store.passkeyEnrollmentStatus(begun.enrollmentId), { status: 'gone' });
  assert.throws(() => h.store.confirmPasskeyEnrollment({ enrollmentId: begun.enrollmentId, credentialId: key.credentialId }), /no passkey waits/);
  assert.equal(h.store.summary().passkeyCount, 0);
  await admin(t, h);
  h.web.updateConfig({ origin: h.base.replace('127.0.0.1', 'localhost') });
  await assert.rejects(h.cli(['2fa', 'enroll-passkey', '--origin', h.web.effectiveOrigin], { answer: 'yes', onText: () => { h.clock.ms += 11 * MIN; } }), /the link expired before a passkey was made/);
});

test('a new authenticator app is told to the owner, without its seed', async (t) => {
  const h = await setup(t);
  await admin(t, h);
  const cli = await h.broker.handleAdminRequest('POST', '/admin/2fa/enroll-totp', { label: 'phone 2' });
  const seed = cli.json.secretBase32;
  const r = await h.broker.handleAdminRequest('POST', '/admin/2fa/confirm-totp', { enrollmentId: cli.json.enrollmentId, code: computeTotp(base32Decode(seed), Math.floor(h.clock.ms / 30_000)) });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  assert.match(h.notices[0].texts.en, /a new authenticator app was added for 2FA: ⁨phone 2⁩/);
  assert.match(h.notices[0].texts.he, /אפליקציית קודים/);
  assert.ok(!JSON.stringify(h.notices).includes(seed));
});

test('a passkey link in a message does not reach the agent, in any form', () => {
  const link = `https://box.example.ts.net:9443/2fa/enroll/${'ab'.repeat(32)}`;
  assert.doesNotMatch(maskApprovalCodes(`see ${link}`), /abab/);
  const guard = new DropLinkRegistry();
  const plain = guard.scan(`use ${link} please`);
  assert.deepEqual([plain.masked, plain.residual, plain.candidates], ['use [secret drop link removed] please', false, []]);
  assert.doesNotMatch(guard.scan(`x ${encodeURIComponent(link)}`).masked, /abab/);
  for (const split of [link.replace('/enroll', '/enr\noll'), link.slice(0, -20) + '\n' + link.slice(-20), link.replace('enroll', 'en​roll')]) assert.equal(guard.scan(split).residual, true, JSON.stringify(split));
  assert.equal(guard.scan(`the page /2fa/enroll/ and ${'ab'.repeat(32)}`).residual, false);
});
