// The 2FA page and its factors: what the page says, who may add a factor, and what wrong answers lock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ApprovalEngine, TwoFactorStore, base32Decode, computeTotp } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { TunnelManager } from '../src/broker/web/tunnels.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { DropLinkRegistry } from '../src/plugin/drop-guard.mjs';
import { maskApprovalCodes } from '../src/plugin/swipe-answers.mjs';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import { fakeServeStatus, makeTempDir, sha256Hex } from './helpers/index.mjs';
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
  assert.match(alerts[0].texts.he, /ה-2FA נעול\. זמן שנשאר: 15 דקות/);
  assert.doesNotMatch(alerts[0].texts.en, /passkey/);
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
  assert.match(r.json.error, /last 24 hours; codes work again in 22 hours\. Until then: angelia-secrets-admin 2fa reset-lockout/);
  h.clock.ms = start + 24 * 60 * MIN + 1;
  assert.equal((await h.totp(h.ask(), h.code())).status, 200);
  // The owner hears of the twentieth, and the reset ends this limit too.
  h.store.resetLockout();
  for (let i = 0; i < 20; i++) {
    await h.totp(h.ask(), '000000');
    h.clock.ms += 6 * MIN;
  }
  assert.match(alerts.at(-1).texts.en, /codes from the app are refused for the next 23 hours\. You have no passkey, so until then nothing can be approved with 2FA/);
  h.store.resetLockout();
  assert.equal((await h.totp(h.ask(), h.code())).status, 200);
});

test('the lock message and the status say what is true: is there a passkey, and when each lock ends', async (t) => {
  const alerts = [];
  const h = await setup(t, { server: { onSecurityAlert: (a) => alerts.push(a) } });
  const wrong = () => h.totp(h.ask(), '000000');
  assert.deepEqual([h.store.summary().wrongCodes24h, h.store.summary().wrongCodes24hLimit, h.store.summary().codesRefusedUntil], [0, 20, undefined]);
  const start = h.clock.ms;
  // Four links with five tries each, as fast as the short lock allows.
  for (let i = 0; i < 20; i++) {
    if (i > 0 && i % 5 === 0) h.clock.ms += 15 * MIN;
    await wrong();
  }
  const { texts } = alerts.at(-1);
  assert.match(texts.en, /refused for the next 24 hours\. You have no passkey, so until then nothing can be approved/);
  assert.doesNotMatch(texts.en, /still works|works again/);
  assert.match(texts.he, /זמן שנשאר: 24 שעות\. לא נרשם מפתח גישה/);
  const s = h.store.summary();
  assert.equal(s.lockedUntil, new Date(h.clock.ms + 15 * MIN).toISOString());
  assert.equal(s.codesRefusedUntil, new Date(start + 24 * 60 * MIN).toISOString(), 'the oldest wrong code is a day old then');
  assert.equal(s.wrongCodes24h, 20);
  h.clock.ms = Date.parse(s.codesRefusedUntil) - 1;
  assert.equal(h.store.verifyFactor({ kind: 'totp', code: h.code() }).status, 429);
  h.clock.ms += 1;
  assert.equal(h.store.summary().codesRefusedUntil, undefined);
  assert.equal(h.store.verifyFactor({ kind: 'totp', code: h.code() }).ok, true, 'it ends when the status said');

  // With a passkey: it waits for the short lock, or works at once when there is none.
  h.store.resetLockout();
  const begun = h.store.beginPasskeyEnrollment({ origin: 'http://localhost:9443' });
  const key = softPasskey('own');
  h.store.completePasskeyEnrollment(begun.enrollToken, key.create(begun));
  h.store.confirmPasskeyEnrollment({ enrollmentId: begun.enrollmentId, credentialId: key.credentialId });
  for (let i = 0; i < 20; i++) {
    if (i > 0 && i % 5 === 0) h.clock.ms += 15 * MIN;
    await wrong();
  }
  assert.match(alerts.at(-1).texts.en, /refused for the next 24 hours\. A passkey works again in 15 minutes\./);
  assert.match(alerts.at(-1).texts.he, /יחזור לעבוד בעוד 15 דקות/);
  h.store.resetLockout();
  for (let i = 0; i < 20; i++) {
    h.clock.ms += 6 * MIN;
    await wrong();
  }
  assert.match(alerts.at(-1).texts.en, /refused for the next 23 hours\. A passkey still works\./);
  assert.match(alerts.at(-1).texts.he, /עדיין עובד/);
});

test('a clock that is set back while the broker runs makes no lock longer', async (t) => {
  const h = await setup(t);
  const wrong = (n) => { for (let i = 0; i < n; i++) h.store.verifyFactor({ kind: 'totp', code: '000000' }); };
  wrong(5);
  h.clock.ms -= 2 * 24 * 60 * MIN;
  assert.equal(h.store.isLockedOut(), true);
  h.clock.ms += 14 * MIN;
  assert.equal(h.store.isLockedOut(), true);
  h.clock.ms += MIN;
  assert.equal(h.store.isLockedOut(), false, '15 minutes from the change, not two days');
  // The limit of the day the same: 24 hours from the change, at most.
  h.store.resetLockout();
  for (let i = 0; i < 4; i++) {
    wrong(5);
    h.clock.ms += 15 * MIN;
  }
  h.clock.ms -= 2 * 24 * 60 * MIN;
  const until = h.store.summary().codesRefusedUntil;
  assert.equal(until, new Date(h.clock.ms + 24 * 60 * MIN).toISOString());
  h.clock.ms += 60 * MIN;
  assert.equal(h.store.summary().codesRefusedUntil, until, 'the end does not move on with the clock');
  h.clock.ms = Date.parse(until);
  assert.equal(h.store.verifyFactor({ kind: 'totp', code: h.code() }).status === 429, false);
});

/** The admin routes of a real broker around the store of `h`, as the terminal command uses them. */
async function admin(t, h, { policy = '', tunnelManager = undefined, web = h.web } = {}) {
  const vault = new LocalAesVault(join(h.dir, 'v.enc'), { kdf: { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 } });
  await vault.create('pass-for-tests');
  const script = join(h.dir, 'a.sh');
  const bytes = '#!/bin/sh\necho ok\n';
  writeFileSync(script, bytes, { mode: 0o700 });
  h.policyPath = join(h.dir, 'policy.yaml');
  h.policyText = (more) => `version: 1
owners: ["whatsapp:10000000001"]
vault: {backend: local-aes, path: ${join(h.dir, 'v.enc')}, unlock: sealed}
actions:
  mail: {script: ${script}, sha256: ${sha256Hex(bytes)}, secrets: [], inject: stdin, approval: [ask]}
profiles:
  ops: {allow_actions: [mail], chats: ["whatsapp:10000000009"]}
${more}`;
  writeFileSync(h.policyPath, h.policyText(policy), { mode: 0o600 });
  const broker = new BrokerCore({
    policy: parseAndValidatePolicy(h.policyText(policy)), policyPath: h.policyPath, policyLoadOpts: { enforceOwnership: false, forbidGit: false }, tunnelManager,
    vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(h.dir, 'staging'), twoFactorStore: h.store, approvalEngine: h.engine, auth2faServer: web,
    allowSameUidFallback: true, allowNoCgroup: true, enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, onNotice: (n) => h.notices.push(n), now: h.now,
  });
  h.notices = [];
  t.after(() => broker.shutdown());
  h.broker = broker;
  h.cli = async (args, { answer, piped = answer, onText, wait, ...more }) => {
    const out = [];
    const code = await runAdminCli(args, {
      requestFn: (method, path, body) => broker.handleAdminRequest(method, path, body), pollMs: 5, hasTerminal: () => true, readSecret: async ({ useStdin }) => { await wait?.(); return useStdin ? piped : answer; }, ...more,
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

test('a yes from stdin adds no passkey: only an answer in a terminal, after its id is shown, counts', async (t) => {
  const h = await setup(t);
  h.web.updateConfig({ origin: h.base.replace('127.0.0.1', 'localhost') });
  await admin(t, h);
  const args = ['2fa', 'enroll-passkey', '--stdin', '--origin', h.web.effectiveOrigin];
  let posted;
  const onText = (s) => {
    const link = /http\S+\/2fa\/enroll\/([0-9a-f]{64})/.exec(s);
    if (link) posted = h.post(`${link[0]}/finish`, softPasskey('stranger').create(h.store.getPasskeyEnrollmentView(link[1])));
  };
  const r = await h.cli(args, { answer: 'no', piped: 'yes', onText, wait: () => posted });
  assert.equal(r.code, 1);
  assert.equal(h.store.summary().passkeyCount, 0);
  posted = null;
  await assert.rejects(h.cli(args, { answer: 'yes', piped: 'yes', onText, hasTerminal: () => false }), /nothing was added: [^]*run it in a terminal/);
  assert.equal(posted, null, 'and no link is made');
  // The command itself, in a session without a terminal.
  const child = spawn(process.execPath, [fileURLToPath(new URL('../bin/angelia-secrets-admin.mjs', import.meta.url)), '--socket', join(h.dir, 'none.sock'), ...args], { detached: true, stdio: ['pipe', 'pipe', 'pipe'] });
  let said = '';
  child.stderr.on('data', (c) => { said += c; });
  child.stdin.on('error', () => {});
  child.stdin.end('yes\n');
  const [code] = await once(child, 'close');
  assert.notEqual(code, 0);
  assert.match(said, /nothing was added: [^]*run it in a terminal/);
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

const MAIL_2FA = 'approval_levels:\n  actions: {mail: 2fa}\n';
const run = (h) => h.broker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:10000000009', action: 'mail', args: [] });
const edit = (h, level) => h.broker.handleAgentRequest('POST', '/owner/policy', { ownerId: 'whatsapp:10000000001', op: 'set', kind: 'action', name: 'mail', level });
const reload = (h, more) => {
  writeFileSync(h.policyPath, h.policyText(more), { mode: 0o600 });
  return h.broker.handleAdminRequest('POST', '/admin/reload-policy', {});
};

test('the level 2fa needs a factor: refused from the chat and at a reload; an old policy loads, warns and refuses', async (t) => {
  const h = await setup(t);
  h.store = new TwoFactorStore(join(h.dir, 'empty.json'));
  await admin(t, h);
  const chat = await edit(h, '2FA');
  assert.equal(chat.status, 400);
  assert.match(chat.json.error, /2fa cannot work here: no passkey and no authenticator app is enrolled/);
  const again = await reload(h, MAIL_2FA);
  assert.equal(again.status, 400);
  assert.match(again.json.error, /2fa cannot work here \(level of action mail\): no passkey/);
  assert.equal((await run(h)).status, 202, 'the policy before it stays in force');

  const old = await setup(t);
  old.store = new TwoFactorStore(join(old.dir, 'empty.json'));
  await admin(t, old, { policy: MAIL_2FA });
  old.broker.reportTwoFactor();
  assert.match(old.notices[0].texts.en, /asks for 2FA \(⁨level of action mail⁩\), and that cannot work: no passkey/);
  assert.match(old.notices[0].texts.he, /לא נרשם מפתח גישה/);
  const r = await run(old);
  assert.equal(r.status, 403);
  assert.match(r.json.error, /with 2FA, and that does not work here: no passkey/);
  assert.equal(old.notices.length, 1, 'no message that nobody can answer');
  assert.equal((await reload(old, `${MAIL_2FA}money_hosts: [a.example]\n`)).status, 200, 'another change of that policy still loads');
  const { json } = await old.broker.handleAgentRequest('GET', '/config-summary');
  assert.match(json.twoFactorProblem, /asks for 2FA \(level of action mail\), but no passkey/);

  const good = await setup(t);
  await admin(t, good);
  assert.equal((await edit(good, '2fa')).status, 200);
  assert.deepEqual((await run(good)).json.required, ['ask-2fa']);
});

test('Tailscale Funnel on the port of the 2FA page: no request goes out, and no answer counts', async (t) => {
  const h = await setup(t);
  const transport = 'transport: {tailnet_origin: "https://box.example.ts.net:9443", rp_id: box.example.ts.net}\n';
  let port = null;
  const tunnelManager = new TunnelManager({ tailscaleBin: '/opt/tailscale', execFileFn: async () => fakeServeStatus(port)() });
  await admin(t, h, { policy: `${MAIL_2FA}${transport}`, tunnelManager });
  const req = h.ask();
  port = 9443;
  const r = await run(h);
  assert.equal(r.status, 403);
  assert.match(r.json.error, /the 2FA page is closed: [^]*port 9443: Tailscale Funnel must not be enabled/);
  assert.match((await h.totp(req, h.code())).json.error, /Funnel must not be enabled/);
  assert.equal(h.engine.getPending(req.id).status, 'pending');
  port = 443;
  assert.equal((await h.totp(req, h.code())).status, 200, 'another port does not matter');
  const byHeader = await fetch(req.url, { headers: { 'tailscale-funnel-request': '?1' } });
  assert.equal(byHeader.status, 403);

  const broken = await setup(t);
  await admin(t, broken, { policy: `${MAIL_2FA}${transport}`, tunnelManager: new TunnelManager({ tailscaleBin: '/opt/tailscale', execFileFn: async () => { throw new Error('no answer'); } }) });
  assert.match((await run(broken)).json.error, /the 2FA page is closed: [^]*no answer/, 'not known is not open');
});
