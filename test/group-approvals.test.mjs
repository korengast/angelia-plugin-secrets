// Approvals of one profile in its own chat, which may be a group, and the approval time of one action. A real broker
// on its socket, the real plugin, and a stand-in for the core that follows the contract of its reply seam.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { LoginPageStore } from '../src/broker/login-pages.mjs';
import { applyPolicyEdit, assertPinsKept, summarizePolicy } from '../src/broker/policy-edit.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { checkSecretsConfig, profileChatProblem } from '../src/plugin/checks.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { holdsApprovalSecret } from '../src/plugin/swipe-answers.mjs';
import { makeTempDir, sha256Hex } from './helpers/index.mjs';

const PHONE = '15550100001';
const LID = '11111111111111';
const OTHER = '15550100002';
const OWNER = `whatsapp:${PHONE}`;
const GROUP = 'whatsapp:120363000000000001@g.us';
const GROUP2 = 'whatsapp:120363000000000002@g.us';
const PASS = 'Fake-Master-Pass-17';
const KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const CODE_RE = /[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}/;
const pause = (ms) => new Promise((r) => { setTimeout(r, ms); });
const until = async (ok, what) => { for (let n = 0; n < 1000; n++) { if (ok()) return; await pause(5); } assert.fail(`waited for: ${what}`); };

const PROBE = `#!${process.execPath}
process.stdin.resume();
process.stdin.on('end', () => process.stdout.write(JSON.stringify({ ok: true }) + '\\n'));
`;

const ENTRIES = [
  { Title: 'Site', UserName: 's', URL: 'https://site.example' },
  { Title: 'Bank-Demo', UserName: 'l', URL: 'https://www.discountbank.co.il' },
  { Title: 'Tagged', UserName: 't', URL: 'https://tagged.example', tags: ['money'] },
  { Title: 'Twin', UserName: 'one', URL: 'https://twin.example' },
  { Title: 'Twin', UserName: 'two', URL: 'https://twin.example' },
  { Title: 'NoSite', UserName: 'n', URL: '' },
  { Title: 'API_KEY', UserName: '', URL: 'https://api.example' },
  { Title: 'PAY_KEY', UserName: '', URL: 'https://api.paypal.com' },
];

async function makeVault(path) {
  const v = new KdbxVault(path, { kdf: KDF });
  await v.create(PASS);
  v.lock();
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(PASS));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  for (const { tags, ...fields } of ENTRIES) {
    const e = db.createEntry(db.getDefaultGroup());
    for (const [k, x] of Object.entries(fields)) e.fields.set(k, x);
    e.fields.set('Password', kdbxweb.ProtectedValue.fromString('pw'));
    if (tags) e.tags = tags;
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 });
}

const action = (script, extra) => `    script: ${script}\n    sha256: ${sha256Hex(PROBE)}\n    inject: stdin\n${extra}`;
const ANY = 'allow_args: ["[^\\\\x00-\\\\x1f]{1,200}"]';

/** `chat`: the new key of the profile ops; `ttl`: the new key of the action deploy. */
const policyText = (dir, script, { chat = GROUP, ttl = null, top = '', levels = '', deploy = '', login = '', transport = '' } = {}) => `version: 1
owners: ["${OWNER}", "whatsapp:${LID}"]
vault: {backend: kdbx, path: ${join(dir, 'v.kdbx')}, unlock: sealed, read_only: true}
${transport}${top}actions:
  deploy:
${action(script, `    secrets: [API_KEY]\n    ${ANY}\n    approval: ask\n${ttl === null ? '' : `    approval_ttl_seconds: ${ttl}\n`}${deploy}`)}
  pay:
${action(script, `    secrets: [PAY_KEY]\n    ${ANY}\n    approval: ask\n`)}
  strong:
${action(script, `    secrets: [API_KEY]\n    ${ANY}\n    approval: ask-2fa\n`)}
  login:
${action(script, `    entry_arg: 0\n    host_arg: 1\n    secrets: ["$ENTRY#Password"]\n    ${ANY}\n    approval: ask\n${login}`)}
  use-entry:
${action(script, `    entry_arg: 0\n    secrets: ["$ENTRY#Password"]\n    ${ANY}\n    approval: ask\n`)}
profiles:
  ops:
    allow_actions: [deploy, pay, strong, login, use-entry]
    chats: ["${GROUP}"]
${chat ? `    approval_chat: "${chat}"\n` : ''}  me:
    allow_request: true
    chats: ["${OWNER}"]
  home:
    allow_actions: [deploy]
    chats: ["${GROUP2}"]
${levels}`;

async function setup(t, { policy = {}, features = ['reply-handler'], route = {}, profile = {}, homeProfile = {}, routes = null, limits = {}, approvalChat = OWNER } = {}) {
  const dir = makeTempDir(t);
  await makeVault(join(dir, 'v.kdbx'));
  const script = join(dir, 'probe.cjs');
  writeFileSync(script, PROBE, { mode: 0o700 });
  const parsed = parseAndValidatePolicy(policyText(dir, script, policy));
  const vault = createVaultFromPolicy(parsed, { kdf: KDF });
  await vault.open(PASS);
  const h = { sent: [], logs: [], tracked: new Map(), n: 0, skip: 0, dir, script, fail: null, slow: 0 };
  h.engine = new ApprovalEngine({ now: () => Date.now() + h.skip, twoFactorStore: { hasEnrolledFactors: () => true, summary: () => ({}) } });
  h.broker = new BrokerCore({
    policy: parsed, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'), platform: 'linux',
    approvalEngine: h.engine, loginPages: new LoginPageStore(null), audit: new AuditLogger(join(dir, 'audit.jsonl')),
    twoFactorStore: { hasEnrolledFactors: () => true, summary: () => ({}) }, auth2faServer: { baseUrl: 'https://box.example' },
    enforceRootOwnership: false, enforceRootSocketParent: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, allowSameUidFallback: true, allowNoCgroup: true,
  });
  const agent_socket = join(dir, 'agent.sock');
  const servers = await h.broker.startSocketServers({ agentSocket: agent_socket, adminSocket: join(dir, 'admin.sock') });
  const config = { mode: 'broker', agent_socket, ...(approvalChat ? { approval_chat: approvalChat } : {}), owners: [OWNER, `whatsapp:${LID}`] };
  const cfg = h.cfg = {
    plugins: { secrets: { enabled: true, config } }, profiles: { me: {}, ops: profile, home: homeProfile },
    routes: routes ?? [
      { platform: 'whatsapp', chat: PHONE, profile: 'me', owners: [PHONE] },
      { platform: 'whatsapp', chat: GROUP.slice(9), profile: 'ops', owners: [PHONE, LID, OTHER], ...route },
      { platform: 'whatsapp', chat: GROUP2.slice(9), profile: 'home', owners: [PHONE] },
    ],
  };
  const start = async () => {
    h.api = {};
    h.tracked.clear(); // the core keeps the ids in memory only
    registerWithTestOverridesForTests({
      features: ['private-paths', 'cli-call', ...features], stateDir: dir, cfg, config, log: (l) => h.logs.push(l),
      onStart: (fn) => { h.start = fn; }, onStop: (fn) => { h.stop = fn; }, registerChatCommand: (c) => { h.command = c; },
      registerReplyHandler: (x) => { h.handler = x; }, registerApiRoute: (r) => { h.api[r.path] = r; }, registerConfigChecker: (fn) => { h.check = fn; },
      registerTurnHook: () => {}, registerStatusProvider: () => {},
    }, { swipeLimits: limits });
    await h.start({ send: async (key, text, o) => {
      const why = h.fail?.(key, o);
      if (why) throw new Error(why);
      const id = `m${++h.n}`;
      h.sent.push({ key, text, id });
      if (!o.trackReplies) return undefined;
      h.tracked.set(`${key}\n${id}`, true);
      return { ids: [id] };
    } });
  };
  await start();
  h.restart = async () => { await h.stop(); await start(); };
  t.after(async () => { await h.stop(); await h.broker.shutdown(); await servers.close(); });
  h.run = async (action, args = [], body = {}, key = GROUP) => {
    let out;
    await h.api['/plugins/secrets/run'].handler({ who: { kind: 'chat', key }, token: 'x', body: { action, args, ...body }, json: (j, http = 200) => { out = { ...j, http }; } });
    return out;
  };
  /** One request; its answer to the agent, and the messages that went out for it. */
  h.ask = async (action = 'deploy', args = ['now'], key = GROUP) => {
    const from = h.sent.length;
    const r = await h.run(action, args, {}, key);
    return { r, id: r.approvalId, msgs: h.sent.slice(from), msg: h.sent.at(-1), done: () => h.run(action, args, { approvalId: r.approvalId, waitMs: 10_000 }, key) };
  };
  /** A reply in a chat, as the core hands it over; null: not one of the plugin's, so a message for the agent. */
  h.reply = async (msg, text, { sender = PHONE, key = msg.key, isOwner = true, ...inbound } = {}) => {
    if (!h.tracked.has(`${key}\n${msg.id}`) || !isOwner) return null;
    const lines = [];
    const isGroup = key.endsWith('@g.us');
    const got = await h.handler.run({
      key, messageId: msg.id, text, isOwner, inbound: Object.freeze({ platform: 'whatsapp', chat: key.slice(9), sender, isGroup, ...inbound }),
      reply: async (l) => { lines.push(l); h.sent.push({ key, text: l }); },
    });
    return got === true ? lines.join('|') : null;
  };
  h.command_ = async (args) => {
    let out;
    await h.command.run({ args, key: OWNER, isOwner: true, inbound: { platform: 'whatsapp', chat: PHONE, sender: PHONE, isGroup: false }, reply: async (x) => { out = x; } });
    return out;
  };
  /** Any request makes the plugin fetch what waits at the broker. */
  h.flush = () => h.api['/plugins/secrets/request'].handler({ who: { kind: 'chat', key: OWNER }, token: 'x', body: { target: 'X' }, json: () => {} });
  h.code = (id) => h.engine.noticeFor(id).reply.code;
  /** Point 3: nothing that went to a group has a code or a 2FA link. */
  h.clean = () => {
    for (const s of h.sent.filter((x) => x.key.endsWith('@g.us'))) {
      assert.doesNotMatch(s.text, CODE_RE, s.text);
      assert.doesNotMatch(s.text, /\/secret (?:approve|deny)|\/2fa\/|2fa-token|https?:\/\/box/, s.text);
      assert.equal(holdsApprovalSecret(s.text), false);
    }
  };
  return h;
}

test('a request goes to the profile\'s group, with no code, and the owner\'s swipe runs it once', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  assert.equal(a.r.status, 'approval_required', JSON.stringify(a.r));
  assert.doesNotMatch(JSON.stringify(a.r), CODE_RE);
  assert.deepEqual(a.msgs.map((m) => m.key), [GROUP], 'the group only');
  assert.match(a.msg.text, /wants to run[^]*deploy[^]*text from the agent[^]*now[^]*\nSwipe and answer yes or no \(5 minutes\)$/);
  assert.match(await h.reply(a.msg, 'yes', { id: 'w1' }), /^Approved: /);
  assert.equal((await a.done()).ok, true);
  assert.match(await h.reply(a.msg, 'yes', { id: 'w2' }), /already has an answer/);
  const b = await h.ask();
  assert.match(await h.reply(b.msg, 'לא'), /^Refused: /);
  assert.equal((await b.done()).status, 'denied');
  h.clean();
});

test('Hebrew: the group has its own language', async (t) => {
  const h = await setup(t, { profile: { language: 'he' } });
  const a = await h.ask();
  assert.match(a.msg.text, /החלק וענה כן או לא \(5 דקות\)$/);
  assert.match(await h.reply(a.msg, 'אולי'), /שום דבר לא אושר/);
  assert.match(await h.reply(a.msg, 'כן', { sender: OTHER }), /רק בעלים של הכספת/);
  assert.match(await h.reply(a.msg, 'כן'), /^אושר: /);
  h.clean();
});

test('who counts: the owner by phone or by lid; never another owner of the route, a member, a held or relayed message', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  for (const x of [{ sender: OTHER }, { sender: '22222222222222', senderJid: '22222222222222@lid' }, { heldAt: 1 }, { origin: 'x' }, { surface: 'app' }, { platform: 'telegram' }]) {
    assert.match(await h.reply(a.msg, 'yes', x), /^Nothing was approved\. Only an owner of the vault can answer\.$/, JSON.stringify(x));
  }
  assert.equal(await h.reply(a.msg, 'yes', { sender: OTHER, isOwner: false }), null);
  assert.equal(h.engine.getPending(a.id).status, 'pending');
  assert.match(await h.reply(a.msg, 'yes', { sender: LID, senderJid: `${LID}@lid` }), /^Approved/);
  const b = await h.ask();
  assert.match(await h.reply(b.msg, 'yes', { sender: `${PHONE}@s.whatsapp.net` }), /^Approved/);
  h.clean();
});

test('an owner whose id is in the lists only as ...@lid', async (t) => {
  const h = await setup(t);
  h.cfg.plugins.secrets.config.owners.splice(1, 1, `whatsapp:${LID}@lid`);
  h.broker.policy.owners.splice(1, 1, `whatsapp:${LID}@lid`);
  const a = await h.ask();
  assert.match(await h.reply(a.msg, 'yes', { sender: LID }), /Only an owner/, 'digits alone do not prove a lid');
  assert.match(await h.reply(a.msg, 'yes', { sender: LID, senderJid: `${LID}@lid` }), /^Approved/);
});

test('a plain yes, a yes to another message, and a yes to an older request do nothing to this one', async (t) => {
  const h = await setup(t);
  const old = await h.ask('deploy', ['one']);
  assert.match(await h.reply(old.msg, 'no'), /^Refused/);
  const a = await h.ask('deploy', ['two']);
  assert.equal(await h.reply({ key: GROUP, id: 'plain' }, 'yes'), null, 'no message of the plugin: it goes on as a message');
  assert.equal(await h.reply({ key: GROUP2, id: a.msg.id }, 'yes'), null, 'another chat');
  assert.match(await h.reply(old.msg, 'yes'), /already has an answer/);
  assert.match(await h.reply(a.msg, 'yes 2'), /answer only yes or no/);
  assert.match(await h.reply(a.msg, 'yes, but later'), /answer only yes or no/);
  assert.equal(h.engine.getPending(a.id).status, 'pending');
  h.skip = 6 * 60_000;
  assert.match(await h.reply(a.msg, 'yes'), /^Too late: this request has ended/);
  h.clean();
});

test('money, 2FA, unknown sites, user names and another profile stay in the private chat', async (t) => {
  for (const [why, action, args, policy = {}, key = GROUP] of /** @type {any[]} */ ([
    ['a bank site', 'login', ['Bank-Demo', 'www.discountbank.co.il']],
    ['a money tag', 'login', ['Tagged', 'tagged.example']],
    ['money_hosts', 'login', ['Site', 'site.example'], { top: 'money_hosts: [site.example]\n' }],
    ['a named level does not change that', 'login', ['Bank-Demo', 'www.discountbank.co.il'], { levels: 'approval_levels: {default: every, entries: {"Bank-Demo": "window:8h"}}\n' }],
    ['a stored key of a payment site', 'pay', ['now']],
    ['a bank in an argument', 'deploy', ['--to=https://paypal.com/x']],
    ['a bank in an encoded argument', 'deploy', ['u=https%3A%2F%2Fpaypal.com']],
    ['an entry with no site', 'use-entry', ['NoSite']],
    ['several entries with user names', 'login', ['Twin', 'twin.example']],
    ['2FA of the action', 'strong', ['now']],
    ['2FA of the level', 'deploy', ['now'], { levels: 'approval_levels: {actions: {deploy: 2fa}}\n' }],
    ['another profile', 'deploy', ['now'], {}, GROUP2],
    ['no key in the policy', 'deploy', ['now'], { chat: null }],
  ])) {
    await t.test(why, async (t2) => {
      const h = await setup(t2, { policy });
      const a = await h.ask(action, args, key);
      assert.equal(a.r.status, 'approval_required', JSON.stringify(a.r));
      assert.deepEqual(a.msgs.map((m) => m.key), [OWNER]);
      assert.doesNotMatch(a.msg.text, /Asked here/, 'it is no failure of the group');
    });
  }
  const h = await setup(t);
  for (const [action, args] of [['login', ['Site', 'site.example']], ['use-entry', ['Site']]]) assert.deepEqual((await h.ask(action, args)).msgs.map((m) => m.key), [GROUP], action);
  h.clean();
});

test('the group cannot be used: the private chat gets the request, the code and the reason', async (t) => {
  const refused = 'trackReplies: plugin secrets is not on for the chat; nothing was sent';
  for (const [why, opts, line, fail] of /** @type {any[]} */ ([
    ['no swipe support', { features: [] }, /cannot give a reply to a plugin/],
    ['the plugin is off there', { route: { plugins: { secrets: false } } }, /plugin is turned off there/],
    ['off for the profile', { profile: { plugins: { secrets: false } } }, /plugin is turned off there/],
    ['no route', { routes: [{ platform: 'whatsapp', chat: PHONE, profile: 'me', owners: [PHONE] }] }, /no route/],
    ['the route of another profile', { route: { profile: 'home' } }, /belongs to another profile/],
    ['no owner of the vault there', { route: { owners: [OTHER] } }, /no owner of the vault/],
    ['the core refuses', {}, /Angelia refused/, (k) => k === GROUP && refused],
    ['the send breaks', {}, /may not have gone out/, (k) => k === GROUP && 'whatsapp: timed out'],
  ])) {
    await t.test(why, async (t2) => {
      const h = await setup(t2, opts);
      h.fail = fail;
      // Straight at the broker: without a route the plugin knows no profile for the chat.
      await h.broker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: GROUP, action: 'deploy', args: ['now'] });
      await h.flush();
      const msgs = h.sent.filter((m) => /deploy/.test(m.text));
      assert.deepEqual(msgs.map((m) => m.key), [OWNER]);
      assert.match(msgs[0].text, CODE_RE);
      assert.match(msgs[0].text, line);
      assert.match(msgs[0].text, /Asked here and not in the chat of .*ops/);
      const said = await h.command_(`approve ${CODE_RE.exec(msgs[0].text)[0]}`);
      assert.match(said, /^Approved request deploy/);
    });
  }
});

test('nothing can be sent at all: the agent hears both reasons; the group is not tried again', async (t) => {
  const h = await setup(t);
  const tried = [];
  h.fail = (k) => { tried.push(k); return 'whatsapp: not connected'; };
  const { r } = await h.ask();
  assert.equal(r.http, 409);
  assert.match(r.error, /the owner was not asked[^]*could not be sent[^]*chat of the profile[^]*may not have gone out/);
  h.fail = null;
  await h.flush();
  assert.deepEqual(h.sent.filter((m) => /deploy/.test(m.text)).map((m) => m.key), [OWNER], 'a message that may be there already is not sent there twice');
  assert.equal(tried.filter((k) => k === GROUP).length, 1);

  const none = await setup(t, { approvalChat: GROUP2, route: { owners: [OTHER] } });
  const b = await none.ask();
  assert.equal(b.r.http, 409);
  assert.match(b.r.error, /not a group[^]*no owner of the vault/);
  assert.equal(none.sent.length, 0);
});

test('one request, one answer: by code in the private chat, by swipe in the group, and two at once', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  assert.match(await h.command_(`approve ${h.code(a.id)}`), /^Approved/);
  assert.match(await h.reply(a.msg, 'no'), /already has an answer|cannot stop/, 'answered in private: the group is over');
  const b = await h.ask('deploy', ['b']);
  const code = h.code(b.id);
  assert.match(await h.reply(b.msg, 'no'), /^Refused/);
  assert.match(await h.command_(`approve ${code}`), /failed: approval already denied/);
  const c = await h.ask('deploy', ['c']);
  const both = await Promise.all([h.reply(c.msg, 'yes', { id: 'x1' }), h.reply(c.msg, 'no', { id: 'x2' })]);
  assert.match(both[0], /^Approved/);
  assert.match(both[1], /still on its way\. This one did nothing/);
  assert.equal((await c.done()).ok, true);
  h.clean();
});

test('a slow answer: both lines come in the group', async (t) => {
  const h = await setup(t, { limits: { answer: 0, core: 5000 } });
  const a = await h.ask();
  assert.match(await h.reply(a.msg, 'yes'), /still on its way\. One more line follows/);
  await until(() => h.sent.at(-1).text.startsWith('Approved'), 'the result');
  assert.equal(h.sent.at(-1).key, GROUP);
  h.clean();
});

test('a restart of Angelia: an open request of the group is asked again in the private chat, once', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  await h.restart();
  await until(() => h.sent.length === 2, 'the private message');
  assert.equal(await h.reply(a.msg, 'yes'), null, 'the core forgot the group message');
  const p = h.sent[1];
  assert.equal(p.key, OWNER);
  assert.match(p.text, /Asked here and not in the chat of .*ops.*restarted/);
  assert.match(p.text, CODE_RE);
  await h.restart();
  await pause(50);
  assert.equal(h.sent.length, 2, 'not at each start');
  assert.match(await h.command_(`approve ${CODE_RE.exec(p.text)[0]}`), /^Approved/);
  assert.equal((await a.done()).ok, true);
  // An answered request is not asked again.
  const b = await h.ask('deploy', ['b']);
  assert.match(await h.reply(b.msg, 'no'), /^Refused/);
  const n = h.sent.length;
  await h.restart();
  await pause(50);
  assert.equal(h.sent.length, n);
  h.clean();
});

test('text of the agent that looks like a code or a 2FA link never goes to the group', async (t) => {
  const h = await setup(t);
  for (const arg of ['ABCD-EFGH-IJKL-MNOP', `https://x.example/2fa/${'a'.repeat(64)}`]) {
    const a = await h.ask('deploy', [arg]);
    assert.deepEqual(a.msgs.map((m) => m.key), [OWNER]);
  }
  h.clean();
});

test('the policy changed after the request: the yes runs nothing', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  const { profiles } = h.broker.policy;
  h.broker.policy.profiles = { ...profiles, ops: { ...profiles.ops, approval_chat: undefined } };
  assert.match(await h.reply(a.msg, 'yes'), /^Approved/);
  assert.match((await a.done()).error, /changed after the request; ask again/);
});

test('approval_ttl_seconds: the default, the limits, the message, and what cannot have it', async (t) => {
  const parse = (o) => parseAndValidatePolicy(policyText('/var/lib/x', '/etc/x/probe.cjs', o));
  assert.equal(parse({}).actions.deploy.approval_ttl_seconds, undefined);
  for (const ok of [60, 600, 900]) assert.equal(parse({ ttl: ok }).actions.deploy.approval_ttl_seconds, ok);
  for (const bad of [59, 901, 0, -5, '"600"', 1.5, 'true', 'null']) assert.throws(() => parse({ ttl: bad }), /policy\.actions\.deploy\.approval_ttl_seconds must be an integer between 60 and 900/, String(bad));
  assert.throws(() => parse({ login: '    approval_ttl_seconds: 600\n' }), /policy\.actions\.login\.approval_ttl_seconds is not for a login/);
  assert.throws(() => parse({ login: '    approval_ttl_seconds: 300\n' }), /not for a login/);
  const web = policyText('/var/lib/x', '/etc/x/probe.cjs').replace('actions:\n', 'actions:\n  web-login: {builtin: login-browser, approval: ask, approval_ttl_seconds: 600}\n');
  assert.throws(() => parseAndValidatePolicy(web), /web-login\.approval_ttl_seconds is not for a login/);

  const h = await setup(t, { policy: { ttl: 600 } });
  const a = await h.ask();
  assert.match(a.msg.text, /\(10 minutes\)$/);
  h.skip = 7 * 60_000;
  assert.equal(h.engine.getPending(a.id).status, 'pending');
  h.skip = 10.5 * 60_000;
  assert.equal(h.engine.getPending(a.id).status, 'expired');
  const b = await h.ask('login', ['Site', 'site.example']);
  assert.ok(h.engine.getPending(b.id).expiresAt - Date.now() - h.skip <= 300_000, 'a login stays at five minutes');
  const c = await h.ask('strong', ['now']);
  assert.ok(h.engine.getPending(c.id).expiresAt - Date.now() - h.skip <= 300_000, 'another action too');
});

test('approval_chat in the policy: one clear line for each mistake, and no edit from the chat', () => {
  const parse = (o) => parseAndValidatePolicy(policyText('/var/lib/x', '/etc/x/probe.cjs', o));
  assert.equal(parse({}).profiles.ops.approval_chat, GROUP);
  assert.equal(Object.hasOwn(parse({}).profiles.home, 'approval_chat'), false);
  assert.throws(() => parse({ chat: GROUP2 }), /policy\.profiles\.ops\.approval_chat must be one of its own chats/);
  assert.throws(() => parse({ chat: 'nonsense' }), /policy\.profiles\.ops\.approval_chat must be one of its own chats/);
  assert.throws(() => parse({ transport: `transport: {notice_script: {path: /etc/x/n.sh, sha256: ${'a'.repeat(64)}}}\n` }), /policy\.profiles\.ops\.approval_chat does not work with transport\.notice_script/);
  const cast = policyText('/var/lib/x', '/etc/x/probe.cjs').replaceAll(GROUP, 'whatsapp:status@broadcast');
  assert.throws(() => parseAndValidatePolicy(cast), /approval_chat cannot be a broadcast/);

  const cur = parse({ ttl: 600 });
  const edited = applyPolicyEdit(policyText('/var/lib/x', '/etc/x/probe.cjs', { ttl: 600 }), { op: 'set', kind: 'default', level: 'every' });
  const next = parseAndValidatePolicy(edited.text);
  assert.equal(next.profiles.ops.approval_chat, GROUP);
  assert.equal(next.actions.deploy.approval_ttl_seconds, 600);
  assertPinsKept(cur, next, null);
  assert.throws(() => assertPinsKept(cur, parse({ ttl: 600, chat: null }), null), /may not change approval_chat of "ops"/);
  assert.throws(() => assertPinsKept(cur, parse({ ttl: 900 }), null), /may not add or change action "deploy"/);
  assert.match(summarizePolicy(cur), /Action deploy: .*approval time 10 minutes/);
  assert.match(summarizePolicy(cur), new RegExp(`Profile ops: .*asks in ${GROUP}`));
  assert.doesNotMatch(summarizePolicy(parse({ chat: null })), /approval time|asks in/);
});

test('check-config, the start and /secret status say in one line why a group cannot be used', async (t) => {
  const ok = await setup(t);
  const lines = async (h) => (await h.check(h.cfg, h.dir)).filter((l) => l.includes('approvals of profile "ops"'));
  assert.deepEqual(await lines(ok), []);
  assert.doesNotMatch(await ok.command_('status'), /approvals of profile/);
  const h = await setup(t, { route: { plugins: { secrets: false } } });
  const want = /approvals of profile "ops" go to the private chat and not to whatsapp:\S+: the secrets plugin is turned off there/;
  assert.equal((await lines(h)).length, 1);
  assert.match((await lines(h))[0], want);
  await until(() => h.logs.some((l) => want.test(l)), 'the line at the start');
  assert.match(await h.command_('status'), want);
  // Mode A reads the policy itself.
  const policy = parseAndValidatePolicy(policyText('/var/lib/x', '/etc/x/probe.cjs'));
  const local = await checkSecretsConfig(h.cfg, '/nowhere', { mode: 'local', approval_chat: OWNER, owners: [OWNER] }, { platform: 'darwin', policy });
  assert.equal(local.filter((l) => want.test(l)).length, 1);
});

test('profileChatProblem: a topic of a Telegram group, and a route owner in another form', () => {
  const at = (route, chat, owners = ['telegram:5']) => profileChatProblem({ plugins: { secrets: true }, profiles: { p: {} }, routes: [{ profile: 'p', ...route }] }, { chat, profile: 'p', owners, canSwipe: true });
  const g = { platform: 'telegram', chat: '-100', owners: ['5'] };
  assert.equal(at(g, 'telegram:-100'), null);
  assert.equal(at(g, 'telegram:-100:7'), null);
  assert.equal(at({ ...g, thread: '7' }, 'telegram:-100:7'), null);
  assert.equal(at({ ...g, thread: '7' }, 'telegram:-100'), 'no-route');
  assert.equal(at({ ...g, owners: [] }, 'telegram:-100'), 'no-owner');
  assert.equal(at({ platform: 'whatsapp', chat: '1@g.us', owners: [LID] }, 'whatsapp:1@g.us', [`whatsapp:${LID}@lid`]), null);
});
