// Approvals of one profile in its own chat, which may be a group, and the approval time of one action. A real broker
// on its socket, the real plugin, and a stand-in for the core that follows the contract of its reply seam.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { LoginPageStore, mayHoldToken, parseLoginPage } from '../src/broker/login-pages.mjs';
import { OpenRequestStore } from '../src/broker/open-requests.mjs';
import { applyPolicyEdit, assertPinsKept, summarizePolicy } from '../src/broker/policy-edit.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { checkSecretsConfig, profileChatLines, profileChatProblem, saysSenderKind } from '../src/plugin/checks.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { ownerIdInDm } from '../src/plugin/owner-gate.mjs';
import { holdsApprovalSecret, readAnswer } from '../src/plugin/swipe-answers.mjs';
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
process.stdin.on('end', () => { process.stdout.write('RAW-OUTPUT ' + process.argv[2] + '\\n'); if (process.argv[2] === 'broken') process.exitCode = 3; });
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
const policyText = (dir, script, { chat = GROUP, ttl = null, top = '', levels = '', deploy = '', pay = '', login = '', loginSecrets = '"$ENTRY#Password"', transport = '' } = {}) => `version: 1
owners: ["${OWNER}", "whatsapp:${LID}@lid"]
vault: {backend: kdbx, path: ${join(dir, 'v.kdbx')}, unlock: sealed, read_only: true}
${transport}${top}actions:
  deploy:
${action(script, `    secrets: [API_KEY]\n    ${ANY}\n    approval: ask\n${ttl === null ? '' : `    approval_ttl_seconds: ${ttl}\n`}${deploy}`)}
  pay:
${action(script, `    secrets: [PAY_KEY]\n    ${ANY}\n    approval: ask\n${pay}`)}
  strong:
${action(script, `    secrets: [API_KEY]\n    ${ANY}\n    approval: ask-2fa\n`)}
  login:
${action(script, `    entry_arg: 0\n    host_arg: 1\n    secrets: [${loginSecrets}]\n    ${ANY}\n    approval: ask\n${login}`)}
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

async function setup(t, { policy = {}, features = ['reply-handler'], route = {}, profile = {}, homeProfile = {}, routes = null, limits = {}, approvalChat = OWNER, before = null, owners = null, version = '0.4.52', pollMs = 0, broker = {} } = {}) {
  const dir = makeTempDir(t);
  const store = new OpenRequestStore(join(dir, 'open-requests.json'), { forbidGit: false });
  if (before) { writeFileSync(join(dir, 'open-requests.json'), before, { mode: 0o600 }); store.load(); }
  await makeVault(join(dir, 'v.kdbx'));
  const script = join(dir, 'probe.cjs');
  writeFileSync(script, PROBE, { mode: 0o700 });
  const parsed = parseAndValidatePolicy(policyText(dir, script, policy));
  const vault = createVaultFromPolicy(parsed, { kdf: KDF });
  await vault.open(PASS);
  const h = { sent: [], logs: [], tracked: new Map(), store, vault, n: 0, skip: 0, dir, script, fail: null, slow: 0 };
  h.engine = new ApprovalEngine({ now: () => Date.now() + h.skip, twoFactorStore: { hasEnrolledFactors: () => true, summary: () => ({}) } });
  h.broker = new BrokerCore({
    policy: parsed, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'), platform: 'linux',
    now: () => Date.now() + h.skip, openRequests: store, ...broker,
    approvalEngine: h.engine, loginPages: new LoginPageStore(null), audit: new AuditLogger(join(dir, 'audit.jsonl')),
    twoFactorStore: { hasEnrolledFactors: () => true, summary: () => ({}) }, auth2faServer: { baseUrl: 'https://box.example' },
    enforceRootOwnership: false, enforceRootSocketParent: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, allowSameUidFallback: true, allowNoCgroup: true,
  });
  const agent_socket = join(dir, 'agent.sock');
  const servers = await h.broker.startSocketServers({ agentSocket: agent_socket, adminSocket: join(dir, 'admin.sock') });
  const config = { mode: 'broker', agent_socket, ...(approvalChat ? { approval_chat: approvalChat } : {}), owners: owners ?? [OWNER, `whatsapp:${LID}@lid`] };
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
      features: ['private-paths', 'cli-call', ...features], angeliaVersion: version, stateDir: dir, cfg, config, log: (l) => h.logs.push(l),
      onStart: (fn) => { h.start = fn; }, onStop: (fn) => { h.stop = fn; }, registerChatCommand: (c) => { h.command = c; },
      registerReplyHandler: (x) => { h.handler = x; }, registerApiRoute: (r) => { h.api[r.path] = r; }, registerConfigChecker: (fn) => { h.check = fn; },
      registerTurnHook: () => {}, registerStatusProvider: () => {},
    }, { swipeLimits: limits, ...(pollMs ? { pollBackoff: { baseMs: pollMs } } : {}) });
    await h.start({ send: async (key, text, o) => {
      const why = h.fail?.(key, o);
      if (why) throw new Error(why);
      const id = `m${++h.n}`;
      h.sent.push({ key, text, id, source: o.source });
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
    // With a fast poll the message can be in the hands of the poll, and other lines come between.
    const waits = async () => (await h.broker.handleAgentRequest('POST', '/daemon/notices', { drain: false })).json.notices.some((n) => n.approvalId === r.approvalId);
    while (pollMs && r.approvalId && await waits()) await pause(5);
    const msgs = h.sent.slice(from);
    return { r, id: r.approvalId, msgs, msg: pollMs ? msgs.find((m) => m.text.includes('🔐')) : h.sent.at(-1), done: () => h.run(action, args, { approvalId: r.approvalId, waitMs: 10_000 }, key) };
  };
  /**
   * A reply in a chat, as the core hands it over; null: not one of the plugin's, so a message for the agent. The core
   * keeps two more kinds from the plugin: a reply of a non-owner, and (`known`) one to a message from before a restart.
   * Here both can reach it, so a test sees what the plugin itself does with them.
   */
  h.reply = async (msg, text, { sender = PHONE, key = msg.key, isOwner = true, known = false, ...inbound } = {}) => {
    if (!known && !h.tracked.has(`${key}\n${msg.id}`)) return null;
    const lines = [];
    const isGroup = key.endsWith('@g.us');
    const got = await h.handler.run({
      key, messageId: msg.id, text, isOwner, inbound: Object.freeze({ platform: 'whatsapp', chat: key.slice(9), sender, senderJid: sender.includes('@') ? sender : `${sender}@s.whatsapp.net`, isGroup, ...inbound }),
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
  // The core says "no owner": the plugin takes no yes then, also from the phone of an owner of the vault.
  for (const sender of [OTHER, PHONE]) assert.match(await h.reply(a.msg, 'yes', { sender, isOwner: false }), /^Nothing was approved\. Only an owner/);
  assert.equal(h.engine.getPending(a.id).status, 'pending');
  assert.match(await h.reply(a.msg, 'yes', { sender: LID, senderJid: `${LID}@lid` }), /^Approved/);
  const b = await h.ask();
  assert.match(await h.reply(b.msg, 'yes', { sender: `${PHONE}@s.whatsapp.net` }), /^Approved/);
  h.clean();
});

test('in the group a phone number and a lid with the same digits are two people', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  assert.match(await h.reply(a.msg, 'yes', { sender: LID }), /Only an owner/, 'a phone with the digits of the lid');
  assert.match(await h.reply(a.msg, 'yes', { sender: PHONE, senderJid: `${PHONE}@lid` }), /Only an owner/, 'a lid with the digits of the phone');
  assert.match(await h.reply(a.msg, 'yes', { sender: PHONE, senderJid: undefined }), /Only an owner/, 'the kind is not known');
  assert.match(await h.reply(a.msg, 'yes', { sender: PHONE, senderJid: `${OTHER}@s.whatsapp.net` }), /Only an owner/, 'an id of another person');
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
    ['the permission of another action', 'pay', ['now'], { deploy: '    money_in_approval_chat: true\n' }],
    ['permission false', 'deploy', ['--to=https://paypal.com/x'], { deploy: '    money_in_approval_chat: false\n' }],
    ['2FA of the level, with permission', 'deploy', ['now'], { deploy: '    money_in_approval_chat: true\n', levels: 'approval_levels: {actions: {deploy: 2fa}}\n' }],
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
      await until(() => h.sent.some((m) => /deploy/.test(m.text)), 'the message'); // the first poll can have it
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
  assert.equal(await h.reply(a.msg, 'yes', { known: true }), null, 'the plugin forgot the group message');
  assert.equal(h.engine.getPending(a.id).status, 'pending');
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
  for (const ok of [60, 600, 43200]) assert.equal(parse({ ttl: ok }).actions.deploy.approval_ttl_seconds, ok);
  for (const bad of [59, 43201, 0, -5, '"600"', 1.5, 'true', 'null']) assert.throws(() => parse({ ttl: bad }), /policy\.actions\.deploy\.approval_ttl_seconds must be an integer between 60 and 43200/, String(bad));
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
  // To the second: the record is made just after the request.
  const time = (id) => Math.round((h.engine.getPending(id).expiresAt - h.store.list().find((r) => r.id === id).createdAt) / 1000);
  assert.equal(time(b.id), 300, 'a login stays at five minutes');
  const c = await h.ask('strong', ['now']);
  assert.equal(time(c.id), 300, 'another action too');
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

const LONG = { policy: { ttl: 43200 }, pollMs: 20 };
/** The lines that ended a request, for the chat of the agent. */
const ends = (h) => h.sent.filter((m) => /^Secrets: .*\(request|^Secrets: Nobody/.test(m.text));

test('"approved" is a yes, as the whole message only', async (t) => {
  for (const x of ['approved', 'Approved.', ' APPROVED! ']) assert.deepEqual(readAnswer(x), { yes: true, choice: null }, x);
  assert.deepEqual(readAnswer('approved 2'), { yes: true, choice: 2 });
  for (const x of ['approve', 'approved, but later', 'not approved', 'ok', 'sure', 'approved yes', 'אושר', '👍', '']) assert.equal(readAnswer(x), null, x);
  const h = await setup(t);
  const a = await h.ask();
  assert.match(await h.reply(a.msg, 'approved?'), /^Nothing was approved/);
  assert.match(await h.reply(a.msg, 'Approved'), /^Approved: /);
  assert.equal((await a.done()).ok, true);
});

test('a long time: the message, the yes hours later, one run, and one line with the result', async (t) => {
  const h = await setup(t, LONG);
  const hash = sha256Hex('a picture');
  const a = await h.ask('deploy', ['post', hash]);
  assert.match(a.msg.text, new RegExp(`for one run only \\(request .?${a.id.slice(0, 6)}`));
  assert.match(a.msg.text, /\(12 hours\)$/);
  assert.ok(a.msg.text.includes(hash), 'the whole hash is shown');
  assert.equal(a.r.resultInChat, true);
  h.skip = 11.5 * 3_600_000;
  assert.match(await h.reply(a.msg, 'yes'), /^Approved/);
  await until(() => ends(h).length === 1 && h.store.list().length === 0, 'the line, and its receipt');
  const [line] = ends(h);
  assert.equal(line.key, GROUP);
  assert.match(line.text, /deploy.* \(request .*\) was approved and has run\.$/);
  assert.doesNotMatch(line.text, /RAW-OUTPUT|post/);
  // The agent can still ask, once, and nothing runs again.
  h.skip += 50 * 60_000;
  const out = await a.done();
  assert.equal(out.ok, true);
  assert.match(out.stdout, /RAW-OUTPUT post/);
  assert.equal(readFileSync(join(h.dir, 'audit.jsonl'), 'utf8').split('\n').filter((l) => /"action-start"/.test(l)).length, 1);
  await pause(100);
  assert.equal(ends(h).length, 1);
  h.clean();
});

test('every other end says so in the chat of the request, in its language', async (t) => {
  const end = async (h, want) => {
    await until(() => h.sent.some((m) => want.test(m.text)), String(want));
    const m = h.sent.filter((x) => want.test(x.text));
    assert.equal(m.length, 1, JSON.stringify(h.sent.map((x) => x.text)));
    assert.equal(m[0].key, GROUP);
    assert.doesNotMatch(m[0].text, /RAW-OUTPUT/);
  };
  const h = await setup(t, LONG);
  await h.reply((await h.ask('deploy', ['broken'])).msg, 'yes');
  await end(h, /ended with an error \(exit code 3\)/);
  await h.reply((await h.ask('deploy', ['b'])).msg, 'no');
  await end(h, /was refused\. It did not run/);
  const locked = await h.ask('deploy', ['c']);
  h.vault.lock();
  await h.reply(locked.msg, 'yes');
  await end(h, /the vault is locked\. It did not run/);
  await h.vault.open(PASS);
  const changed = await h.ask('deploy', ['d']);
  const { actions } = h.broker.policy;
  h.broker.policy.actions = { ...actions, deploy: { ...actions.deploy, sha256: 'b'.repeat(64) } };
  await h.reply(changed.msg, 'yes');
  await end(h, /changed after .* was asked\. It did not run/);
  h.broker.policy.actions = actions;
  await h.ask('deploy', ['e']);
  h.skip = 12.1 * 3_600_000;
  await end(h, /Nobody answered .* in time\. It did not run/);
  await until(() => h.store.list().length === 0, 'the receipt');

  const he = await setup(t, { ...LONG, profile: { language: 'he' } });
  await he.reply((await he.ask()).msg, 'כן');
  await end(he, /אושר ורץ בהצלחה/);
});

test('an action with the default time gets no such line, and a chat that cannot take one leaves it to the owner', async (t) => {
  const h = await setup(t);
  const a = await h.ask();
  assert.equal(a.r.resultInChat, undefined);
  await h.reply(a.msg, 'yes');
  await a.done();
  await h.flush();
  assert.equal(ends(h).length, 0);
  assert.equal(h.store.list().length, 0);

  const g = await setup(t, LONG);
  const b = await g.ask();
  g.fail = (k) => k === GROUP && 'whatsapp: gone';
  await g.command_(`deny ${g.code(b.id)}`);
  await until(() => ends(g).length > 0, 'the line');
  assert.deepEqual(ends(g).map((m) => m.key), [OWNER]);
});

test('the yes starts a short time: a request that cannot start in it ends', () => {
  let now = 1_000_000;
  const e = new ApprovalEngine({ now: () => now });
  const p = e.createPending({ action: 'x', profile: 'p', chatKey: 'c', ttlMs: 43_200_000 });
  now += 1000;
  e.decideAskByCode({ code: e.noticeFor(p.id).reply.code });
  assert.equal(e.getPending(p.id).status, 'approved');
  assert.equal(e.getPending(p.id).expiresAt, now + 300_000);
  now += 300_001;
  assert.throws(() => e.consumeApproval(p.id, { action: 'x', profile: 'p', chatKey: 'c', argHash: p.argHash }), /expired/);
});

test('open requests: the same one gives no second message, and a loop is stopped with room for short ones', async (t) => {
  const h = await setup(t, LONG);
  const a = await h.ask('deploy', ['1']);
  const again = await h.ask('deploy', ['1']);
  assert.equal(again.id, a.id);
  assert.equal(again.msgs.length, 0);
  for (const x of ['2', '3', '4', '5']) await h.ask('deploy', [x]);
  h.skip = 11 * 60_000; // past the limit for each 10 minutes
  const more = await h.ask('deploy', ['6']);
  assert.equal(more.r.http, 429);
  assert.match(more.r.error, /already has 5 open requests in its approval chat/);
  assert.equal(more.msgs.length, 0);
  assert.equal((await h.ask('pay', ['x'])).r.status, 'approval_required');
});

test('the message shows the whole text up to the limit; a longer one is refused and nobody is asked', async (t) => {
  const h = await setup(t, LONG);
  const words = (n) => Array.from({ length: 5 }, (_, i) => String(i).repeat(n));
  const fits = await h.ask('deploy', words(190));
  assert.equal(fits.r.status, 'approval_required', JSON.stringify(fits.r));
  for (const w of words(190)) assert.ok(fits.msg.text.includes(`"${w}"`));
  const long = await h.ask('deploy', words(200));
  assert.equal(long.r.http, 400);
  assert.match(long.r.error, /exceed approval display limit \(1024 chars\)/);
  assert.equal(long.msgs.length, 0);
});

test('a window for an action with its own approval time is a policy error', () => {
  const parse = (level) => parseAndValidatePolicy(policyText('/var/lib/x', '/etc/x/probe.cjs', { ttl: 600, levels: `approval_levels: {actions: {deploy: "${level}"}}\n` }));
  assert.throws(() => parse('window:1h'), /approval_levels\.actions\.deploy cannot be a window/);
  assert.equal(parse('every').actions.deploy.approval_ttl_seconds, 600);
});

test('a broker that starts again, also after a crash, says in the chat which requests it lost', async (t) => {
  const old = await setup(t, LONG);
  const a = await old.ask('deploy', ['secret words']);
  const b = await old.ask('login', ['Site', 'site.example']);
  const file = join(old.dir, 'open-requests.json');
  assert.doesNotMatch(readFileSync(file, 'utf8'), /secret words|site\.example/);
  assert.doesNotMatch(readFileSync(file, 'utf8'), CODE_RE);
  const doc = JSON.parse(readFileSync(file, 'utf8'));
  doc.requests.push({ ...doc.requests[0], id: 'c'.repeat(32), started: true });

  const h = await setup(t, { ...LONG, before: JSON.stringify(doc) });
  h.broker.reportLostRequests();
  await until(() => h.sent.length > 0 && h.store.list().length === 0, 'the line, said once');
  assert.deepEqual(h.sent.map((m) => m.key), [GROUP]);
  const { text } = h.sent[0];
  assert.match(text, new RegExp(`started again\\. These requests have ended without a run.*deploy.*${a.id.slice(0, 6)}.*login.*${b.id.slice(0, 6)}`));
  assert.match(text, /had started, and it is not known if they finished: .*cccccc/);
  assert.equal((await h.run('deploy', ['secret words'], { approvalId: a.id, waitMs: 0 })).ok, false);

  const bad = new OpenRequestStore(join(h.dir, 'open-requests.json'), { forbidGit: false });
  writeFileSync(join(h.dir, 'open-requests.json'), '{"version":1,"requests":[{"id":"x"}]}', { mode: 0o600 });
  assert.match(bad.load(), /damaged record/);
  assert.deepEqual(bad.list(), []);
});

test('a late yes that meets a full queue starts by itself a little later, with no agent that waits', async (t) => {
  const h = await setup(t, { ...LONG, broker: { maxRunsPerProfilePerMin: 1 } });
  const [a, b] = [await h.ask('deploy', ['1']), await h.ask('deploy', ['2'])];
  await h.reply(a.msg, 'yes');
  await until(() => ends(h).length === 1, 'the first');
  await h.reply(b.msg, 'yes');
  await pause(50);
  assert.equal(ends(h).length, 1);
  const again = await h.ask('deploy', ['2']);
  assert.equal(again.id, undefined, 'full, and nobody is asked twice');
  assert.equal(again.msgs.length, 0);
  h.skip = 61_000;
  for (let n = 0; n < 700 && ends(h).length < 2; n++) await pause(10);
  assert.match(ends(h)[1].text, /was approved and has run/);
});

test('money_in_approval_chat: the policy lets one pinned script ask about money in the group', async (t) => {
  const key = '    money_in_approval_chat: true\n';
  const h = await setup(t, { policy: { deploy: key, pay: key } });
  for (const [action, args] of [['pay', ['now']], ['deploy', ['--to=https://paypal.com/x']]]) {
    const a = await h.ask(action, args);
    assert.deepEqual(a.msgs.map((m) => m.key), [GROUP], action);
    assert.match(await h.reply(a.msg, 'approved'), /^Approved/);
    assert.equal((await a.done()).ok, true);
  }
  h.clean();
  const parse = (o) => parseAndValidatePolicy(policyText('/var/lib/x', '/etc/x/probe.cjs', o));
  assert.equal(Object.hasOwn(parse({}).actions.deploy, 'money_in_approval_chat'), false);
  assert.throws(() => parse({ deploy: '    money_in_approval_chat: "yes"\n' }), /policy\.actions\.deploy\.money_in_approval_chat must be true or false/);
  assert.throws(() => parse({ login: key }), /policy\.actions\.login\.money_in_approval_chat is only for a pinned script without entry_arg/);
  const web = policyText('/var/lib/x', '/etc/x/probe.cjs').replace('actions:\n', 'actions:\n  web-login: {builtin: login-browser, approval: ask, money_in_approval_chat: true}\n');
  assert.throws(() => parseAndValidatePolicy(web), /money_in_approval_chat/);
  assert.throws(() => assertPinsKept(parse({}), parse({ deploy: key }), null), /may not add or change action "deploy"/);
  assert.match(summarizePolicy(parse({ deploy: key })), /Action deploy: .*money requests may go to the approval chat/);
});

const starts = (h) => readFileSync(join(h.dir, 'audit.jsonl'), 'utf8').split('\n').filter((l) => /"action-start"/.test(l)).length;

test('M1: a request that ended after the yes is over: its id starts nothing later', async (t) => {
  const h = await setup(t, LONG);
  const locked = await h.ask('deploy', ['c']);
  h.vault.lock();
  await h.reply(locked.msg, 'yes');
  await until(() => ends(h).length === 1, 'the line');
  await h.vault.open(PASS);
  assert.equal((await locked.done()).http, 423, 'the result, once');
  for (let i = 0; i < 2; i++) assert.equal((await h.run('deploy', ['c'], { approvalId: locked.id })).http, 403);

  const moved = await h.ask('deploy', ['d']);
  const { profiles } = h.broker.policy;
  h.broker.policy.profiles = { ...profiles, ops: { ...profiles.ops, approval_chat: undefined } };
  await h.reply(moved.msg, 'yes');
  await until(() => ends(h).length === 2, 'the second line');
  assert.equal((await moved.done()).http, 409);
  assert.equal((await h.run('deploy', ['d'], { approvalId: moved.id })).http, 403);
  h.broker.policy.profiles = profiles;
  assert.equal((await h.run('deploy', ['d'], { approvalId: moved.id })).http, 403);
  assert.equal(starts(h), 0);

  // The same for an action with the default time and for a login.
  const g = await setup(t);
  for (const [action, args] of [['deploy', ['x']], ['login', ['Site', 'site.example']]]) {
    const a = await g.ask(action, args);
    g.vault.lock();
    await g.reply(a.msg, 'yes');
    await g.vault.open(PASS);
    assert.equal((await a.done()).ok, false);
    assert.equal((await g.run(action, args, { approvalId: a.id })).ok, false);
  }
  assert.equal(starts(g), 0);
});

test('M2: a private chat of somebody who is no owner of the vault is no approval chat', async (t) => {
  const at = (chat, owners, route = {}) => profileChatProblem({ plugins: { secrets: true }, profiles: { p: {} }, routes: [{ profile: 'p', platform: chat.split(':')[0], chat: chat.slice(chat.indexOf(':') + 1), owners: [PHONE], ...route }] }, { chat, profile: 'p', owners, canSwipe: true });
  assert.equal(at(`whatsapp:${OTHER}`, [OWNER]), 'no-owner');
  assert.equal(at(OWNER, [OWNER]), null);
  assert.equal(at(`${OWNER}@s.whatsapp.net`, [OWNER]), null);
  assert.equal(at(OWNER, [`${OWNER}@s.whatsapp.net`]), null);
  assert.equal(at(`whatsapp:${LID}@lid`, [`whatsapp:${LID}@lid`]), null);
  assert.equal(at(`whatsapp:${LID}@lid`, [`whatsapp:${LID}`]), 'unclear-owner');
  assert.equal(at(`whatsapp:${LID}@lid`, [OWNER]), 'no-owner');
  assert.equal(at(OWNER, [OWNER], { dm_owner: false }), 'no-owner');
  assert.equal(at('telegram:5', ['telegram:5']), null);
  assert.equal(at('telegram:6', ['telegram:5']), 'no-owner');
  const h = await setup(t);
  h.cfg.routes[1] = { platform: 'whatsapp', chat: OTHER, profile: 'ops', owners: [PHONE] };
  const [line, ...more] = profileChatLines(h.cfg, { ops: { approvalChat: `whatsapp:${OTHER}` } }, { owners: [OWNER], canSwipe: true });
  assert.match(line, /go to the private chat and not to whatsapp:15550100002: no owner of the vault is an owner of that chat/);
  assert.equal(more.length, 0);
});

test('L1: what each written form of an owner means, and what check-config says', async (t) => {
  const dm = (sender, senderJid, owners) => ownerIdInDm({ inbound: { platform: 'whatsapp', sender, senderJid, isGroup: false } }, {}, owners);
  assert.equal(dm(LID, `${LID}@lid`, [`whatsapp:${LID}`]), `whatsapp:${LID}`, 'a list from before still works in private');
  assert.equal(dm(LID, undefined, [`whatsapp:${LID}`]), `whatsapp:${LID}`);
  assert.equal(dm(LID, `${LID}@lid`, [`whatsapp:${LID}@lid`]), `whatsapp:${LID}@lid`);
  assert.equal(dm(LID, `${LID}@s.whatsapp.net`, [`whatsapp:${LID}@lid`]), null);
  assert.equal(dm(PHONE, `${PHONE}@lid`, [`${OWNER}@s.whatsapp.net`]), null);
  assert.equal(dm(PHONE, `${PHONE}@s.whatsapp.net`, [`${OWNER}@s.whatsapp.net`]), `${OWNER}@s.whatsapp.net`);

  assert.deepEqual(['0.4.51', '0.3.99', undefined, 'x'].map(saysSenderKind), [false, false, false, false]);
  assert.deepEqual(['0.4.52', '0.5.0', '1.0.0', '0.4.100'].map(saysSenderKind), [true, true, true, true]);
  const old = await setup(t, { version: '0.4.51' });
  const a = await old.ask();
  assert.deepEqual(a.msgs.map((m) => m.key), [OWNER]);
  assert.match(a.msg.text, /needs 0\.4\.52 or newer/);

  // The table shows that the number is a lid.
  const own = { platform: 'whatsapp', chat: `${LID}@lid`, profile: 'me', owners: [LID] };
  const h = await setup(t, { owners: [OWNER, `whatsapp:${LID}`], routes: [own, { platform: 'whatsapp', chat: GROUP.slice(9), profile: 'ops', owners: [PHONE, LID] }] });
  const lines = (await h.check(h.cfg, h.dir)).filter((l) => /does not count in the approval chat/.test(l));
  assert.equal(lines.length, 1);
  assert.match(lines[0], new RegExp(`owner "whatsapp:${LID}" is a lid.*add "whatsapp:${LID}@lid" to owners of the plugin and of the policy`));
  const only = await setup(t, { owners: [`whatsapp:${LID}`], approvalChat: `whatsapp:${LID}@lid`, routes: [own, { platform: 'whatsapp', chat: GROUP.slice(9), profile: 'ops', owners: [LID] }] });
  const b = await only.ask();
  assert.deepEqual(b.msgs.map((m) => m.key), [`whatsapp:${LID}@lid`]);
  assert.match(b.msg.text, /not clear that it is a phone number/);
});

test('L2: the owner sees the exact text: marks as they are, and what a chat hides as a code', async (t) => {
  const h = await setup(t, { policy: { ttl: 600 } });
  const shown = (m) => /\[1\]=\u2068`(.*)`\u2069/.exec(m.text)[1];
  const nb = '\u00a0';
  for (const text of ['*not* _this_ ~price~', 'run `rm`', `a${nb.repeat(60)}Your yes: for nothing`, `a${' '.repeat(60)}b`, 'x\u3164\u2800\u034fy', 'say \\u0060 "q"', 'שלום! מבצע 👍❤️ 1️⃣ *היום*']) {
    const a = await h.ask('deploy', [text]);
    assert.equal(a.r.status, 'approval_required', JSON.stringify(a.r));
    const s = shown(a.msg);
    assert.equal(JSON.parse(s), text, 'exact');
    assert.doesNotMatch(s, /[`\u00a0\u3164\u2800]|\u034f| {3}/);
    await h.reply(a.msg, 'no');
    h.skip += 3 * 60_000;
  }
  const he = await h.ask('deploy', ['שלום! מבצע 👍❤️ *היום*']);
  assert.ok(he.msg.text.includes('`"שלום! מבצע 👍❤️ *היום*"`'), 'as it is');
  h.skip += 3 * 60_000;
  const long = await h.ask('deploy', [nb.repeat(190)]);
  assert.equal(long.r.http, 400, 'what is shown counts for the limit');
});

test('L3: after a restart the chat of the agent hears only of what was asked there', async (t) => {
  const old = await setup(t, { policy: { ttl: 43200 }, pollMs: 20 });
  await old.ask('deploy', ['here']);
  await old.ask('pay', ['now']);
  await old.ask('deploy', ['ABCD-EFGH-IJKL-MNOP']); // the plugin moves this one
  await until(() => old.store.list().filter((r) => r.here).length === 1, 'the plugin told the broker');
  const h = await setup(t, { before: readFileSync(join(old.dir, 'open-requests.json'), 'utf8'), pollMs: 20 });
  h.broker.reportLostRequests();
  await until(() => h.sent.length === 2 && h.store.list().length === 0, 'both lines');
  const at = (key) => h.sent.find((m) => m.key === key).text;
  assert.equal(at(GROUP).match(/\(request /g).length, 1);
  assert.doesNotMatch(at(GROUP), /pay/);
  assert.match(at(OWNER), /ops.*pay.*ops.*deploy|ops.*deploy.*ops.*pay/);
});

test('L4: the group has its own limit of open requests, also for short ones', async (t) => {
  const h = await setup(t, { policy: { ttl: 600 } });
  for (const x of ['1', '2', '3', '4', '5']) assert.equal((await h.ask('deploy', [x])).r.status, 'approval_required');
  h.skip = 0;
  // The limit for each 10 minutes comes first here, so ask the engine about the open ones.
  assert.match(h.engine.sharedLimit('ops'), /already has 5 open requests in its approval chat/);
  assert.equal(h.engine.sharedLimit('home'), null);
});

/** Requests in the group, each answered with no, 150 s apart: within the limit for each 10 minutes. */
const askMany = async (h, n) => {
  for (let k = 0; k < n; k++) {
    h.skip += 150_000;
    const a = await h.ask('deploy', [`n${h.skip}`]);
    assert.deepEqual(a.msgs.map((m) => m.key), [GROUP], `${k}: ${JSON.stringify(a.r)}`);
    assert.match(await h.reply(a.msg, 'no'), /^Refused/);
  }
};

test('after 40 in a day the profile is asked in the private chat with the reason, and the group again a day later', async (t) => {
  const h = await setup(t, { pollMs: 20 });
  await askMany(h, 40);
  h.skip += 150_000;
  const a = await h.ask('deploy', ['more']);
  assert.equal(a.r.status, 'approval_required', JSON.stringify(a.r));
  assert.deepEqual(a.msgs.map((m) => m.key), [OWNER]);
  assert.match(a.msg.text, /Asked here and not in the chat of .*ops.*: it already had 40 requests there in 24 hours/);
  assert.match(a.msg.text, CODE_RE);
  assert.match(await h.reply(a.msg, 'yes'), /^Approved/);
  assert.equal((await a.done()).ok, true);
  h.skip += 11 * 60_000;
  // A login of an entry that is there is asked in private now, so a missing one gets the usual answer.
  assert.deepEqual((await h.ask('login', ['Site', 'site.example'])).msgs.map((m) => m.key), [OWNER]);
  assert.equal((await h.run('login', ['Nobody', 'site.example'])).http, 404);
  // The private chat has its own limits, as before: 5 in 10 minutes.
  for (const x of ['1', '2']) await h.ask('deploy', [x]);
  let last;
  for (const x of ['3', '4', '5']) last = await h.ask('deploy', [x]);
  assert.equal(last.r.http, 429);
  assert.match(last.r.error, /rate limit/);
  h.skip += 24 * 3_600_000;
  assert.deepEqual((await h.ask('deploy', ['next day'])).msgs.map((m) => m.key), [GROUP]);
  h.clean();
});

test('the count of a day stays over a restart of the broker, and a clock that is set back makes it no longer than a day', async (t) => {
  const old = await setup(t, { pollMs: 20 });
  await askMany(old, 40);
  const file = readFileSync(join(old.dir, 'open-requests.json'), 'utf8');
  const { asked } = JSON.parse(file);
  assert.deepEqual(Object.keys(asked), ['ops']);
  assert.ok(asked.ops.length === 40 && asked.ops.every(Number.isInteger), 'times only');
  const keys = (a) => { assert.equal(a.r.status, 'approval_required', JSON.stringify(a.r)); return a.msgs.map((m) => m.key); };

  const h = await setup(t, { before: file, pollMs: 20 });
  h.skip = old.skip + 150_000;
  assert.deepEqual(keys(await h.ask('deploy', ['after'])), [OWNER]);

  // The clock goes back by 30 days: still full, and free again a day later, not a month.
  const later = asked.ops.map((at) => at + 30 * 24 * 3_600_000);
  const back = await setup(t, { before: JSON.stringify({ version: 1, requests: [], asked: { ops: later } }), pollMs: 20 });
  assert.deepEqual(keys(await back.ask('deploy', ['a'])), [OWNER]);
  back.skip += 23 * 3_600_000;
  assert.deepEqual(keys(await back.ask('deploy', ['b'])), [OWNER]);
  back.skip += 1.1 * 3_600_000;
  assert.deepEqual(keys(await back.ask('deploy', ['c'])), [GROUP]);

  for (const bad of [{ ops: 'x' }, { ops: ['1'] }, []]) {
    writeFileSync(join(h.dir, 'open-requests.json'), JSON.stringify({ version: 1, requests: [], asked: bad }), { mode: 0o600 });
    assert.match(new OpenRequestStore(join(h.dir, 'open-requests.json'), { forbidGit: false }).load() ?? '', /damaged/, JSON.stringify(bad));
  }
});

test('the end of a request that was asked in private is told in private, and the agent still gets its result', async (t) => {
  const h = await setup(t, { policy: { ttl: 3600, pay: '    approval_ttl_seconds: 3600\n' }, pollMs: 20 });
  const pay = await h.ask('pay', ['now']);
  assert.equal(pay.r.resultInChat, undefined);
  assert.equal(typeof pay.r.expiresAt, 'number');
  await h.command_(`approve ${h.code(pay.id)}`);
  await until(() => ends(h).length === 1, 'the line');
  assert.equal(ends(h)[0].key, OWNER);
  assert.match(ends(h)[0].text, /ops\S*: .*pay.* was approved and has run/);
  assert.match((await pay.done()).stdout, /RAW-OUTPUT now/);
  // The plugin moved this one, after the broker chose the group.
  const moved = await h.ask('deploy', ['ABCD-EFGH-IJKL-MNOP']);
  assert.equal(moved.r.status, 'approval_required', JSON.stringify(moved.r));
  await h.command_(`deny ${h.code(moved.id)}`);
  await until(() => ends(h).length === 2, 'the second line');
  assert.equal(ends(h)[1].key, OWNER);
  // Asked in the group: told there.
  const own = await h.ask('deploy', ['x']);
  assert.equal(own.r.resultInChat, true);
  await h.reply(own.msg, 'no');
  await until(() => ends(h).length === 3, 'the third line');
  assert.equal(ends(h)[2].key, GROUP);
  assert.doesNotMatch(ends(h)[2].text, /ops/);
});

test('an agent in the owner\'s own chat is asked there, so it hears the end there', async (t) => {
  const h = await setup(t, { policy: { chat: null, ttl: 3600 }, pollMs: 20, approvalChat: OWNER, routes: [
    { platform: 'whatsapp', chat: PHONE, profile: 'ops', owners: [PHONE] },
  ] });
  h.broker.policy.profiles.ops.chats.push(OWNER);
  const a = await h.ask('deploy', ['x'], OWNER);
  assert.equal(a.r.resultInChat, true, JSON.stringify(a.r));
  await h.command_(`deny ${h.code(a.id)}`);
  await until(() => ends(h).length === 1, 'the line');
  assert.equal(ends(h)[0].source, 'secrets', 'a note that the agent reads');
});

test('a chat key that is too long is refused, so the state file always loads again', async (t) => {
  const h = await setup(t);
  h.broker.policy.profiles.home.chats = [];
  const ask = (chatKey, n) => h.broker.handleAgentRequest('POST', '/run', { profile: 'home', chatKey, action: 'deploy', args: [n] });
  assert.equal((await ask('\u0001'.repeat(256), 'a')).status, 202);
  for (const n of [257, 300_000]) {
    const r = await ask('k'.repeat(n), String(n));
    assert.equal(r.status, 400);
    assert.match(r.json.error, /chat key is longer than 256/);
  }
  assert.equal(h.store.list().length, 1);
  // As full as it gets.
  const [one] = h.store.list();
  for (let n = 0; n < 300; n++) h.store.add({ ...one, id: n.toString(16).padStart(32, '0'), profile: 'p'.repeat(64), action: 'a'.repeat(64) });
  assert.equal(new OpenRequestStore(join(h.dir, 'open-requests.json'), { forbidGit: false }).load(), null);
});

test('a run whose record is missing does not start', async (t) => {
  assert.throws(() => new OpenRequestStore(null).start('a'.repeat(32)), /no record/);
  const h = await setup(t, LONG);
  const a = await h.ask();
  h.store.remove([a.id]);
  await h.reply(a.msg, 'yes');
  await until(() => ends(h).length === 1, 'the line');
  assert.match(ends(h)[0].text, /could not start\. It did not run/);
  assert.equal(starts(h), 0);
});

test('L4: what moved to the private chat does not count for the group', () => {
  let now = 1_000_000;
  const e = new ApprovalEngine({ now: () => now });
  const ask = (n, o = {}) => e.createPending({ action: 'x', profile: 'p', chatKey: 'c', args: [String(n)], shared: true, ...o });
  for (let n = 0; n < 39; n++) { e.end(ask(n).id); now += 150_000; }
  const moved = ask(39);
  assert.equal(e.sharedDayFull('p'), true);
  assert.equal(e.sharedDayFull('q'), false);
  e.notShared(moved.id);
  assert.equal(e.sharedDayFull('p'), false);
  assert.equal(e.getPending(moved.id).status, 'pending');
  ask(40);
  assert.equal(e.sharedDayFull('p'), true);
});

test('L4: at the limit the agent hears it, a login of a missing entry gives the same answer, and money is still asked in private', async (t) => {
  const h = await setup(t, { policy: { ttl: 3600 } });
  for (const x of ['1', '2', '3', '4', '5']) await h.ask('deploy', [x]);
  h.skip = 11 * 60_000; // past the limit for each 10 minutes
  const hit = await h.ask('login', ['Site', 'site.example']);
  const miss = await h.ask('login', ['Nobody', 'site.example']);
  assert.equal(hit.r.http, 429);
  assert.match(hit.r.error, /5 open requests in its approval chat/);
  assert.deepEqual([miss.r.http, miss.r.error], [hit.r.http, hit.r.error]);
  const money = await h.ask('pay', ['now']);
  assert.equal(money.r.status, 'approval_required', JSON.stringify(money.r));
  assert.deepEqual(money.msgs.map((m) => m.key), [OWNER]);
});

test('L5: a dropped line leaves no record, and a run whose start cannot be written does not start', async (t) => {
  const h = await setup(t, { policy: { ttl: 43200 } });
  await h.stop();
  const a = await h.broker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: GROUP, action: 'deploy', args: ['x'] });
  await h.command_(`deny ${h.code(a.json.approvalId)}`);
  assert.equal(h.store.list().length, 1, 'until the line is out');
  for (let n = 0; n < 101; n++) h.broker.emitNotice({ text: `other ${n}` });
  assert.equal(h.store.list().length, 0);

  const g = await setup(t, LONG);
  const b = await g.ask();
  g.store.start = () => { throw new Error('ENOSPC'); };
  await g.reply(b.msg, 'yes');
  await until(() => ends(g).length === 1, 'the line');
  assert.match(ends(g)[0].text, /could not start\. It did not run/);
  assert.equal(starts(g), 0);
  assert.equal((await b.done()).http, 503);
});

test('L6: a page whose path or part after # can hold a token is asked in the private chat', () => {
  const at = (path) => mayHoldToken(parseLoginPage(`https://site.example${path}`));
  for (const x of ['/', '/login', '/users/sign_in', '/oauth2/v2.0/authorize', '/en-us/account/login', '/login?next=8f3a9c1b2d', '/#/login']) assert.equal(at(x), false, x);
  for (const x of ['/reset/8f3a9c1b2d', '/verify/482913', '/magic/abcdefghijklmnopqrstuvwx', '/r/aBcDeFgH', '/invite;k=a1b2c3d4', '/x/%61%31%62%32%63%33%64%34', '/login#token=Zx81kQ', '/reset/3f2504e0-4f89-11d3-9a0c-0305e82c3301']) assert.equal(at(x), true, x);
});

test('a run after a late yes gets exactly what it gets when the agent waits (one user here, so this does not prove the rights of a separate runner user)', async (t) => {
  const h = await setup(t, LONG);
  const probe = `#!${process.execPath}
let s = ''; process.stdin.on('data', (d) => { s += d; }); process.stdin.on('end', () => process.stdout.write(JSON.stringify({ s, cwd: process.cwd(), env: process.env, argv: process.argv.slice(2), ids: [process.getuid(), process.geteuid(), process.getgid(), process.getgroups()], umask: process.umask() })));
`;
  writeFileSync(h.script, probe, { mode: 0o700 });
  h.broker.policy.actions = { ...h.broker.policy.actions, deploy: { ...h.broker.policy.actions.deploy, sha256: sha256Hex(probe) } };
  const seen = [];
  for (const late of [false, true]) {
    const a = await h.ask('deploy', ['same']);
    const waits = late ? null : a.done();
    if (late) h.skip = 11 * 3_600_000;
    await h.reply(a.msg, 'yes');
    if (late) await until(() => ends(h).length === 2, 'the end');
    const r = await (waits ?? a.done());
    assert.equal(r.ok, true, JSON.stringify(r));
    seen.push(r.stdout);
  }
  // Each run has its own staging folder.
  const same = (x) => x.replace(/[A-Za-z0-9_-]*[0-9a-f]{12,}[A-Za-z0-9_-]*|(?<=-)[A-Za-z0-9]{6}(?=["/])/g, 'ID');
  assert.equal(same(seen[1]), same(seen[0]));
  assert.match(seen[0], /"argv":\["same"\]/);
});

test('L6: the broker sends such a page to the private chat, and a plain one to the group', async (t) => {
  let url = 'https://site.example/login';
  const h = await setup(t, { policy: { login: '    tab_arg: 2\n', loginSecrets: '"$ENTRY#Password", "$ENTRY#AngeliaPage?"' }, broker: { readTabUrl: async () => url } });
  const at = async () => { const a = await h.ask('login', ['Site', 'site.example', '7']); assert.equal(a.r.status, 'approval_required', JSON.stringify(a.r)); return a.msgs.map((m) => m.key); };
  assert.deepEqual(await at(), [GROUP]);
  url = 'https://site.example/reset/8f3a9c1b2d';
  assert.deepEqual(await at(), [OWNER]);
});
