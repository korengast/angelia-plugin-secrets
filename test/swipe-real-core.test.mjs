// This plugin in the real Angelia: its loader, its orchestrator and its reply handling, with a chat adapter and an
// agent that are stand-ins. ANGELIA_SETUP_REAL=<folder of the angelia-gateway package, built> runs it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { LoginPageStore } from '../src/broker/login-pages.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { PACKAGE_ROOT } from '../src/setup/payload.mjs';
import { makeTempDir, sha256Hex } from './helpers/index.mjs';

const ROOT = process.env.ANGELIA_SETUP_REAL || null;
const has = (f) => existsSync(join(ROOT ?? '', f));
const skip = !ROOT ? 'ANGELIA_SETUP_REAL is not set (the folder of a built angelia-gateway)'
  : !has('dist/plugin/replies.js') || !has('dist/daemon/plugin-runtime.js') ? 'this Angelia cannot give a reply to a plugin (it needs one newer than 0.4.48)' : false;
const load = (f) => import(pathToFileURL(join(ROOT ?? '', 'dist', f)).href);

const PHONE = '15550100001';
const LID = '15550100009@lid';
const OWNER = `whatsapp:${PHONE}@s.whatsapp.net`;
const AGENT = 'whatsapp:120363000000000001@g.us';
const PASS = 'Fake-Master-Pass-16';
const KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const URL_ = 'https://site.example/login';
const CODE_RE = /[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}/;
const NOT_CONFIRMED = /was not confirmed as handled/;
const until = async (ok, what) => { for (let n = 0; n < 1000; n++) { if (ok()) return; await new Promise((r) => { setTimeout(r, 5); }); } assert.fail(`waited for: ${what}`); };

const PROBE = (log) => `#!${process.execPath}
let raw = '';
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => { require('node:fs').appendFileSync(${JSON.stringify(log)}, 'run\\n'); process.stdout.write(JSON.stringify({ ok: true, len: JSON.parse(raw)['$ENTRY#Password'].length }) + '\\n'); });
`;

async function makeBroker(t, dir, clock, ownChat) {
  const vaultPath = join(dir, 'v.kdbx');
  const v = new KdbxVault(vaultPath, { kdf: KDF });
  await v.create(PASS);
  v.lock();
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(PASS));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(vaultPath)), creds);
  const e = db.createEntry(db.getDefaultGroup());
  for (const [k, x] of [['Title', 'Site'], ['UserName', 's'], ['URL', 'https://site.example']]) e.fields.set(k, x);
  e.fields.set('Password', kdbxweb.ProtectedValue.fromString('pw-site'));
  writeFileSync(vaultPath, Buffer.from(await db.save()), { mode: 0o600 });
  const script = join(dir, 'probe.cjs');
  const text = PROBE(join(dir, 'runs.log'));
  writeFileSync(script, text, { mode: 0o700 });
  const policy = parseAndValidatePolicy(`version: 1
owners: ["whatsapp:${PHONE}", "whatsapp:${LID}"]
vault: {backend: kdbx, path: ${vaultPath}, unlock: sealed, read_only: true}
actions:
  chrome-login:
    script: ${script}
    sha256: ${sha256Hex(text)}
    entry_arg: 0
    host_arg: 2
    tab_arg: 1
    secrets: ["$ENTRY#Password", "$ENTRY#URL", "$ENTRY#AngeliaPage?"]
    inject: stdin
    allow_args: ["[^\\\\x00-\\\\x1f#]{1,128}"]
    approval: [ask]
profiles:
  ops:
    allow_actions: [chrome-login]
    chats: ["${AGENT}"]
${ownChat ? `    approval_chat: "${AGENT}"\n` : ''}approval_levels: {default: every}
`);
  const vault = createVaultFromPolicy(policy, { kdf: KDF });
  await vault.open(PASS);
  const broker = new BrokerCore({
    policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'), platform: 'linux',
    approvalEngine: new ApprovalEngine({ now: () => Date.now() + clock.ms }), loginPages: new LoginPageStore(null), readTabUrl: async () => URL_,
    audit: new AuditLogger(join(dir, 'audit.jsonl')), enforceRootOwnership: false, enforceRootSocketParent: false, allowInsecureDaemonRoutes: true, requireChatAuth: false,
    allowSameUidFallback: true, allowNoCgroup: true,
  });
  const agentSocket = join(dir, 'agent.sock');
  const servers = await broker.startSocketServers({ agentSocket, adminSocket: join(dir, 'admin.sock') });
  t.after(async () => { await broker.shutdown(); await servers.close(); });
  return agentSocket;
}

/** An agent in a chat's place: it keeps the text of each turn. "WAIT" in a message makes its turn last until `end()`. */
function agentIn(o, key) {
  const f = {
    name: 'stand-in', alive: true, lastUsedAt: 0, turns: [], end: () => {}, pendingPermissionCount: 0, profile: { backend: 'claude-code' },
    on: () => f, start() {}, kill() {}, async release() { f.end(); }, async stop() { f.end(); }, hasPendingPermission: () => false, answerPermission: () => false,
    async *turn(text) {
      f.turns.push(text);
      if (/WAIT/.test(text)) await new Promise((r) => { f.end = () => r(undefined); });
      yield { kind: 'result', text: 'done', isError: false };
    },
  };
  o.brains.set(key, f);
  return f;
}

/** `lid`: the table knows the owner's chat by the other WhatsApp id. `wrapper`: other code for the plugin's entry file. */
async function start(t, { lid = false, home = {}, wrapper = null, ownChat = false, ops = {} } = {}) {
  const [{ Config }, { Orchestrator }, { loadPlugins }, { pluginRuntimeOf }] = await Promise.all([
    load('instance/config/schema.js'), load('core/orchestrator.js'), load('plugin/loader.js'), load('daemon/plugin-runtime.js')]);
  const dir = makeTempDir(t);
  const h = { clock: { ms: 0 }, sent: [], logs: [], n: 0, dir };
  const agentSocket = await makeBroker(t, dir, h.clock, ownChat);
  const state = join(dir, 'state');
  const at = join(state, 'plugins/secrets');
  mkdirSync(at, { recursive: true });
  for (const f of ['package.json', 'index.mjs', 'src', 'vendor']) cpSync(join(PACKAGE_ROOT, f), join(at, f), { recursive: true });
  if (wrapper) writeFileSync(join(at, 'src/plugin/entry.mjs'), wrapper);
  if (wrapper) writeFileSync(join(at, 'package.json'), readFileSync(join(at, 'package.json'), 'utf8').replaceAll('./src/plugin/index.mjs', './src/plugin/entry.mjs'));
  const chat = lid ? LID : `${PHONE}@s.whatsapp.net`;
  h.key = `whatsapp:${chat}`;
  const cfg = Config.parse({
    plugins: { secrets: { enabled: true, config: { mode: 'broker', agent_socket: agentSocket, approval_chat: OWNER, owners: [`whatsapp:${PHONE}`, `whatsapp:${LID}`] } } },
    profiles: { home: { cwd: dir, ...home }, ops: { cwd: dir } },
    routes: [
      { platform: 'whatsapp', chat, profile: 'home', owners: [lid ? LID : PHONE], allow_from: ['*'] },
      { platform: 'whatsapp', chat: AGENT.slice(9), profile: 'ops', mention: 'required', owners: [PHONE], allow_from: [PHONE], ...ops },
    ],
    defaults: { max_out_per_min: 1000, burst_ms: 0 },
  });
  h.reg = await loadPlugins(cfg, { mode: 'daemon', stateDir: state, verifyPins: false, log: (l) => h.logs.push(l) });
  assert.deepEqual(h.reg.statusList().map((x) => [x.id, x.state]), [['secrets', 'loaded']], h.logs.join('\n'));
  const bare = (x) => (x.split('@')[0] === LID.split('@')[0] ? PHONE : x.split('@')[0]);
  const whatsapp = {
    send: async (to, text) => { const id = `W${++h.n}`; h.sent.push({ to, text, id }); return { id }; },
    samePerson: (a, b) => bare(a) === bare(b),
  };
  h.o = new Orchestrator(cfg, { whatsapp }, { stateDir: state, plugins: h.reg, bareAnswerMinMs: 0, sendRetryMs: [], chunkGapMs: [0, 0], log: (l) => h.logs.push(l) });
  await h.reg.startAll(pluginRuntimeOf(h.o, { cfg, log: (l) => h.logs.push(l) }));
  t.after(async () => { await h.reg.stopAll(); await h.o.shutdown(); });
  h.agent = agentIn(h.o, h.key);
  /** A message of the owner in the owner's chat, as the WhatsApp adapter hands it over. */
  h.say = (text, to = null, extra = {}) => h.o.handle({
    platform: 'whatsapp', chat, sender: lid ? LID : `${PHONE}@s.whatsapp.net`, id: `I${++h.n}`, text, isGroup: false, mentioned: false, media: [], at: Date.now(),
    ...(to ? { reply: { id: to, ours: true }, quoted: h.sent.find((s) => s.id === to)?.text } : {}), ...extra,
  });
  h.groupAgent = agentIn(h.o, AGENT);
  /** A message in the agent's group. A reply to the bot counts as a mention, as in the WhatsApp adapter. */
  h.sayInGroup = (text, sender, to = null, senderJid = `${sender}@s.whatsapp.net`) => h.o.handle({
    platform: 'whatsapp', chat: AGENT.slice(9), sender, senderJid, id: `I${++h.n}`, text, isGroup: true, mentioned: true, media: [], at: Date.now(),
    ...(to ? { reply: { id: to, ours: true }, quoted: h.sent.find((s) => s.id === to)?.text } : {}),
  });
  /** The agent's command, by the route that the plugin gives the daemon. */
  h.run = async (body = {}) => {
    let out;
    await h.reg.matchApiRoute('POST', '/plugins/secrets/run').route.handler({
      who: { kind: 'chat', key: AGENT }, token: 'x', body: { action: 'chrome-login', args: ['Site', '7', 'site.example'], ...body }, json: (j, http = 200) => { out = { ...j, http }; },
    });
    return out;
  };
  h.ask = async () => {
    const r = await h.run();
    assert.equal(r.status, 'approval_required', JSON.stringify(r));
    const mine = () => h.sent.filter((s) => /wants to log in/.test(s.text) && !/^(?:Approved|Refused)/.test(s.text));
    h.asks = (h.asks ?? 0) + 1;
    await until(() => mine().length === h.asks, 'the message');
    return { id: r.approvalId, msg: mine().at(-1) };
  };
  h.last = () => h.sent.at(-1).text;
  h.runs = () => (existsSync(join(dir, 'runs.log')) ? readFileSync(join(dir, 'runs.log'), 'utf8').trim().split('\n').length : 0);
  return h;
}

test('real core: a login request, the message, a swipe yes, the run; no turn and no second run', { skip }, async (t) => {
  const h = await start(t);
  const a = await h.ask();
  assert.equal(`whatsapp:${a.msg.to}`, OWNER);
  assert.match(a.msg.text, /wants to log in to .*site\.example[^]*Swipe and answer yes or no/);
  await h.say('yes', a.msg.id);
  await until(() => h.last().startsWith('Approved'), 'the receipt');
  assert.equal((await h.run({ approvalId: a.id, waitMs: 10_000 })).ok, true);
  await h.say('yes', a.msg.id);
  await until(() => /already has an answer/.test(h.last()), 'the second receipt');
  assert.equal(h.runs(), 1);
  assert.deepEqual(h.agent.turns, []);
  assert.ok(!h.sent.some((s) => NOT_CONFIRMED.test(s.text)), 'the core never says "not confirmed" next to our own line');
});

test('real core: a swipe while a turn runs in the owner\'s chat; a plain yes there is only a message', { skip }, async (t) => {
  const h = await start(t);
  const turn = h.say('WAIT please');
  await until(() => h.agent.turns.length === 1, 'the turn');
  const a = await h.ask();
  const plain = h.say('yes');
  assert.equal((await h.run({ approvalId: a.id, waitMs: 50 })).status, 'approval_pending');
  await h.say('yes', a.msg.id);
  await until(() => h.last().startsWith('Approved'), 'the receipt, before the turn ends');
  assert.equal((await h.run({ approvalId: a.id, waitMs: 10_000 })).ok, true);
  assert.equal(h.agent.turns.length, 1, 'the turn still runs');
  h.agent.end();
  await turn;
  await plain;
  assert.equal(h.agent.turns.length, 2, 'the plain yes went to the agent, the swipe did not');
});

test('real core: a no, an unclear answer, a late yes', { skip }, async (t) => {
  const h = await start(t);
  const a = await h.ask();
  await h.say('why?', a.msg.id);
  await until(() => /answer only yes or no/.test(h.last()), 'the hint');
  await h.say('no', a.msg.id);
  await until(() => h.last().startsWith('Refused'), 'the receipt');
  assert.equal((await h.run({ approvalId: a.id, waitMs: 5000 })).status, 'denied');
  // A request that ends in one second.
  h.clock.ms = -299_000;
  const b = await h.ask();
  await new Promise((r) => { setTimeout(r, 1200); });
  await h.say('yes', b.msg.id);
  await until(() => h.last().startsWith('Too late: this request has ended. Nothing was approved'), 'the late line');
  assert.equal(h.runs(), 0);
  assert.deepEqual(h.agent.turns, []);
});

test('real core: the message went to the phone id, the reply comes under the lid', { skip }, async (t) => {
  const h = await start(t, { lid: true });
  const a = await h.ask();
  await h.say('yes', a.msg.id);
  await until(() => h.last().startsWith('Approved'), 'the receipt');
  assert.equal((await h.run({ approvalId: a.id, waitMs: 10_000 })).ok, true);
});

test('real core: a slow answer gets one early line and the result later, never "not confirmed"; the plugin stays on', { skip }, async (t) => {
  // The plugin's own test entry, with short limits, and a broker client that takes its time for a yes.
  const wrapper = `import { registerWithTestOverridesForTests } from './index.mjs';
import { BrokerSocketClient } from './socket-client.mjs';
const real = BrokerSocketClient.prototype.request;
BrokerSocketClient.prototype.request = async function (m, p, ...x) { const r = await real.call(this, m, p, ...x); if (p === '/owner/approve') await new Promise((ok) => setTimeout(ok, 700)); return r; };
export const apiVersion = 1; export const name = 'secrets';
export const register = (api) => registerWithTestOverridesForTests(api, { swipeLimits: globalThis.angeliaTestSwipeLimits });
`;
  for (const [limits, early] of [[{ answer: 100, core: 400 }, /still on its way\. One more line follows/], [{ answer: 5000, core: 200 }, NOT_CONFIRMED]]) {
    Object.assign(globalThis, { angeliaTestSwipeLimits: limits });
    const h = await start(t, { wrapper });
    const a = await h.ask();
    const n = h.sent.length;
    await h.say('yes', a.msg.id);
    await until(() => h.sent.length === n + 2, 'two lines');
    assert.match(h.sent[n].text, early);
    assert.match(h.sent[n + 1].text, /^Approved/);
    assert.equal((await h.run({ approvalId: a.id, waitMs: 10_000 })).ok, true);
    await h.say('yes', a.msg.id);
    await until(() => /already has an answer/.test(h.last()), 'the plugin still answers');
    assert.equal(h.runs(), 1);
  }
});

test('real core: the plugin is off for the approval chat: one message with the code, and check-config says why', { skip }, async (t) => {
  const h = await start(t, { home: { plugins: { secrets: false } } });
  const { msg } = await h.ask();
  assert.match(msg.text, /To approve: \/secret approve /);
  assert.doesNotMatch(msg.text, /[Ss]wipe/);
  assert.match(msg.text, CODE_RE);
  assert.equal(h.logs.filter((l) => /swipe answers are off/.test(l)).length, 1);
  const warnings = await h.reg.configWarnings(h.o.cfg, h.dir);
  assert.equal(warnings.filter((w) => /swipe answers are off, .*turned off for the approval chat \(profile "home"\)/.test(w)).length, 1, warnings.join('\n'));
});

test('real core: the profile asks in its own group; only the swipe of an owner of the vault counts', { skip }, async (t) => {
  const h = await start(t, { ownChat: true, ops: { owners: [PHONE, '15550100002'], allow_from: ['*'] } });
  const a = await h.ask();
  assert.equal(`whatsapp:${a.msg.to}`, AGENT);
  assert.match(a.msg.text, /Swipe and answer yes or no \(5 minutes\)$/);
  assert.doesNotMatch(a.msg.text, CODE_RE);
  await h.sayInGroup('yes', '15550100002', a.msg.id); // an owner of the route, not of the vault
  await until(() => /Only an owner of the vault can answer/.test(h.last()), 'the refusal');
  await h.sayInGroup('yes', '15550100003', a.msg.id); // a member: a message like any other
  await until(() => h.groupAgent.turns.length === 1, 'the turn of the member');
  assert.equal((await h.run({ approvalId: a.id, waitMs: 50 })).status, 'approval_pending');
  const refusals = () => h.sent.filter((s) => /Only an owner of the vault can answer/.test(s.text)).length;
  await h.sayInGroup('yes', PHONE, a.msg.id, `${PHONE}@lid`); // another person, whose lid has the same digits
  await until(() => refusals() === 2, 'the refusal of the lid');
  await h.sayInGroup('yes', PHONE, a.msg.id);
  await until(() => h.sent.some((s) => s.text.startsWith('Approved')), 'the receipt');
  assert.equal(`whatsapp:${h.sent.find((s) => s.text.startsWith('Approved')).to}`, AGENT);
  assert.equal((await h.run({ approvalId: a.id, waitMs: 10_000 })).ok, true);
  assert.equal(h.runs(), 1);
  assert.ok(h.sent.every((s) => `whatsapp:${s.to}` !== AGENT || !CODE_RE.test(s.text)));
});

test('real core: the plugin is off for the group: the private chat gets the request with the code', { skip }, async (t) => {
  const h = await start(t, { ownChat: true, ops: { plugins: { secrets: false } } });
  const a = await h.ask();
  assert.equal(`whatsapp:${a.msg.to}`, OWNER);
  assert.match(a.msg.text, CODE_RE);
  assert.match(a.msg.text, /Asked here and not in the chat of .*ops.*: the secrets plugin is turned off there/);
});
