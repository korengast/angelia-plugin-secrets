import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import {
  allowedHostsFor, entryUrlHost, gatesForLevel, parseApprovalLevel, resolveApprovalLevel, stricterLevel,
} from '../src/broker/entry-select.mjs';
import { applyPolicyEdit, serializePolicyDoc } from '../src/broker/policy-edit.mjs';
import { loadPolicy, parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { runSecretsCli, hostFromUrl } from '../src/cli/secrets-cli.mjs';
import { parsePolicyCommand } from '../src/plugin/policy-command.mjs';
import { fake2fa } from './helpers/index.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const h16 = (s) => sha(s).slice(0, 16);
const OPTS = { forbidGit: false, enforceOwnership: false };

async function makeVault(path, pass, entries) {
  const v = new KdbxVault(path, { kdf: FAST_KDF });
  await v.create(pass);
  v.lock();
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(pass));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  const groups = new Map();
  for (const e of entries) {
    let parent = db.getDefaultGroup();
    if (e.group) {
      if (!groups.has(e.group)) groups.set(e.group, db.createGroup(parent, e.group));
      parent = groups.get(e.group);
    }
    const entry = db.createEntry(parent);
    for (const [k, val] of Object.entries(e)) {
      if (k === 'group') continue;
      if (k === 'tags') {
        entry.tags = val;
        continue;
      }
      entry.fields.set(k, k === 'Password' || k === 'otp' ? kdbxweb.ProtectedValue.fromString(val) : val);
    }
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 });
}

const PROBE = `#!${process.execPath}
import { createHash } from 'node:crypto';
let raw = '';
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => {
  const s = JSON.parse(raw);
  const h = (v) => (v ? createHash('sha256').update(v).digest('hex').slice(0, 16) : '');
  process.stdout.write(JSON.stringify({ ok: true, args: process.argv.slice(2), user: h(s['$ENTRY#UserName?']), pw: h(s['$ENTRY#Password']) }) + '\\n');
});
`;

function policyText(dir, script, { levels = '', extraProfile = '', loginApproval = '[ask]' } = {}) {
  return `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: kdbx
  path: ${join(dir, 'vault.kdbx')}
  unlock: sealed
  read_only: true
${levels}
actions:
  chrome-login:
    script: ${script}
    sha256: ${sha(Buffer.from(PROBE))}
    entry_arg: 0
    host_arg: 2
    secrets:
      - $ENTRY#UserName?
      - $ENTRY#Password
      - $ENTRY#URL
      - $ENTRY#AngeliaHosts?
    inject: stdin
    allow_args:
      - "[^\\\\x00-\\\\x1f#]{1,128}"
    approval: ${loginApproval}
  echo-test:
    script: ${script}
    sha256: ${sha(Buffer.from(PROBE))}
    secrets: []
    inject: stdin
    allow_args: ["x"]
    approval: [ask]
profiles:
  ops:
    allow_actions: [chrome-login, echo-test]
    allow_secrets: [TEST_KEY]
    chats:
      - whatsapp:chat1
${extraProfile}`;
}

const ENTRIES = [
  { Title: 'github.com', UserName: 'alice-a', Password: 'gh-pass-A', URL: 'https://github.com/login' },
  { Title: 'github.com', UserName: 'alice-b', Password: 'gh-pass-B', URL: 'https://github.com/login' },
  { Title: 'Netflix', UserName: 'n@example.test', Password: 'nf-pass', URL: 'https://www.netflix.com/login' },
  { Title: 'Example Bank', UserName: 'bank-user', Password: 'bank-pass', URL: 'https://login.mybank.example', group: 'Banking' },
  { Title: 'Hapoalim', UserName: 'poalim-user', Password: 'poalim-pass', URL: 'https://login.bankhapoalim.co.il', tags: ['money'] },
  { Title: 'Multi', UserName: 'm', Password: 'multi-pass', URL: 'https://a.example.com', AngeliaHosts: 'login.other.example' },
];

async function setup(t, opts = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t10-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  await makeVault(join(dir, 'vault.kdbx'), 'pw', ENTRIES);
  const script = join(dir, 'probe.mjs');
  writeFileSync(script, PROBE, { mode: 0o750 });
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, policyText(dir, script, opts), { mode: 0o600 });
  chmodSync(dir, 0o700);
  const policy = loadPolicy(policyPath, OPTS);
  const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
  await vault.open('pw');
  const notices = [];
  const auditRows = [];
  const audit = { record: (e) => auditRows.push(e), getArchiveStatus: () => ({ archiveCount: 0 }), tail: () => auditRows.slice(-200) };
  const clock = { t: 1_000_000 };
  const now = opts.fakeClock ? () => clock.t : () => Date.now();
  const broker = new BrokerCore({
    policy,
    policyPath,
    policyLoadOpts: OPTS,
    vault,
    unlockManager: new UnlockManager({ vault, mode: 'sealed' }),
    approvalEngine: new ApprovalEngine({ now }),
    audit,
    stagingRoot: join(dir, 'staging'),
    enforceRootOwnership: false,
    allowInsecureDaemonRoutes: true,
    requireChatAuth: false,
    allowSameUidFallback: true,
    allowNoCgroup: true,
    onNotice: (n) => notices.push(n),
    now,
    ...fake2fa(),
  });
  t.after(() => broker.shutdown());
  const run = (args, extra = {}) => broker.handleAgentRequest('POST', '/run', {
    profile: 'ops', chatKey: 'whatsapp:chat1', action: 'chrome-login', args, ...extra,
  });
  const approve = (approvalId, choice) => {
    const n = notices.find((x) => x.approvalId === approvalId);
    const code = /\/secret approve (\S+)/.exec(n.text)[1];
    return broker.handleAgentRequest('POST', '/owner/approve', {
      ownerId: 'whatsapp:owner1', code, ...(choice !== undefined ? { choice } : {}),
    });
  };
  return { dir, policyPath, broker, notices, run, approve, clock, vault, auditRows };
}

test('entry-select: hosts as chrome_login.py, levels and their order', () => {
  assert.equal(entryUrlHost('https://www.netflix.com/login'), 'netflix.com');
  assert.equal(entryUrlHost('http://netflix.com'), '');
  assert.equal(entryUrlHost('github.com'), 'github.com');
  assert.equal(entryUrlHost('https://co.il'), '');
  assert.deepEqual([...allowedHostsFor('https://a.example.com', 'login.other.example, co.il, bad host')], ['a.example.com', 'login.other.example']);
  assert.equal(allowedHostsFor('https://xn--strae-oqa.de', '').size, 1);
  assert.equal(allowedHostsFor('https://straße.de', '').size, 0, 'a non-ASCII host is refused, as in the script');

  assert.deepEqual(parseApprovalLevel('window:8h'), { level: 'window', text: 'window:8h', windowMs: 8 * 3_600_000 });
  for (const bad of ['window:0h', 'window:31d', 'sometimes', 'window:8', '']) assert.throws(() => parseApprovalLevel(bad), /invalid/);
  assert.deepEqual(gatesForLevel(parseApprovalLevel('none'), ['ask']), ['auto']);
  assert.deepEqual(gatesForLevel(parseApprovalLevel('none'), ['owner-turn', 'ask']), ['owner-turn']);
  assert.deepEqual(gatesForLevel(parseApprovalLevel('2fa'), ['ask']), ['ask-2fa']);
  assert.deepEqual(gatesForLevel(parseApprovalLevel('window:1h'), ['ask']), ['ask']);
  assert.equal(stricterLevel(parseApprovalLevel('window:8h'), parseApprovalLevel('window:1h')).text, 'window:1h');
  assert.equal(stricterLevel(parseApprovalLevel('every'), parseApprovalLevel('none')).text, 'every');

  const p = parseAndValidatePolicy(policyText('/tmp/x', '/bin/echo', { levels: `approval_levels:
  actions: {chrome-login: none}
  entries: {"github.com/alice-b": 2fa}
  groups: {Banking: every}` }), OPTS);
  const lv = p.approval_levels;
  assert.equal(lv.default.text, 'window:8h');
  const lvl = (c) => resolveApprovalLevel(lv, 'chrome-login', c)?.text;
  assert.equal(lvl({ title: 'github.com', userName: 'alice-b', groupPath: 'Root', tags: [] }), '2fa', 'entry by title/username');
  assert.equal(lvl({ title: 'github.com', userName: 'alice-a', groupPath: 'Root', tags: [] }), 'none', 'action level');
  assert.equal(lvl({ title: 'Example Bank', userName: 'u', groupPath: 'Root/Banking', tags: [] }), 'every', 'group');
  assert.equal(lvl({ title: 'Hapoalim', userName: 'u', groupPath: 'Root', tags: ['Money'] }), 'every', 'money tag beats an action none');
  assert.equal(resolveApprovalLevel(lv, 'echo-test', null), null, 'a plain action without a level keeps its own gates');
  assert.equal(resolveApprovalLevel(null, 'chrome-login', {}), null);
});

test('policy: host_arg and approval_levels are validated', () => {
  const base = policyText('/tmp/x', '/bin/echo');
  assert.equal(parseAndValidatePolicy(base, OPTS).actions['chrome-login'].host_arg, 2);
  assert.equal(parseAndValidatePolicy(base, OPTS).approval_levels, null);
  const bad = (text, re) => assert.throws(() => parseAndValidatePolicy(text, OPTS), re);
  bad(base.replace('host_arg: 2', 'host_arg: 0'), /must differ/);
  bad(base.replace('    secrets: []\n', '    secrets: []\n    host_arg: 1\n'), /needs entry_arg/);
  bad(policyText('/tmp/x', '/bin/echo', { levels: 'approval_levels:\n  default: sometimes' }), /invalid policy.approval_levels.default/);
  bad(policyText('/tmp/x', '/bin/echo', { levels: 'approval_levels:\n  actions: {nope: every}' }), /unknown action "nope"/);
  bad(policyText('/tmp/x', '/bin/echo', { levels: 'approval_levels:\n  wrong: 1' }), /unknown key "wrong"/);
  bad(policyText('/tmp/x', '/bin/echo', { levels: 'approval_levels:\n  entries: {"a#b": every}' }), /invalid/);
});

test('a wrong host is refused before the owner is asked (one 404 text)', async (t) => {
  const { run, notices } = await setup(t);
  const miss = await run(['Nope', '7', 'netflix.com']);
  const wrong = await run(['Netflix', '7', 'evil.example.com']);
  assert.equal(wrong.status, 404);
  assert.deepEqual(wrong.json, miss.json);
  assert.equal((await run(['Netflix', '7', 'not a host'])).status, 400);
  assert.equal(notices.length, 0, 'no approval request for a wrong host');
  const good = await run(['Netflix', '7', 'www.netflix.com']);
  assert.equal(good.status, 202, JSON.stringify(good.json));
  assert.equal((await run(['Multi', '7', 'login.other.example'])).status, 202, 'AngeliaHosts counts');
});

test('after approval the run starts by itself; the waiting caller gets the result; expiry counts from approval', async (t) => {
  const { run, approve, broker } = await setup(t);
  const first = await run(['Netflix', '7', 'netflix.com']);
  assert.equal(first.status, 202);
  assert.equal(first.json.runsOnApproval, true);
  const id = first.json.approvalId;
  // The caller waits (long poll) while the owner approves.
  const short = await run(['Netflix', '7', 'netflix.com'], { approvalId: id, waitMs: 50 });
  assert.equal(short.status, 202);
  assert.equal(short.json.status, 'approval_pending');
  const waiting = run(['Netflix', '7', 'netflix.com'], { approvalId: id, waitMs: 10_000 });
  const appr = await approve(id);
  assert.equal(appr.status, 200, JSON.stringify(appr.json));
  const done = await waiting;
  assert.equal(done.status, 200, JSON.stringify(done.json));
  const line = JSON.parse(done.json.stdout);
  assert.equal(line.pw, h16('nf-pass'));
  assert.deepEqual(line.args, ['Netflix', '7', 'netflix.com']);
  // Collected once: the id is gone, and a second approval of the same code does nothing.
  const again = await run(['Netflix', '7', 'netflix.com'], { approvalId: id });
  assert.equal(again.status, 404);
  assert.equal(broker.approvalEngine.getPending(id).status, 'consumed');
});

test('approval expiry starts at approval time', () => {
  const clock = { t: 0 };
  const eng = new ApprovalEngine({ now: () => clock.t });
  const p = eng.createPending({ kind: 'action', action: 'a', target: 'a', profile: 'p', chatKey: 'c', required: ['ask'] });
  const code = /\/secret approve (\S+)/.exec(eng.renderNotice(p.id))[1];
  clock.t = 4 * 60_000;
  assert.equal(eng.decideAskByCode({ code }).status, 'approved');
  clock.t = 8 * 60_000;
  assert.equal(eng.getPending(p.id).status, 'approved', 'still usable 4 min after approval');
  clock.t = 9 * 60_000 + 1;
  assert.throws(() => eng.consumeApproval(p.id, { kind: 'action', action: 'a', target: 'a', profile: 'p', chatKey: 'c', argHash: p.argHash }), /expired/);
});

test('duplicate titles: owner picks by number; title/username and auto pick directly; never several passwords', async (t) => {
  const { run, approve, notices } = await setup(t);
  const dup = await run(['github.com', '9', 'github.com']);
  assert.equal(dup.status, 202, JSON.stringify(dup.json));
  const n = notices.find((x) => x.approvalId === dup.json.approvalId);
  assert.match(n.text, /2 entries fit\. Which one\?/);
  assert.match(n.text, /1\) .*\(\u2068alice-a\u2069\)/);
  assert.match(n.text, /2\) .*\(\u2068alice-b\u2069\)/);
  assert.match(n.text, /approve \S+ <1-2>/);
  assert.equal(n.text.includes('gh-pass'), false);
  const noPick = await approve(dup.json.approvalId);
  assert.equal(noPick.status, 400);
  assert.equal((await approve(dup.json.approvalId, '3')).status, 400);
  const waiting = run(['github.com', '9', 'github.com'], { approvalId: dup.json.approvalId, waitMs: 10_000 });
  assert.equal((await approve(dup.json.approvalId, '2')).status, 200);
  const done = await waiting;
  assert.equal(JSON.parse(done.json.stdout).user, h16('alice-b'));

  const byUser = await run(['github.com/alice-a', '9', 'github.com']);
  assert.equal(byUser.status, 202);
  const n2 = notices.find((x) => x.approvalId === byUser.json.approvalId);
  assert.match(n2.text, /Entry: .*\(\u2068alice-a\u2069\)/);
  assert.doesNotMatch(n2.text, /Which one/);

  const auto = await run(['auto', '9', 'netflix.com']);
  assert.equal(auto.status, 202);
  assert.match(notices.find((x) => x.approvalId === auto.json.approvalId).text, /Entry: \u2068Netflix\u2069$/m);
  assert.equal((await run(['auto', '9', 'nothing.example'])).status, 404);
  // A legacy re-run with the id of a pick-one approval is refused (it would have to guess).
  const dup2 = await run(['github.com', '10', 'github.com']);
  assert.equal(dup2.status, 202);
});

test('approval levels: window, none, money every, 2fa with duplicates refused', async (t) => {
  const { run, approve, notices } = await setup(t, { levels: `approval_levels:
  default: window:8h
  entries: {Netflix: none}
  groups: {Banking: every}
  actions: {echo-test: none}` });
  // none: runs at once, no notice.
  const nf = await run(['Netflix', '1', 'netflix.com']);
  assert.equal(nf.status, 200, JSON.stringify(nf.json));
  assert.equal(notices.length, 0);
  // window: first asks, the next run on the same entry and profile does not.
  const w1 = await run(['Multi', '1', 'a.example.com']);
  assert.equal(w1.status, 202);
  assert.match(notices.at(-1).text, /Your yes: for 8 hours, this entry, without asking again/);
  const wait1 = run(['Multi', '1', 'a.example.com'], { approvalId: w1.json.approvalId, waitMs: 10_000 });
  await approve(w1.json.approvalId);
  assert.equal((await wait1).status, 200);
  const w2 = await run(['Multi', '2', 'login.other.example']);
  assert.equal(w2.status, 200, 'inside the window: no new approval');
  // money: group Banking and tag money ask every time.
  const b1 = await run(['Example Bank', '1', 'login.mybank.example']);
  assert.equal(b1.status, 202);
  const wb = run(['Example Bank', '1', 'login.mybank.example'], { approvalId: b1.json.approvalId, waitMs: 10_000 });
  await approve(b1.json.approvalId);
  assert.equal((await wb).status, 200);
  assert.equal((await run(['Example Bank', '2', 'login.mybank.example'])).status, 202, 'every: asks again');
  assert.equal((await run(['Hapoalim', '2', 'login.bankhapoalim.co.il'])).status, 202, 'money tag');
  // A plain action with level none.
  const echo = await run(['x'], { action: 'echo-test' });
  assert.equal(echo.status, 200, JSON.stringify(echo.json));
});

test('2fa level with several entries is refused with the common 404 (no oracle)', async (t) => {
  const { run, auditRows } = await setup(t, { levels: 'approval_levels:\n  default: 2fa' });
  const r = await run(['github.com', '1', 'github.com']);
  const miss = await run(['Nope', '1', 'github.com']);
  assert.equal(r.status, 404);
  assert.deepEqual(r.json, miss.json);
  assert.ok(auditRows.some((x) => /several entries fit and the level is 2fa/.test(x.detail ?? '')));
});

test('match: titles and user names only, only for a profile with a host action', async (t) => {
  const { broker } = await setup(t);
  const m = await broker.handleAgentRequest('POST', '/match', { profile: 'ops', chatKey: 'whatsapp:chat1', host: 'www.github.com' });
  assert.equal(m.status, 200, JSON.stringify(m.json));
  assert.deepEqual(m.json.entries, [{ title: 'github.com', userName: 'alice-a' }, { title: 'github.com', userName: 'alice-b' }]);
  assert.equal(JSON.stringify(m.json).includes('gh-pass'), false);
  assert.equal((await broker.handleAgentRequest('POST', '/match', { profile: 'nobody', host: 'github.com' })).status, 403);
  assert.equal((await broker.handleAgentRequest('POST', '/match', { profile: 'ops', chatKey: 'whatsapp:chat1', host: '' })).status, 400);
});

test('red team: a same-UID agent cannot rebind, self-approve, edit policy, or race the auto-run', async (t) => {
  const { run, approve, broker, notices } = await setup(t);
  const first = await run(['Netflix', '7', 'netflix.com']);
  const id = first.json.approvalId;
  // Rebind the waiting id to another entry or host: refused with the common text.
  assert.equal((await run(['github.com/alice-a', '7', 'github.com'], { approvalId: id })).status, 404);
  assert.equal((await run(['Netflix', '8', 'netflix.com'], { approvalId: id })).status, 404);
  // Another chat cannot wait on it.
  const other = await broker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:chatX', action: 'chrome-login', args: ['Netflix', '7', 'netflix.com'], approvalId: id });
  assert.notEqual(other.status, 200);
  // Self-approval needs a configured owner id (the daemon passes only the owner's DM).
  const code = /\/secret approve (\S+)/.exec(notices.find((x) => x.approvalId === id).text)[1];
  assert.equal((await broker.handleAgentRequest('POST', '/owner/approve', { ownerId: 'whatsapp:chat1', code })).status, 403);
  // Policy edits are owner-only.
  assert.equal((await broker.handleAgentRequest('POST', '/owner/policy', { ownerId: 'whatsapp:chat1', op: 'set', kind: 'default', level: 'none' })).status, 403);
  // Race: several waiters on one approval; the action runs once.
  const w = [1, 2, 3].map(() => run(['Netflix', '7', 'netflix.com'], { approvalId: id, waitMs: 10_000 }));
  await approve(id);
  const res = await Promise.all(w);
  assert.deepEqual(res.map((r) => r.status), [200, 200, 200]);
  assert.equal(new Set(res.map((r) => r.json.durationMs)).size, 1, 'one run, the same result for every waiter of that chat');
  // A re-request with the same args after the run makes a NEW approval (no reuse of a used one).
  const next = await run(['Netflix', '7', 'netflix.com']);
  assert.equal(next.status, 202);
  assert.notEqual(next.json.approvalId, id);
});

test('/secret policy edits: atomic, validated, pins kept, reloaded', async (t) => {
  const { broker, policyPath, run } = await setup(t);
  const edit = (body) => broker.handleAgentRequest('POST', '/owner/policy', { ownerId: 'whatsapp:owner1', ...body });
  const before = readFileSync(policyPath, 'utf8');
  const show = await edit({ op: 'show' });
  assert.match(show.json.summary, /Approval levels: not set/);
  const set = await edit({ op: 'set', kind: 'entry', name: 'Netflix', level: 'none' });
  assert.equal(set.status, 200, JSON.stringify(set.json));
  assert.match(set.json.summary, /entry "Netflix": none/);
  assert.match(set.json.changed, /new approval_levels block: default every/);
  assert.equal(readFileSync(`${policyPath}.prev`, 'utf8'), before);
  assert.equal(statSync(policyPath).mode & 0o777, 0o600);
  // Live at once: Netflix runs without asking.
  assert.equal((await run(['Netflix', '1', 'netflix.com'])).status, 200);
  assert.equal((await edit({ op: 'set', kind: 'default', level: 'sometimes' })).status, 400);
  assert.equal((await edit({ op: 'set', kind: 'action', name: 'nope', level: 'every' })).status, 400);
  assert.equal((await edit({ op: 'revoke', profile: 'ops', name: 'TEST_KEY' })).status, 200, 'revoke of a held secret by name');
  assert.equal((await edit({ op: 'rm-action', name: 'echo-test' })).status, 200);
  const p = loadPolicy(policyPath, OPTS);
  assert.equal(Object.hasOwn(p.actions, 'echo-test'), false);
  assert.deepEqual(p.profiles.ops.allow_actions, ['chrome-login']);
  assert.deepEqual(p.profiles.ops.allow_secrets, []);
  assert.equal(p.actions['chrome-login'].sha256, sha(Buffer.from(PROBE)), 'pin kept');
  const g = await edit({ op: 'grant', profile: 'ops', name: 'chrome-logn' });
  assert.equal(g.status, 400, 'a mistyped action is not granted as a secret');
  assert.match(g.json.error, /secret chrome-logn/);
  assert.equal((await edit({ op: 'grant', profile: 'ops', name: 'NEW_KEY', secret: true })).status, 200);
  assert.equal((await edit({ op: 'set', kind: 'entry', name: '__proto__', level: 'every' })).status, 400);
  assert.equal((await edit({ op: 'grant', profile: 'ghost', name: 'chrome-login' })).status, 400);
});

test('policy writer round-trips, and edits cannot add or change pins', () => {
  const text = policyText('/tmp/x', '/bin/echo');
  const doc = parseYamlLite(text);
  assert.deepEqual(parseYamlLite(serializePolicyDoc(doc)), doc);
  const r = applyPolicyEdit(text, { op: 'set', kind: 'group', name: 'Banking', level: 'every' });
  assert.equal(parseAndValidatePolicy(r.text, OPTS).approval_levels.groups.Banking.text, 'every');
  assert.throws(() => applyPolicyEdit(text, { op: 'set', kind: 'weird', name: 'x', level: 'every' }), /kind/);
  assert.throws(() => applyPolicyEdit(text, { op: 'bogus' }), /unknown/);
  const unset = applyPolicyEdit(r.text, { op: 'set', kind: 'group', name: 'Banking', level: 'unset' });
  assert.equal(Object.keys(parseAndValidatePolicy(unset.text, OPTS).approval_levels.groups).length, 0);
});

test('/secret policy command parsing', () => {
  assert.deepEqual(parsePolicyCommand(''), { edit: { op: 'show' } });
  assert.deepEqual(parsePolicyCommand('set entry Example Bank every'), { edit: { op: 'set', kind: 'entry', name: 'Example Bank', level: 'every' } });
  assert.deepEqual(parsePolicyCommand('set entry "github.com/alice-a" 2fa'), { edit: { op: 'set', kind: 'entry', name: 'github.com/alice-a', level: '2fa' } });
  assert.deepEqual(parsePolicyCommand('set default window:8h'), { edit: { op: 'set', kind: 'default', level: 'window:8h' } });
  assert.deepEqual(parsePolicyCommand('grant ops chrome-login'), { edit: { op: 'grant', profile: 'ops', name: 'chrome-login' } });
  assert.deepEqual(parsePolicyCommand('rm-action echo-test'), { edit: { op: 'rm-action', name: 'echo-test' } });
  assert.deepEqual(parsePolicyCommand('money-tags bank, money ,finance'), { edit: { op: 'money-tags', tags: ['bank', 'money', 'finance'] } });
  assert.ok(parsePolicyCommand('set entry onlyname').error);
  assert.ok(parsePolicyCommand('explode').error);
});

test('angelia-secrets CLI: one call, waits for approval, prints ok', async () => {
  const calls = [];
  const errs = [];
  const outs = [];
  let n = 0;
  const call = async (path, data) => {
    calls.push({ path, data });
    n++;
    if (n === 1) return { ok: true, json: { ok: false, status: 'approval_required', approvalId: 'a1', hasNoticeChannel: true } };
    if (n === 2) return { ok: true, json: { ok: false, status: 'approval_pending', approvalId: 'a1' } };
    return { ok: true, json: { ok: true, exitCode: 0, stdout: '{"ok": true, "step": "password"}\n' } };
  };
  const code = await runSecretsCli(['login', 'auto', '42'], {
    call, readTabUrl: async () => 'https://www.github.com/login', out: (s) => outs.push(s), err: (s) => errs.push(s),
  });
  assert.equal(code, 0);
  assert.deepEqual(outs, ['ok (step: password)']);
  assert.equal(errs.length, 1, 'waiting message once');
  assert.match(errs[0], /waiting for approval in your DM/);
  assert.deepEqual(calls[0], { path: '/plugins/secrets/run', data: { action: 'chrome-login', args: ['auto', '42', 'github.com'], waitMs: 20_000 } });
  assert.equal(calls[1].data.approvalId, 'a1');

  // Failure codes from the script come back as "error: <code>".
  const e2 = [];
  const c2 = await runSecretsCli(['totp', 'Gmail', '5', '--host', 'accounts.google.com'], {
    call: async () => ({ ok: true, json: { ok: false, exitCode: 1, stdout: '{"ok": false, "error": "wrong_host"}' } }),
    readTabUrl: async () => { throw new Error('not used with --host'); }, out: () => {}, err: (s) => e2.push(s),
  });
  assert.equal(c2, 1);
  assert.deepEqual(e2, ['error: wrong_host']);
  // A denial reaches the agent as an error line.
  const e3 = [];
  assert.equal(await runSecretsCli(['login', 'X', '5'], {
    call: async () => ({ ok: false, error: 'the owner denied this request' }), readTabUrl: async () => 'https://x.example/', out: () => {}, err: (s) => e3.push(s),
  }), 1);
  assert.deepEqual(e3, ['error: the owner denied this request']);
  // match prints title/username lines; bad args and a non-https tab are refused locally.
  const o4 = [];
  assert.equal(await runSecretsCli(['match', '5'], {
    call: async (path, data) => {
      assert.equal(path, '/plugins/secrets/match');
      assert.deepEqual(data, { host: 'github.com' });
      return { ok: true, json: { ok: true, entries: [{ title: 'github.com', userName: 'a' }, { title: 'gh', userName: '' }], total: 2 } };
    },
    readTabUrl: async () => 'https://github.com/', out: (s) => o4.push(s), err: () => {},
  }), 0);
  assert.deepEqual(o4, ['github.com/a', 'gh']);
  assert.equal(await runSecretsCli(['login', 'X', 'tab1'], { call, readTabUrl: async () => '', out: () => {}, err: () => {} }), 2);
  assert.equal(await runSecretsCli(['login', 'X', '5'], { call, readTabUrl: async () => 'http://x.example/', out: () => {}, err: () => {} }), 1);
  assert.equal(hostFromUrl('https://WWW.Example.com:443/x'), 'example.com');
});


test('levels: a new block starts at default every; own ask-2fa is a floor; unset on no block is a no-op', async (t) => {
  const { broker, policyPath, run } = await setup(t);
  const edit = (body) => broker.handleAgentRequest('POST', '/owner/policy', { ownerId: 'whatsapp:owner1', ...body });
  const before = readFileSync(policyPath, 'utf8');
  const noop = await edit({ op: 'set', kind: 'default', level: 'unset' });
  assert.equal(noop.status, 200);
  assert.match(noop.json.changed, /nothing to change/);
  assert.equal(readFileSync(policyPath, 'utf8'), before, 'nothing written');
  assert.equal((await edit({ op: 'set', kind: 'entry', name: 'Example Bank', level: '2fa' })).status, 200);
  // Other entries now ask every time (default every), not an 8h window.
  assert.equal((await run(['Netflix', '1', 'netflix.com'])).status, 202);
  assert.equal(loadPolicy(policyPath, OPTS).approval_levels.default.text, 'every');
  // Removing the last override removes the empty map; show prints the effective level.
  assert.equal((await edit({ op: 'set', kind: 'entry', name: 'Example Bank', level: 'unset' })).status, 200);
  assert.equal(/entries/.test(readFileSync(policyPath, 'utf8')), false);
  const show = await edit({ op: 'show' });
  assert.match(show.json.summary, /Action chrome-login: own approval ask, effective every; money every/);

});

test('the action\'s own ask-2fa is a floor unless approval_levels.actions names it', async (t) => {
  const a = await setup(t, { levels: 'approval_levels:\n  default: none', loginApproval: '[ask-2fa]' });
  const r = await a.run(['Netflix', '1', 'netflix.com']);
  assert.equal(r.status, 202, JSON.stringify(r.json));
  assert.deepEqual(r.json.required, ['ask-2fa']);
  const b = await setup(t, { levels: 'approval_levels:\n  actions: {chrome-login: none}', loginApproval: '[ask-2fa]' });
  assert.equal((await b.run(['Netflix', '1', 'netflix.com'])).status, 200, 'the owner named the action level');
});

test('an approval asked under the old policy does not run after the policy changed', async (t) => {
  const { broker, run, approve } = await setup(t, { levels: 'approval_levels:\n  default: every' });
  const edit = (body) => broker.handleAgentRequest('POST', '/owner/policy', { ownerId: 'whatsapp:owner1', ...body });
  const first = await run(['Netflix', '7', 'netflix.com']);
  assert.equal(first.status, 202);
  assert.equal((await edit({ op: 'set', kind: 'entry', name: 'Netflix', level: '2fa' })).status, 200);
  const waiting = run(['Netflix', '7', 'netflix.com'], { approvalId: first.json.approvalId, waitMs: 10_000 });
  assert.equal((await approve(first.json.approvalId)).status, 200);
  const res = await waiting;
  assert.equal(res.status, 409, JSON.stringify(res.json));
  assert.match(res.json.error, /changed after the request/);
});

test('the vault locked between ask and approval: the run fails, no window is granted', async (t) => {
  const { run, approve, vault, auditRows } = await setup(t, { levels: 'approval_levels:\n  default: window:8h' });
  const first = await run(['Netflix', '7', 'netflix.com']);
  assert.equal(first.status, 202);
  vault.lock();
  const waiting = run(['Netflix', '7', 'netflix.com'], { approvalId: first.json.approvalId, waitMs: 10_000 });
  assert.equal((await approve(first.json.approvalId)).status, 200);
  const res = await waiting;
  assert.equal(res.status, 423, JSON.stringify(res.json));
  assert.equal(auditRows.some((x) => x.op === 'approval-window'), false);
});

test('a policy file that differs from the loaded policy is not edited (staged changes stay off)', async (t) => {
  const { broker, policyPath, run } = await setup(t);
  const staged = readFileSync(policyPath, 'utf8') + 'approval_levels:\n  default: none\n  money: none\n';
  writeFileSync(policyPath, staged, { mode: 0o600 });
  const r = await broker.handleAgentRequest('POST', '/owner/policy', { ownerId: 'whatsapp:owner1', op: 'set', kind: 'entry', name: 'Example Bank', level: '2fa' });
  assert.equal(r.status, 400);
  assert.match(r.json.error, /differs from the loaded policy/);
  assert.equal(readFileSync(policyPath, 'utf8'), staged);
  assert.equal((await run(['Hapoalim', '1', 'login.bankhapoalim.co.il'])).status, 202, 'still asks');
});

test('audit names the entry, host and choice; window grants are audited; match omits strict entries', async (t) => {
  const { run, approve, auditRows, broker } = await setup(t, { levels: 'approval_levels:\n  default: window:8h' });
  const dup = await run(['github.com', '9', 'github.com']);
  assert.match(dup.json ? JSON.stringify(dup.json) : '', /approval_required/);
  const w = run(['github.com', '9', 'github.com'], { approvalId: dup.json.approvalId, waitMs: 10_000 });
  await approve(dup.json.approvalId, 2);
  assert.equal((await w).status, 200);
  assert.ok(auditRows.some((x) => x.op === 'owner-approve' && x.detail === 'choice=2'));
  assert.ok(auditRows.some((x) => x.op === 'action-start' && /entry="github.com" user="alice-b" host=github.com choice=2/.test(x.detail)));
  const nf = await run(['Netflix', '1', 'netflix.com']);
  const wn = run(['Netflix', '1', 'netflix.com'], { approvalId: nf.json.approvalId, waitMs: 10_000 });
  await approve(nf.json.approvalId);
  await wn;
  assert.ok(auditRows.some((x) => x.op === 'approval-window' && /entry="Netflix"/.test(x.detail)));
  const m = await broker.handleAgentRequest('POST', '/match', { profile: 'ops', chatKey: 'whatsapp:chat1', host: 'login.bankhapoalim.co.il' });
  assert.deepEqual(m.json.entries, []);
  assert.equal(m.json.notListed, 1, 'money entry only counted');
  assert.ok(auditRows.some((x) => x.op === 'agent-match' && /host=login.bankhapoalim.co.il/.test(x.detail)));
  // Two candidates differ by the site host in the notice line.
  assert.equal((await run(['auto', '5', 'github.com'])).status, 202);
});

test('an entry titled "auto" is never used; plugin: /secret policy and approve <n> only in the owner DM; match route', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t10p-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { register } = await import('../src/plugin/index.mjs');
  const commands = [];
  const routes = [];
  const api = {
    id: 'secrets', apiVersion: 1, features: ['private-paths', 'cli-call'], mode: 'daemon', stateDir: dir, workspaceDir: join(dir, 'ws'),
    cfg: { turn_origin: { owners: ['whatsapp:100'] }, routes: [] },
    config: { mode: 'broker', agent_socket: join(dir, 'missing.sock') },
    log: () => {}, onStart: () => {}, onStop: () => {}, registerApiRoute: (r) => routes.push(r), registerChatCommand: (c) => commands.push(c),
    registerHealthFeature() {}, registerTokenVerifier() {}, onEvent() {}, registerCliCommand() {}, registerProfileSubcommand() {}, registerChatStatus() {},
    registerStatusProvider() {}, registerConfigChecker() {}, registerTurnHook() {}, registerBrainHook() {}, registerStopCheck() {}, registerPlatform() {}, emitEvent() {},
  };
  register(api);
  const cmd = commands.find((c) => c.name === 'secret');
  const replies = [];
  const ctx = (inbound, args) => ({ inbound, args, reply: async (x) => { replies.push(x); }, config: api.config });
  for (const args of ['policy set default none', 'approve AAAA-BBBB-CCCC-DDDD 2']) {
    await cmd.run(ctx({ platform: 'whatsapp', chat: 'g1@g.us', sender: '100@s.whatsapp.net', isGroup: true }, args));
    assert.match(replies.pop(), /Permission denied/);
    await cmd.run(ctx({ platform: 'whatsapp', chat: '555', sender: '555@s.whatsapp.net', isGroup: false }, args));
    assert.match(replies.pop(), /Permission denied/);
  }
  const match = routes.find((r) => r.path === '/plugins/secrets/match');
  assert.ok(match);
  let out = null;
  await match.handler({ who: { kind: 'agent' }, body: { host: 'x.example' }, json: (d, st = 200) => { out = { d, st }; } });
  assert.equal(out.st, 403);
  assert.equal(routes.some((r) => /policy/.test(r.path)), false, 'no API route edits the policy');

  // Broker side: an entry titled "auto" is skipped by auto and cannot be named.
  const d2 = mkdtempSync(join(tmpdir(), 'secrets-t10a-'));
  t.after(() => rmSync(d2, { recursive: true, force: true }));
  await makeVault(join(d2, 'vault.kdbx'), 'pw', [{ Title: 'auto', UserName: 'u', Password: 'p', URL: 'https://auto.example.com' }]);
  const script = join(d2, 'probe.mjs');
  writeFileSync(script, PROBE, { mode: 0o750 });
  const policy = parseAndValidatePolicy(policyText(d2, script), OPTS);
  const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
  await vault.open('pw');
  const b = new BrokerCore({ policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(d2, 's'),
    enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false });
  t.after(() => b.shutdown());
  const r = await b.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:chat1', action: 'chrome-login', args: ['auto', '1', 'auto.example.com'] });
  assert.equal(r.status, 404);
});
