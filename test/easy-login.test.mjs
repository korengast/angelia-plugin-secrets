// Automatic unlock from the login Keychain (owner opt-in), subdomain and alias host matching, the
// setup script. The real `security` tool is never run: tests inject a runner or a fake binary.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { CC_SECOND_LEVEL, PUBLIC_2LD, SHARED_HOSTING, hostFit, isSubdomainOf, isValidHostArg } from '../src/broker/entry-select.mjs';
import { matchesPublicSuffix, parsePublicSuffixes, readPublicSuffixText } from '../src/broker/public-suffix.mjs';
import { assertPinsKept, serializePolicyDoc, vaultCoreChanged } from '../src/broker/policy-edit.mjs';
import { loadPolicy, parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { hostFromUrl } from '../src/cli/secrets-cli.mjs';
import { assertLocalModeAllowed, checkSecretsConfig } from '../src/plugin/checks.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { autoUnlockFromKeychain } from '../src/plugin/keychain-unlock.mjs';
import { passwordCandidates, runSecurity } from '../src/shared/keychain.mjs';
import { buildChromeLogin, setupEasyLogin as realSetup } from '../scripts/setup-easy-login.mjs';
import { makeTempDir, sha256Hex } from './helpers/index.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const PASS = 'Fake-Master-Pass-77';
const SCRIPT_PY = fileURLToPath(new URL('../examples/actions/chrome_login.py', import.meta.url));
const OPTS = { enforceOwnership: false };
// Never the real Keychain lookup in a test.
const setupEasyLogin = (args, o = {}) => realSetup(args, { platform: 'darwin', findItem: () => 0, ...o });
const hex = (s) => Buffer.from(s, 'utf8').toString('hex');
const okRun = (text) => async () => ({ code: 0, stdout: Buffer.from(text, 'utf8'), timedOut: false });
const exitRun = (code) => async () => ({ code, stdout: Buffer.alloc(0), timedOut: false });

async function makeVault(path, pass, entries = []) {
  const v = new KdbxVault(path, { kdf: FAST_KDF });
  await v.create(pass);
  v.lock();
  if (entries.length === 0) return;
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(pass));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  for (const e of entries) {
    const entry = db.createEntry(db.getDefaultGroup());
    for (const [k, val] of Object.entries(e)) entry.fields.set(k, k === 'Password' ? kdbxweb.ProtectedValue.fromString(val) : val);
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 });
}

const KEYCHAIN = `  keychain_service: test-service
  keychain_account: test account
  keychain_readable_by_same_user: true`;

const vaultPolicy = (dir, extra = KEYCHAIN) => `version: 1
owners: [whatsapp:10000000001]
vault:
  backend: kdbx
  path: ${join(dir, 'v.kdbx')}
  unlock: sealed
  read_only: true
${extra}
`;

test('policy: the Keychain unlock needs the opt-in and a sealed kdbx vault', async (t) => {
  const dir = makeTempDir(t);
  const parse = (extra, edit = (s) => s) => parseAndValidatePolicy(edit(vaultPolicy(dir, extra)));
  const p = parse(KEYCHAIN);
  assert.equal(p.vault.keychain_service, 'test-service');
  assert.equal(p.vault.keychain_account, 'test account');
  assert.equal(p.vault.keychain_readable_by_same_user, true);
  assert.throws(() => parse(KEYCHAIN.replace('  keychain_account: test account\n', '')), /needs vault\.keychain_account/);
  assert.throws(() => parse(KEYCHAIN, (s) => s.replace('sealed', 'unattended')), /unlock: "sealed"/);
  assert.throws(() => parse(KEYCHAIN, (s) => s.replace('kdbx\n', 'local-aes\n').replace('  read_only: true\n', '')), /backend: "kdbx"/);
  assert.throws(() => parse(`${KEYCHAIN}\n  auto_relock_minutes: 30`), /does not go with vault\.auto_relock_minutes/);
  assert.throws(() => parse('  keychain_readable_by_same_user: true'), /need vault\.keychain_service/);
  assert.throws(() => parse(KEYCHAIN.replace('test-service', '"-w"')), /invalid/);
  assert.throws(() => parse(KEYCHAIN.replace(': true', ': "yes"')), /must be boolean/);

  const stateDir = join(dir, 'state');
  const cfg = { defaults: { handoff: 'whatsapp:10000000001', private_paths: [dir] }, profiles: { ops: { backend: 'claude-code', sandbox: false } }, turn_origin: { owners: ['whatsapp:10000000001'] } };
  const pc = { mode: 'local', local_dir: join(dir, 'local') };
  assert.doesNotThrow(() => assertLocalModeAllowed(cfg, stateDir, pc, p, { platform: 'darwin' }));
  assert.throws(() => assertLocalModeAllowed(cfg, stateDir, pc, p, { platform: 'linux' }), /only on macOS/);
  assert.deepEqual((await checkSecretsConfig(cfg, stateDir, pc, { platform: 'darwin', policy: p })).filter((i) => /keychain/i.test(i)), []);
  const noOptIn = parse('  keychain_service: test-service');
  assert.throws(() => assertLocalModeAllowed(cfg, stateDir, pc, noOptIn, { platform: 'darwin' }), /refused without policy\.vault\.keychain_readable_by_same_user/);
  // The plaintext modes keep their rule for unsandboxed profiles.
  const unattended = parse('', (s) => s.replace('sealed', 'unattended'));
  assert.throws(() => assertLocalModeAllowed(cfg, stateDir, pc, unattended, { platform: 'darwin' }), /unattended mode refuses unsandboxed/);
  // A changed Keychain setting needs a restart, not a reload.
  assert.equal(vaultCoreChanged(p.vault, noOptIn.vault), true);
});

test('security runner: call shape, clean env, stderr dropped, timeout kills', async (t) => {
  const dir = makeTempDir(t);
  const bin = join(dir, 'security');
  const log = join(dir, 'call.txt');
  writeFileSync(bin, `#!/bin/sh\n{ printf '%s\\n' "$@"; echo "--env"; /usr/bin/env; } > '${log}'\necho noise >&2\nprintf '%s\\n' '${PASS}'\n`, { mode: 0o700 });
  process.env.T11_MARK = 'must-not-pass';
  t.after(() => delete process.env.T11_MARK);
  const r = await runSecurity(['find-generic-password', '-s', 's', '-a', 'a', '-w'], { bin });
  assert.deepEqual([r.code, r.timedOut, r.stdout.toString()], [0, false, `${PASS}\n`]);
  const [args, env] = readFileSync(log, 'utf8').split('--env\n');
  assert.deepEqual(args.trim().split('\n'), ['find-generic-password', '-s', 's', '-a', 'a', '-w']);
  assert.doesNotMatch(env, /T11_MARK|Fake-Master/);
  writeFileSync(bin, '#!/bin/sh\nexec /bin/sleep 30\n', { mode: 0o700 });
  const t0 = Date.now();
  const slow = await runSecurity([], { bin, timeoutMs: 200 });
  assert.equal(slow.timedOut, true);
  assert.ok(Date.now() - t0 < 5_000);
  assert.equal((await runSecurity([], { bin: join(dir, 'none') })).code, null);
});

test('password output: one newline, hex for non-ASCII, ambiguous hex gives both', () => {
  const c = (s) => passwordCandidates(Buffer.from(s)).map((b) => b.toString('utf8'));
  assert.deepEqual(c('plain pass 1\n'), ['plain pass 1']);
  assert.deepEqual(c('ends-with-space \n'), ['ends-with-space ']);
  assert.deepEqual(c(`${hex('סיסמה-é')}\n`), ['סיסמה-é', hex('סיסמה-é')]);
  assert.deepEqual(c('616263\n'), ['616263'], 'plain ASCII is never printed as hex');
  assert.deepEqual(c('ABCDEF\n'), ['ABCDEF']);
  assert.deepEqual(c('\n'), []);
});

test('auto unlock: ok, non-ASCII, every failure keeps the vault locked with a reason', async (t) => {
  const dir = makeTempDir(t);
  const path = join(dir, 'v.kdbx');
  const heb = 'סיסמה-é';
  await makeVault(path, PASS);
  await makeVault(join(dir, 'heb.kdbx'), heb);
  const attempt = async (run, p = path) => {
    const vault = new KdbxVault(p, { kdf: FAST_KDF, readOnly: true });
    const unlockManager = new UnlockManager({ vault, mode: 'sealed' });
    let calls = 0;
    const res = await autoUnlockFromKeychain({
      vault, unlockManager, service: 's', account: 'a',
      run: async (args) => { calls += 1; return run(args, unlockManager); },
    });
    assert.ok(calls <= 1, 'one read only');
    assert.equal(JSON.stringify(res).includes(PASS), false);
    return { res, open: vault.isUnlocked(), unlockManager };
  };
  assert.deepEqual((await attempt(okRun(`${PASS}\n`))).res, { ok: true });
  assert.equal((await attempt(okRun(`${hex(heb)}\n`), join(dir, 'heb.kdbx'))).open, true);
  const reasons = [
    [exitRun(44), 'item-missing'], [exitRun(36), 'keychain-locked'], [exitRun(152), 'keychain-locked'], [exitRun(51), 'denied'], [exitRun(128), 'denied'],
    [exitRun(1), 'read-failed'], [exitRun(null), 'read-failed'], [okRun('\n'), 'read-failed'],
    [async () => { throw new Error(PASS); }, 'read-failed'],
    [async () => ({ code: null, stdout: Buffer.alloc(0), timedOut: true }), 'timeout'],
    [okRun('not-the-pass\n'), 'wrong-password'],
  ];
  for (const [run, reason] of reasons) {
    const r = await attempt(run);
    assert.equal(r.res.reason, reason);
    assert.ok(r.res.text);
    if (reason === 'read-failed') assert.match(r.res.text, /Keychain may be locked/);
    assert.equal(r.open, false);
  }
  assert.equal((await attempt(okRun(PASS), join(dir, 'gone.kdbx'))).res.reason, 'vault-missing');
  assert.equal(readdirSync(dir).includes('gone.kdbx'), false, 'never creates a vault');
  // A lock that comes while the Keychain is read wins.
  const raced = await attempt(async (_args, um) => { um.lock(); return okRun(PASS)(); });
  assert.deepEqual([raced.res, raced.open], [null, false]);
});

async function startPlugin(t, run) {
  const dir = makeTempDir(t);
  const localDir = join(dir, 'local');
  mkdirSync(localDir, { mode: 0o700 });
  await makeVault(join(dir, 'v.kdbx'), PASS);
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, vaultPolicy(dir), { mode: 0o600 });
  const owner = '10000000001';
  const config = { mode: 'local', policy_path: policyPath, local_dir: localDir, approval_chat: `whatsapp:${owner}` };
  const cfg = {
    defaults: { handoff: `whatsapp:${owner}`, private_paths: [dir] },
    turn_origin: { owners: [`whatsapp:${owner}`] },
    profiles: { ops: { backend: 'claude-code', sandbox: false } },
    routes: [{ platform: 'whatsapp', chat: owner, profile: 'ops' }],
    plugins: { secrets: { enabled: true, config } },
  };
  const h = { sent: [], logs: [], replies: [], calls: 0 };
  let command = null;
  let status = null;
  registerWithTestOverridesForTests({
    features: ['private-paths', 'cli-call'], stateDir: join(dir, 'state'), cfg, config,
    log: (l) => h.logs.push(l),
    onStart: (fn) => { h.start = () => fn({ send: async (_chat, text) => { h.sent.push(text); } }); },
    onStop: (fn) => { h.stop = fn; },
    registerChatCommand: (c) => { command = c; },
    registerApiRoute: () => {}, registerConfigChecker: () => {}, registerTurnHook: () => {},
    registerStatusProvider: (fn) => { status = fn; },
  }, { platform: 'darwin', runSecurity: async (...a) => {
    if (a[0].includes('-w')) h.calls += 1; // reads of the password; /secret status only looks if the item is there
    return run(...a);
  } });
  h.secret = async (args) => {
    await command.run({
      args, isOwner: true, cfg, key: `whatsapp:${owner}`, profile: 'ops',
      inbound: { platform: 'whatsapp', chat: owner, sender: `${owner}@s.whatsapp.net`, isGroup: false },
      reply: async (x) => { h.replies.push(x); },
    });
    return h.replies.at(-1);
  };
  h.status = () => status();
  h.audit = () => readFileSync(join(localDir, 'audit.jsonl'), 'utf8');
  t.after(() => h.stop());
  await h.start();
  return h;
}

test('plugin start: unlocks once, /secret lock holds until a restart', async (t) => {
  const h = await startPlugin(t, okRun(`${PASS}\n`));
  assert.equal(h.status().unlocked, true);
  assert.deepEqual(h.sent, [], 'no message when it works');
  assert.match(h.audit(), /"vault-auto-unlock".*"ok"/);
  assert.equal(await h.secret('lock'), 'Vault locked.');
  assert.match(await h.secret('status'), /: locked\./);
  assert.equal(await h.secret('list'), 'The vault is locked, send /secret unlock.');
  assert.equal(h.calls, 1, 'no second try by itself');
  await h.stop();
  await h.start();
  assert.equal(h.calls, 2);
  assert.match(await h.secret('status'), /: unlocked\./);
  assert.equal(JSON.stringify([h.sent, h.logs, h.replies, h.audit()]).includes(PASS), false);
});

test('plugin start: a failure gives one owner line, status and audit, and /secret unlock stays', async (t) => {
  for (const [run, re] of [[okRun('Wrong-Pass-88\n'), /does not open the vault/], [exitRun(152), /Keychain is locked/]]) {
    const h = await startPlugin(t, run);
    assert.equal(h.sent.length, 1);
    assert.match(h.sent[0], re);
    assert.match(h.sent[0], /send \/secret unlock/);
    const st = await h.secret('status');
    assert.match(st, /: locked\./);
    assert.match(st, re);
    assert.match(h.audit(), /"vault-auto-unlock".*"failed"/);
    if (h.sent[0].includes('Keychain is locked')) assert.match(h.audit(), /keychain-locked \(security exit 152\)/);
    assert.equal(h.calls, 1);
    assert.equal(JSON.stringify([h.sent, h.logs, h.replies, h.audit()]).includes('Wrong-Pass-88'), false);
  }
});

test('plugin start: a Keychain dialog that hangs does not hold up the start', async (t) => {
  let release;
  const t0 = Date.now();
  const h = await startPlugin(t, () => new Promise((r) => { release = r; }));
  assert.ok(Date.now() - t0 < 8_000);
  assert.equal(h.status().unlocked, false);
  release({ code: null, stdout: Buffer.alloc(0), timedOut: true });
  for (let i = 0; i < 100 && h.sent.length === 0; i++) await new Promise((r) => setTimeout(r, 20));
  assert.match(h.sent[0], /did not answer in time/);
});

// [url, AngeliaHosts, aliases, page host, fit]
const FITS = [
  ['https://www.site.example/x', '', [], 'site.example', 'own'],
  ['https://site.example', '', [], 'www.site.example', 'own'],
  ['https://site.example', '', [], 'login.site.example', 'subdomain'],
  ['https://site.example', '', [], 'a.b.site.example', 'subdomain'],
  ['https://site.example', '', [], 'login.site.example.', 'subdomain'],
  ['https://site.example:8443/x', '', [], 'login.site.example', null],
  ['https://login.site.example', '', [], 'site.example', null],
  ['https://mybank.example', '', [], 'evilmybank.example', null],
  ['https://mybank.example', '', [], 'mybank.example.evil.example', null],
  ['http://site.example', '', [], 'site.example', null],
  ['http://site.example', '', [], 'login.site.example', null],
  ['https://co.il', '', [], 'bank.co.il', null],
  ['https://co.kr', '', [], 'bank.co.kr', null],
  ['https://me.github.io', '', [], 'other.github.io', null],
  ['https://github.io', '', [], 'other.github.io', null],
  ['https://me.github.io', '', [], 'x.me.github.io', 'subdomain'],
  ['https://wordpress.com', '', [], 'wordpress.com', 'own'],
  ['https://wordpress.com', '', [], 'evil.wordpress.com', null],
  ['https://azure.com', '', [], 'evil.cloudapp.azure.com', null],
  ['https://google.com', '', [], 'sites.google.com', null],
  ...['pythonanywhere.com', 'netlify.com', 'bandcamp.com', 'zendesk.com', 'atlassian.net', 'my.site.com', 'nip.io', 'sslip.io']
    .map((d) => [`https://www.${d}`, '', [], `evil.${d}`, null]),
  ['https://site.com', '', [], 'evil.my.site.com', null],
  ['https://ck', '', [], 'shop.ck', null],
  ['https://shop.ck', '', [], 'evil.shop.ck', null],
  ['https://www.ck', '', [], 'login.www.ck', null], // "www." is dropped from an entry host, so this is "ck"
  ['https://city.kobe.jp', '', [], 'login.city.kobe.jp', 'subdomain'],
  ['https://other.kobe.jp', '', [], 'login.other.kobe.jp', null],
  ['https://a@b@good.com', '', [], 'good.com', null],
  ['https://user@good.com/x', '', [], 'good.com', 'own'],
  ['https://go\tod.com', '', [], 'good.com', null],
  ['https://good.com:99999', '', [], 'good.com', null],
  ['https://good.com\\@evil.com', '', [], 'evil.com', null],
  ['https://good.com\\@evil.com', '', [], 'good.com', 'own'], // as Chrome reads it
  ['https://google.com', '', [], 'accounts.google.com', 'subdomain'],
  ['https://web.de', '', [], 'auth.web.de', 'subdomain'],
  ['https://eu-west-1.compute.amazonaws.com', '', [], 'x.eu-west-1.compute.amazonaws.com', null],
  ['https://1.1', '', [], '192.168.1.1', null],
  ['https://בנק.example', '', [], 'xn--4dbrk0ce.example', null],
  ['https://xn--4dbrk0ce.example', '', [], 'login.xn--4dbrk0ce.example', 'subdomain'],
  ['https://a.example', 'login.other.example', [], 'login.other.example', 'own'],
  ['https://a.example', 'login.other.example', [], 'x.login.other.example', null],
  ['https://www.mybank.example', '', ['mybank-login.example', 'mybank.example'], 'login.mybank-login.example', 'alias-subdomain'],
  ['https://www.mybank.example', '', ['mybank-login.example'], 'mybank-login.example', 'alias'],
  ['https://www.mybank.example', '', ['mybank-login.example'], 'evilmybank-login.example', null],
  ['https://www.mybank.example', '', [], 'login.mybank-login.example', null],
  ['', '', ['mycard.example'], 'www.mycard.example', 'alias'],
  // Another port is another service on that host. A host that the owner names on its own still fits.
  ['https://nas.example.com:8443/', '', [], 'nas.example.com', null],
  ['https://example.com:8443', '', [], 'login.example.com', null],
  ['example.com:80', '', [], 'example.com', null],
  ['https://example.com:443/', '', [], 'example.com', 'own'],
  ['https://example.com:/', '', [], 'example.com', 'own'],
  ['https://nas.example.com:8443/', 'nas.example.com', [], 'nas.example.com', 'own'],
  ['https://nas.example.com:8443/', 'nas.example.com:8443', [], 'nas.example.com', null],
];

test('host rules: one table for the broker and chrome_login.py', (t) => {
  for (const [url, angeliaHosts, aliases, page, want] of FITS) {
    assert.equal(hostFit({ url, angeliaHosts }, aliases, isValidHostArg(page)), want, `${url} ${page}`);
  }
  const py = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cl", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
rows = json.load(sys.stdin)
print(json.dumps({"fit": [m.host_allowed(m.norm_host(h), u, x, ",".join(a)) for u, x, a, h, _ in rows],
  "lists": [sorted(m.PUBLIC_2LD), sorted(m.SHARED_HOSTING), sorted(m.CC_SECOND_LEVEL)]}))`;
  const dir = makeTempDir(t);
  const built = join(dir, 'chrome_login.py');
  writeFileSync(built, buildChromeLogin());
  const ask = (file) => JSON.parse(execFileSync('python3', ['-I', '-B', '-c', py, file], { input: JSON.stringify(FITS), encoding: 'utf8' }));
  const out = ask(built);
  assert.deepEqual(out.fit, FITS.map((r) => r[4] !== null));
  // No list inside, or a damaged one: exact hosts only.
  const exactOnly = FITS.map((r) => r[4] === 'own' || r[4] === 'alias');
  assert.deepEqual(ask(SCRIPT_PY).fit, exactOnly);
  writeFileSync(built, buildChromeLogin().toString('utf8').replace('\nco.kr\n', '\n'));
  assert.deepEqual(ask(built).fit, exactOnly);
  assert.deepEqual(out.lists, [PUBLIC_2LD, SHARED_HOSTING, CC_SECOND_LEVEL].map((s) => [...s].sort()));
  assert.equal(hostFromUrl('https://site.example:8443/'), null, 'the CLI refuses a port before the owner is asked');
  assert.equal(hostFromUrl('http://site.example/'), null);
});

const PROBE = `#!${process.execPath}
import { createHash } from 'node:crypto';
let raw = '';
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => {
  const s = JSON.parse(raw);
  process.stdout.write(JSON.stringify({ ok: true, aliases: createHash('sha256').update(s['$ENTRY#AngeliaAliases?']).digest('hex').slice(0, 16), pwLen: s['$ENTRY#Password'].length }) + '\\n');
});
`;

const actionPolicy = (dir, script, sha, { secrets = ', "$ENTRY#AngeliaAliases?"', tail = '', vault = '  read_only: true' } = {}) => `version: 1
owners: [whatsapp:owner1]
vault:
  backend: kdbx
  path: ${join(dir, 'v.kdbx')}
  unlock: sealed
${vault}
actions:
  chrome-login:
    script: ${script}
    sha256: ${sha}
    entry_arg: 0
    host_arg: 2
    secrets: ["$ENTRY#UserName?", "$ENTRY#Password", "$ENTRY#URL"${secrets}]
    inject: stdin
    allow_args: ["[^\\\\x00-\\\\x1f#]{1,128}"]
    approval: [ask]
profiles:
  ops:
    allow_actions: [chrome-login]
    chats: [whatsapp:chat1]
approval_levels:
  default: window:8h
${tail}`;

const ALIASES = `host_aliases:
  "Bank-Main": [mybank-login.example, mybank.example]
`;

const SITE_ENTRIES = [
  { Title: 'Bank-Main', UserName: 'l', Password: 'pw-bank', URL: 'https://www.mybank.example' },
  { Title: 'Bank-Other', UserName: 'o', Password: 'pw-other', URL: 'https://www.mybank.example' },
  { Title: 'Site', UserName: 's', Password: 'pw-site', URL: 'https://site.example', AngeliaAliases: 'evil.example' },
  { Title: 'Site mail', UserName: 'm', Password: 'pw-mail', URL: 'https://mail.site.example' },
  { Title: 'Site two', UserName: 't', Password: 'pw-two', URL: 'https://www.site.example' },
];

async function setupBroker(t, { entries = SITE_ENTRIES, scriptBytes = PROBE, scriptName = 'probe.mjs', ...opts } = {}) {
  const dir = makeTempDir(t);
  await makeVault(join(dir, 'v.kdbx'), PASS, entries);
  const script = join(dir, scriptName);
  writeFileSync(script, scriptBytes, { mode: 0o750 });
  const policy = parseAndValidatePolicy(actionPolicy(dir, script, sha256Hex(scriptBytes), { tail: ALIASES, ...opts }));
  const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
  await vault.open(PASS);
  const notices = [];
  const broker = new BrokerCore({
    policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'),
    enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, allowSameUidFallback: true,
    allowNoCgroup: true, onNotice: (n) => notices.push(n),
  });
  t.after(() => broker.shutdown());
  const run = (args, extra = {}) => broker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:chat1', action: 'chrome-login', args, ...extra });
  const notice = (r) => notices.find((n) => n.approvalId === r.json.approvalId).text;
  const approve = async (r) => {
    const code = /\/secret approve (\S+)/.exec(notice(r))[1];
    assert.equal((await broker.handleAgentRequest('POST', '/owner/approve', { ownerId: 'whatsapp:owner1', code })).status, 200);
  };
  return { broker, vault, run, notice, approve, script };
}

test('broker: alias only for its title, real page host in the approval, a window per subdomain', async (t) => {
  const { run, notice, approve } = await setupBroker(t, { tail: `  entries: {"Bank-Main": "window:8h"}\n${ALIASES}` });
  const args = ['Bank-Main', '7', 'login.mybank-login.example'];
  const asked = await run(args);
  assert.equal(asked.status, 202, JSON.stringify(asked.json));
  assert.match(notice(asked), /for \u2068login\.mybank-login\.example\u2069\n/);
  assert.match(notice(asked), /Site: \u2068`login\.mybank-login\.example`\u2069/);
  await approve(asked);
  const done = await run(args, { approvalId: asked.json.approvalId, waitMs: 10_000 });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  const out = JSON.parse(done.json.stdout);
  assert.equal(out.aliases, sha256Hex('mybank-login.example,mybank.example').slice(0, 16));
  assert.equal(out.pwLen, 'pw-bank'.length);

  // The window covers the approved page host, not its siblings.
  assert.equal((await run(args)).status, 200);
  assert.equal((await run(['Bank-Main', '7', 'start.mybank-login.example'])).status, 202);
  assert.equal((await run(['Bank-Main', '7', 'mybank.example'])).status, 202);

  assert.equal((await run(['Bank-Other', '7', 'login.mybank-login.example'])).status, 404, 'the alias is for one title');
  assert.equal((await run(['Bank-Main', '7', 'evilmybank.example'])).status, 404);
  assert.equal((await run(['Site', '7', 'evil.example'])).status, 404, 'a vault field cannot make an alias');
});

test('broker: the exact host wins, two subdomain fits go to the choice, match sorts exact first', async (t) => {
  const { broker, run, notice } = await setupBroker(t);
  const exact = await run(['auto', '7', 'mail.site.example']);
  assert.match(notice(exact), /Entry: \u2068Site mail\u2069/);
  const two = await run(['auto', '7', 'login.site.example']);
  assert.match(notice(two), /Site: \u2068`login\.site\.example`/);
  assert.match(notice(two), /2 entries fit\. Which one\?/);
  const m = await broker.handleAgentRequest('POST', '/match', { profile: 'ops', chatKey: 'whatsapp:chat1', host: 'mail.site.example' });
  assert.deepEqual(m.json.entries.map((e) => e.title), ['Site mail', 'Site', 'Site two']);
});

test('broker: an action that does not hand the aliases to its script does not use them', async (t) => {
  const { run } = await setupBroker(t, { secrets: '' });
  assert.equal((await run(['Bank-Main', '7', 'login.mybank-login.example'])).status, 404);
  assert.equal((await run(['Bank-Main', '7', 'login.mybank.example'])).status, 202);
});

test('errors say what to do; host_aliases are validated and closed to chat edits', async (t) => {
  const { vault, run, broker } = await setupBroker(t);
  assert.match((await run(['Site', '7'])).json.error, /page's site host as argument \[3\].*angelia-secrets login/);
  vault.lock();
  const locked = await run(['Site', '7', 'site.example']);
  assert.deepEqual([locked.status, locked.json.error], [423, 'the vault is locked, send /secret unlock']);
  assert.equal((await broker.handleAgentRequest('POST', '/match', { profile: 'ops', chatKey: 'whatsapp:chat1', host: 'site.example' })).json.error, 'the vault is locked, send /secret unlock');

  const p = (tail, o = {}) => parseAndValidatePolicy(actionPolicy('/tmp/t11', '/bin/echo', 'a'.repeat(64), { tail, ...o }));
  for (const bad of ['{X: [co.il]}', '{X: [co.kr]}', '{X: [shop.ck]}', '{X: [duckdns.org]}', '{X: []}', '{X: site.example}', '{auto: [site.example]}', '{X: ["בנק.example"]}', '[a]']) {
    assert.throws(() => p(`host_aliases: ${bad}\n`), /host_aliases/, bad);
  }
  assert.throws(() => p('', { secrets: ', "$ENTRY#AngeliaAliases"' }), /with the "\?"/);
  assert.throws(() => parseAndValidatePolicy(actionPolicy('/tmp/t11', '/bin/echo', 'a'.repeat(64)).replace('    host_arg: 2\n', '')), /AngeliaAliases\?" needs host_arg/);
  assert.throws(() => assertPinsKept(p(ALIASES), p(''), null), /host_aliases/);
});

test('setup script: safe edit, idempotent, refuses unexpected shapes', (t) => {
  const dir = makeTempDir(t);
  const script = join(dir, 'chrome_login.py');
  const old = '#!/usr/bin/python3 -I\nprint("old")\n';
  const policyPath = join(dir, 'policy.yaml');
  const reset = (edit = (s) => s) => {
    writeFileSync(script, old, { mode: 0o700 });
    writeFileSync(policyPath, edit(actionPolicy(dir, script, sha256Hex(old), { secrets: '', vault: '  read_only: true\n  auto_relock_minutes: 60' })), { mode: 0o600 });
  };
  const args = ['--policy', policyPath, '--keychain-service', 'svc', '--keychain-account', 'acc', '--keychain-readable-by-same-user',
    '--alias', 'Bank-Main=mybank-login.example,mybank.example', '--alias', 'Card-Main=mycard.example'];
  reset();
  const before = readFileSync(policyPath, 'utf8');
  assert.match(setupEasyLogin(args), /^OK: automatic unlock is on, 2 host alias\(es\) in the policy, each new login page asks first \(chrome-login\), auto_relock_minutes removed\. .*\/restart: send it now\.$/);
  const p = loadPolicy(policyPath, OPTS);
  assert.equal(p.vault.keychain_readable_by_same_user, true);
  assert.deepEqual({ ...p.host_aliases }, { 'Bank-Main': ['mybank-login.example', 'mybank.example'], 'Card-Main': ['mycard.example'] });
  assert.equal(p.approval_levels.default.text, 'window:8h');
  assert.equal(p.actions['chrome-login'].secrets.includes('$ENTRY#AngeliaAliases?'), true);
  assert.equal(p.actions['chrome-login'].sha256, sha256Hex(readFileSync(script)));
  assert.ok(readFileSync(script).equals(buildChromeLogin()));
  assert.deepEqual([statSync(policyPath).mode & 0o777, statSync(script).mode & 0o777], [0o600, 0o700]);
  const backups = readdirSync(dir).filter((f) => f.includes('.before-easy-login-'));
  assert.equal(backups.length, 2);
  assert.equal(readFileSync(join(dir, backups.find((f) => f.startsWith('policy'))), 'utf8'), before);

  assert.match(setupEasyLogin(args), /nothing changed/);
  assert.equal(readdirSync(dir).filter((f) => f.includes('.before-easy-login-')).length, 2);

  // A run that stopped after the script was written is finished by the next run.
  reset();
  writeFileSync(script, buildChromeLogin(), { mode: 0o700 });
  assert.match(setupEasyLogin(args, { now: () => new Date(0) }), /^OK/);

  const refuses = (edit, a, re) => {
    reset(edit);
    const text = readFileSync(policyPath, 'utf8');
    assert.throws(() => setupEasyLogin(a), re);
    assert.equal(readFileSync(policyPath, 'utf8'), text);
    assert.equal(readFileSync(script, 'utf8'), old);
  };
  refuses(undefined, args.filter((x) => x !== '--keychain-readable-by-same-user'), /every program of this macOS user/);
  refuses((s) => s.replace('  auto_relock_minutes: 60\n', '').replace('unlock: sealed', 'unlock: unattended'), args, /unexpected policy/);
  refuses((s) => s.replace('    host_arg: 2\n', ''), args, /action "chrome-login" uses chrome_login\.py without host_arg/);
  refuses((s) => s.replace(sha256Hex(old), 'b'.repeat(64)), args, /does not match its pin/);
  refuses(undefined, [...args, '--alias', 'X=co.il'], /host_aliases/);
  refuses(undefined, [...args, '--alias', 'X=co.kr'], /host_aliases/);
  refuses((s) => `${s}\nsurprise: 1\n`, args, /unknown key/);
});

test('public suffix data: checksum, wildcard and exception rules, fails closed', () => {
  const text = readPublicSuffixText();
  assert.match(text, /Mozilla Public[\s\S]*publicsuffix\.org[\s\S]*VERSION: \S+/);
  const rules = parsePublicSuffixes(text);
  const is = (h) => matchesPublicSuffix(rules, h);
  assert.deepEqual(['com', 'co.kr', 'github.io', 'any.ck', 'x.kobe.jp', 'unlistedtld'].map(is), [true, true, true, true, true, true]);
  assert.deepEqual(['example.com', 'www.ck', 'city.kobe.jp', 'a.b.ck'].map(is), [false, false, false, false]);
  for (const bad of ['', text.replace('\nco.kr\n', '\n'), text.slice(0, -5), text.replace(/RULES-SHA256: ./, 'RULES-SHA256: z')]) {
    assert.throws(() => parsePublicSuffixes(bad), /damaged/);
  }
  assert.throws(() => readPublicSuffixText('/nonexistent/public-suffixes.txt'), /ENOENT/);
  assert.equal(isSubdomainOf('login.site.example', 'site.example', null), false, 'no list: no subdomains');
});

test('level none: free on the own host only, else one ask per page host', async (t) => {
  const { run, notice, approve } = await setupBroker(t, { tail: `  entries: {Site: none, "Bank-Main": none, "Site two": none}\n${ALIASES}` });
  const free = await run(['Site', '7', 'site.example']);
  assert.equal(free.status, 200, JSON.stringify(free.json));
  for (const args of [['Site', '7', 'login.site.example'], ['Bank-Main', '7', 'mybank-login.example']]) {
    const asked = await run(args);
    assert.equal(asked.status, 202, args.join(' '));
    assert.match(notice(asked), /Your yes: for 8 hours, this entry on this host, without asking again/);
    await approve(asked);
    assert.equal((await run(args, { approvalId: asked.json.approvalId, waitMs: 10_000 })).status, 200);
    assert.equal((await run(args)).status, 200, 'the same page host is open now');
  }
  assert.equal((await run(['Site', '7', 'other.site.example'])).status, 202, 'another page host asks again');
  // auto: "Site mail" is level window by default; its own subdomain fits three entries.
  const auto = await run(['auto', '7', 'login.site.example']);
  assert.equal(auto.status, 202, 'two entries at none still ask');
  assert.equal((await run(['auto', '7', 'login.mybank-login.example'])).status, 202, 'auto with one entry at none asks on an alias host');
});

test('one alias title on two entries: the approval shows the user and site of each', async (t) => {
  const { run, notice } = await setupBroker(t, {
    entries: [
      { Title: 'Bank-Main', UserName: 'user-a', Password: 'pw-a', URL: 'https://www.mybank.example' },
      { Title: 'Bank-Main', UserName: 'user-b', Password: 'pw-b', URL: 'https://mybank-login.example' },
    ],
  });
  const text = notice(await run(['Bank-Main', '7', 'login.mybank-login.example']));
  assert.match(text, /2 entries fit\. Which one\?/);
  assert.match(text, /1\) .*user-a\S*, \S*mybank\.example/);
  assert.match(text, /2\) .*user-b\S*, \S*mybank-login\.example/);
});

test('a script changed under the running broker says to restart', async (t) => {
  const { run, approve, script } = await setupBroker(t);
  writeFileSync(script, `${PROBE}// changed\n`, { mode: 0o750 });
  const asked = await run(['Site', '7', 'site.example']);
  await approve(asked);
  const done = await run(['Site', '7', 'site.example'], { approvalId: asked.json.approvalId, waitMs: 10_000 });
  assert.equal(done.status, 409);
  assert.match(done.json.error, /^the script changed, send \/restart/);
});

test('the built chrome_login.py runs through the pinned runner', async (t) => {
  const { run, approve } = await setupBroker(t, { scriptBytes: buildChromeLogin(), scriptName: 'chrome_login.py' });
  // A bad tab id stops the script before it talks to Chrome.
  const asked = await run(['Site', 'not-a-tab', 'site.example']);
  await approve(asked);
  const done = await run(['Site', 'not-a-tab', 'site.example'], { approvalId: asked.json.approvalId, waitMs: 15_000 });
  assert.equal(JSON.parse(done.json.stdout).error, 'bad_tab_id', JSON.stringify(done.json));
});

test('setup: macOS and item checks, reserved titles, same-second backups, a written-back policy with TOTP', (t) => {
  const dir = makeTempDir(t);
  const script = join(dir, 'chrome_login.py');
  const policyPath = join(dir, 'policy.yaml');
  const old = '#!/usr/bin/python3 -I\nprint("old")\n';
  writeFileSync(script, old, { mode: 0o700 });
  /** @type {any} */
  const doc = parseYamlLite(actionPolicy(dir, script, sha256Hex(old), { secrets: '' }));
  doc.actions['chrome-totp'] = { ...doc.actions['chrome-login'], secrets: ['$ENTRY#URL', '$ENTRY#otp?'] };
  doc.profiles.ops.allow_actions.push('chrome-totp');
  writeFileSync(policyPath, serializePolicyDoc(doc), { mode: 0o600 });
  const before = readFileSync(policyPath, 'utf8');
  const base = ['--policy', policyPath, '--keychain-service', 'svc', '--keychain-account', 'acc', '--keychain-readable-by-same-user'];

  assert.throws(() => setupEasyLogin(base, { platform: 'linux' }), /macOS only/);
  assert.throws(() => setupEasyLogin(base, { findItem: () => 44 }), /no such item in the Keychain/);
  for (const title of ['__proto__', 'constructor']) {
    assert.throws(() => setupEasyLogin([...base, '--alias', `${title}=site.example`]), /alias title/);
  }
  assert.equal(readFileSync(policyPath, 'utf8'), before);

  const now = () => new Date(0);
  const asked = [];
  const line = setupEasyLogin([...base, '--alias', 'A=a.example'], { now, findItem: (...a) => { asked.push(a); return 0; } });
  assert.match(line, /1 host alias\(es\) in the policy.*Logins do not work until \/restart/);
  assert.deepEqual(asked, [['svc', 'acc']]);
  const p = loadPolicy(policyPath, OPTS);
  for (const name of ['chrome-login', 'chrome-totp']) {
    assert.equal(p.actions[name].sha256, sha256Hex(readFileSync(script)));
    assert.ok(p.actions[name].secrets.includes('$ENTRY#AngeliaAliases?'));
  }
  assert.match(setupEasyLogin([...base, '--alias', 'B=b.example'], { now }), /2 host alias/);
  const first = readdirSync(dir).filter((f) => f.startsWith('policy.yaml.before')).sort();
  assert.equal(first.length, 2);
  assert.equal(readFileSync(join(dir, first[0]), 'utf8'), before, 'the first backup is kept');
});

test('setup without --policy changes the policy that the plugin setup made', (t) => {
  const home = makeTempDir(t);
  const put = (name) => {
    const dir = join(home, '.angelia', name);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const script = join(dir, 'chrome_login.py');
    writeFileSync(script, '#!/usr/bin/python3 -I\nprint("old")\n', { mode: 0o700 });
    writeFileSync(join(dir, 'policy.yaml'), actionPolicy(dir, script, sha256Hex(readFileSync(script)), { secrets: '' }), { mode: 0o600 });
    return () => readFileSync(join(dir, 'policy.yaml'), 'utf8').includes('keychain_service');
  };
  const go = () => setupEasyLogin(['--keychain-service', 'svc', '--keychain-account', 'acc', '--keychain-readable-by-same-user'], { home });
  assert.throws(go, /no policy at \S+\/\.angelia\/secrets\/policy\.yaml\. Name yours with --policy/);
  const older = put('secrets-modeA');
  const current = put('secrets');
  go();
  assert.deepEqual([older(), current()], [false, true]);
  rmSync(join(home, '.angelia/secrets'), { recursive: true });
  go();
  assert.equal(older(), true, 'a policy at the older place still works');
});

test('the policy sample in the README can log in on a subdomain, as its text says', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const sample = /```yaml\n(actions:\n  chrome-login:[^]*?)```/.exec(readme)[1].replace(/<[^>]*sha256[^>]*>/g, 'a'.repeat(64));
  const p = parseAndValidatePolicy(`version: 1\nowners: ["whatsapp:1"]\nvault: {backend: kdbx, path: /x/v.kdbx, unlock: sealed}\n${sample}profiles: {}\n`, OPTS);
  for (const a of ['chrome-login', 'chrome-totp']) assert.ok(p.actions[a].secrets.includes('$ENTRY#AngeliaAliases?'), a);
});

test('chrome_login.py without the aliases ref (no host_arg) fits only exact hosts; setup names a second such action', (t) => {
  const dir = makeTempDir(t);
  const script = join(dir, 'chrome_login.py');
  writeFileSync(script, buildChromeLogin(), { mode: 0o700 });
  // An empty password stops the script after the host check, before Chrome.
  const code = (host, extra = {}) => {
    const input = `${JSON.stringify({ '$ENTRY#Password': '', '$ENTRY#URL': 'https://site.example', ...extra })}\n`;
    try {
      return execFileSync('python3', ['-I', '-B', script, 'E', '1', host], { input, encoding: 'utf8' });
    } catch (err) {
      return JSON.parse(err.stdout).error;
    }
  };
  assert.equal(code('site.example'), 'entry_has_no_password');
  assert.equal(code('login.site.example'), 'host_not_allowed_for_entry');
  assert.equal(code('site.example', { '$ENTRY#URL': 'https://site.example:8443' }), 'entry_port_not_supported');
  assert.equal(code('login.site.example', { '$ENTRY#AngeliaAliases?': '' }), 'entry_has_no_password');

  const old = '#!/usr/bin/python3 -I\n';
  writeFileSync(script, old, { mode: 0o700 });
  const policyPath = join(dir, 'policy.yaml');
  /** @type {any} */
  const doc = parseYamlLite(actionPolicy(dir, script, sha256Hex(old), { secrets: '' }));
  doc.actions['old-totp'] = { ...doc.actions['chrome-login'], secrets: ['$ENTRY#URL', '$ENTRY#otp?'] };
  delete doc.actions['old-totp'].host_arg;
  writeFileSync(policyPath, serializePolicyDoc(doc), { mode: 0o600 });
  assert.throws(
    () => setupEasyLogin(['--policy', policyPath, '--keychain-service', 's', '--keychain-account', 'a', '--keychain-readable-by-same-user']),
    /action "old-totp" uses chrome_login\.py without host_arg/,
  );
  assert.equal(readFileSync(script, 'utf8'), old);
});
