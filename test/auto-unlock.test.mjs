// /secret auto-unlock on|off: the vault password in the login Keychain of a Mac. `security` is a stand-in with a store
// in a file, started as a real program; the vault, the form and the policy file are the real code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { BrokerCore } from '../src/broker/core.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { parsePolicyCommand } from '../src/plugin/policy-command.mjs';
import { applyPolicyEdit } from '../src/broker/policy-edit.mjs';
import { loadPolicy, parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { chatItem, createKeychain, runSecurity } from '../src/shared/keychain.mjs';
import { makeTempDir, parseDropUrl } from './helpers/index.mjs';
import { fakeSecurity } from './helpers/setup-home.mjs';

const KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const PASS = 'Fake-Master-Pass-31';
const OWNER = '15550100001';
const NAMED = { service: 'My own item', account: 'some body' };
const keysOf = (i) => `  keychain_service: "${i.service}"\n  keychain_account: "${i.account}"\n  keychain_readable_by_same_user: true\n`;
const hex = (s) => Buffer.from(s).toString('hex');

/** The plugin in a throwaway folder. `h.fail(args)` can answer a call of `security` in place of the stand-in. */
async function start(t, { pass = PASS, item = null, stored = null, platform = 'darwin', mode = 'local', extra = '' } = {}) {
  const dir = makeTempDir(t);
  const localDir = join(dir, 'local');
  mkdirSync(localDir, { mode: 0o700 });
  mkdirSync(join(dir, 'tools'));
  const vaultPath = join(dir, 'v.kdbx');
  const v = new KdbxVault(vaultPath, { kdf: KDF });
  await v.create(pass);
  v.lock();
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, `version: 1\nowners: ["whatsapp:${OWNER}"]\nvault:\n  backend: kdbx\n  path: ${vaultPath}\n  unlock: sealed\n${item ? keysOf(item) : ''}${extra}transport:\n  drop_default: localhost\n`, { mode: 0o600 });
  const bin = fakeSecurity(dir);
  const keychain = join(dir, 'keychain.json');
  const items = () => (existsSync(keychain) ? JSON.parse(readFileSync(keychain, 'utf8')) : {});
  const put = (i, p) => writeFileSync(keychain, JSON.stringify({ ...items(), [`${i.service}/${i.account}`]: hex(p) }));
  if (stored !== null) put(item, stored);
  const config = { mode, policy_path: policyPath, local_dir: localDir, approval_chat: `whatsapp:${OWNER}` };
  const cfg = {
    defaults: { handoff: `whatsapp:${OWNER}`, private_paths: [dir] },
    turn_origin: { owners: [`whatsapp:${OWNER}`] },
    profiles: { ops: { backend: 'claude-code', sandbox: false } },
    routes: [{ platform: 'whatsapp', chat: OWNER, profile: 'ops' }],
    plugins: { secrets: { enabled: true, config } },
  };
  const h = { dir, vaultPath, policyPath, items, put, own: chatItem(vaultPath), sent: [], logs: [], replies: [], calls: [], routes: [], fail: () => null };
  let command = null;
  registerWithTestOverridesForTests({
    features: ['private-paths', 'cli-call'], stateDir: join(dir, 'state'), cfg, config,
    log: (l) => h.logs.push(l),
    onStart: (fn) => { h.start = () => fn({ send: async (_chat, text) => { h.sent.push(text); } }); },
    onStop: (fn) => { h.stop = fn; },
    registerChatCommand: (c) => { command = c; },
    registerApiRoute: (r) => h.routes.push(r), registerConfigChecker: () => {}, registerTurnHook: () => {}, registerStatusProvider: () => {},
  }, {
    platform,
    runSecurity: async (args, opts) => {
      h.calls.push(args);
      return await h.fail(args, h.calls) ?? runSecurity(args, { ...opts, bin, timeoutMs: 20_000 });
    },
  });
  h.secret = async (args, inbound = {}) => {
    await command.run({
      args, isOwner: true, cfg, key: `whatsapp:${OWNER}`, profile: 'ops',
      inbound: { platform: 'whatsapp', chat: OWNER, sender: `${OWNER}@s.whatsapp.net`, isGroup: false, ...inbound },
      reply: async (x) => { h.replies.push(x); },
    });
    return h.replies.at(-1);
  };
  h.vault = () => loadPolicy(policyPath, { enforceOwnership: false }).vault;
  h.audit = () => readFileSync(join(localDir, 'audit.jsonl'), 'utf8');
  /** Everything that must not hold a password. */
  h.said = () => JSON.stringify([h.sent, h.logs, h.replies, h.calls, readFileSync(policyPath, 'utf8'), existsSync(join(localDir, 'audit.jsonl')) ? h.audit() : '']);
  t.after(() => h.stop());
  if (mode === 'local') await h.start();
  return h;
}

const linkIn = (text) => parseDropUrl(/http:\/\/\S+/.exec(text)[0]);

async function submit(u, secret, as = u.kind) {
  const r = await fetch(`${u.baseUrl}/d/${u.dropId}/submit`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(await encryptDropSubmission({ ...u, kind: as, secret })),
  });
  return { .../** @type {any} */ (await r.json()), status: r.status };
}

const turnOn = async (h, secret = PASS) => submit(linkIn(await h.secret('auto-unlock on')), secret);
const gone = { code: 44, stdout: Buffer.alloc(0), timedOut: false };
const code = (n) => ({ ...gone, code: n });
const clean = (h, ...passwords) => { for (const p of passwords) for (const x of [p, hex(p)]) assert.ok(!h.said().includes(x), 'a password got out'); };

test('auto-unlock on: warning and form, then the item, the policy, and a start that opens by itself', async (t) => {
  const h = await start(t);
  assert.equal(await h.secret('auto-unlock'), 'Auto-unlock: off, you send /secret unlock after each restart.');
  assert.match(await h.secret('status'), /^Auto-unlock: off, you send/m);
  const text = await h.secret('auto-unlock on');
  assert.match(text, /^Warning: .*every program of your Mac user can read the vault password.*whole vault\. .*shell commands of your agents/);
  const u = linkIn(text);
  assert.equal(u.kind, 'auto-unlock');
  assert.match(await (await fetch(`${u.baseUrl}/d/${u.dropId}`)).text(), /Turn On Auto-Unlock/);
  assert.deepEqual(h.items(), {}, 'nothing before the password');
  assert.equal(h.vault().keychain_service, undefined);

  const r = await submit(u, PASS);
  assert.deepEqual([r.status, r.ok], [200, true], r.error);
  assert.deepEqual(h.items(), { [`${h.own.service}/${h.own.account}`]: hex(PASS) });
  assert.deepEqual([h.vault().keychain_service, h.vault().keychain_account, h.vault().keychain_readable_by_same_user], [h.own.service, h.own.account, true]);
  assert.doesNotMatch(readFileSync(`${h.policyPath}.prev`, 'utf8'), /keychain/);
  assert.match(h.sent.at(-1), /Auto-unlock is on.*locked now; \/secret unlock opens it/);
  assert.match(h.audit(), /"owner-policy".*"auto-unlock".*"ok"/);
  assert.match(h.audit(), /"auto-unlock-on".*"ok"/);
  assert.equal((await submit(u, PASS).catch(() => ({ status: 404 }))).status, 404, 'the link works once');
  assert.equal(await h.secret('auto-unlock'), 'Auto-unlock: on, the vault opens by itself after a restart.');

  await h.stop();
  await h.start();
  assert.match(await h.secret('status'), /: unlocked\./);
  // An open vault does not make the password optional, and a second "on" is fine.
  assert.equal((await turnOn(h, 'wrong-password')).status, 403);
  assert.equal((await turnOn(h)).status, 200);
  assert.equal(Object.keys(h.items()).length, 1);
  assert.match(await h.secret('status'), /: unlocked\./);
  clean(h, PASS, 'wrong-password');
});

test('no vault file: /secret unlock makes none, and its form says how to make one', async (t) => {
  const h = await start(t);
  rmSync(h.vaultPath);
  const r = await submit(linkIn(await h.secret('unlock')), PASS);
  assert.equal(r.status, 409);
  assert.match(r.error, /Nothing was created[^]*No vault yet\? The setup makes one, or a KeePass app: see "No vault file yet" in the README/);
  assert.equal(existsSync(h.vaultPath), false);
  assert.match(readFileSync(new URL('../README.md', import.meta.url), 'utf8'), /\*\*No vault file yet,[^]*KDBX 4/);
});

test('auto-unlock off: the item goes, then the keys; the vault stays as it is; again is fine', async (t) => {
  const h = await start(t, { item: NAMED, stored: PASS });
  h.put({ service: NAMED.service, account: 'another' }, 'x');
  assert.match(await h.secret('auto-unlock'), /: on,/, 'an existing install stays on');
  const link = linkIn(await h.secret('auto-unlock on'));
  assert.match(await h.secret('auto-unlock off'), /^Auto-unlock is off\. .*no longer in your Keychain.*stays open now\. A program that already read the password still has it: if in doubt, change the password of the vault\.$/);
  assert.deepEqual(Object.keys(h.items()), [`${NAMED.service}/another`], 'only this service and account');
  assert.equal(h.vault().keychain_service, undefined);
  assert.equal(h.vault().keychain_readable_by_same_user, undefined);
  assert.match(await h.secret('status'), /: unlocked\./);
  assert.equal((await submit(link, PASS).catch(() => ({ status: 404 }))).status, 404, 'an older link for "on" is dead');
  assert.match(await h.secret('auto-unlock off'), /off already/);
  await h.secret('lock');
  assert.match(await h.secret('auto-unlock'), /: off,/);
  await h.stop();
  h.sent.length = 0;
  await h.start();
  assert.match(await h.secret('status'), /: locked\./);
  assert.deepEqual(h.sent, [], 'no message about a missing item');
  clean(h, PASS);
});

test('auto-unlock off: an item that cannot be deleted is said, and the state stays "on"', async (t) => {
  for (const [n, re] of [[36, /Keychain is locked/], [128, /macOS refused/], [1, /did not delete it/]]) {
    const h = await start(t, { item: NAMED, stored: PASS });
    h.fail = (args) => (args[0] === 'delete-generic-password' ? code(n) : null);
    const said = await h.secret('auto-unlock off');
    assert.match(said, /is not turned off: the vault password is still in your Keychain/);
    assert.match(said, re);
    assert.match(said, /Keychain Access, delete the item "My own item" \(account "some body"\)/);
    assert.equal(h.vault().keychain_service, NAMED.service);
    assert.match(h.audit(), /"auto-unlock-off".*"failed"/);
    h.fail = () => null;
    assert.match(await h.secret('auto-unlock off'), /^Auto-unlock is off\./);
    assert.deepEqual(h.items(), {});
  }
  // Exit 0, and the item is still there.
  const h = await start(t, { item: NAMED, stored: PASS });
  h.fail = (args) => (args[0] === 'delete-generic-password' ? code(0) : null);
  assert.match(await h.secret('auto-unlock off'), /still in your Keychain: it is still there after it was deleted/);
  // The Keychain does not even say if it is there.
  h.fail = () => code(36);
  assert.match(await h.secret('auto-unlock off'), /can still be in your Keychain/);
  assert.equal(h.vault().keychain_service, NAMED.service);
});

test('auto-unlock off: a stop between the two steps, or a policy that cannot be written, ends with a second "off"', async (t) => {
  const h = await start(t, { item: NAMED, stored: PASS });
  const good = readFileSync(h.policyPath, 'utf8');
  writeFileSync(h.policyPath, `${good}# staged by somebody\napproval_levels:\n  default: none\n`);
  assert.match(await h.secret('auto-unlock off'), /is gone from your Keychain, but the policy still says "on": the policy file differs/);
  assert.deepEqual(h.items(), {});
  assert.match(await h.secret('auto-unlock'), /on, but the password is not in your Keychain/);
  writeFileSync(h.policyPath, good);
  assert.match(await h.secret('auto-unlock off'), /^Auto-unlock is off\./);
  assert.equal(h.vault().keychain_service, undefined);

  // The other way: "on" stored the password, and the policy never named it.
  h.put(h.own, PASS);
  assert.match(await h.secret('auto-unlock'), /off, but the vault password is still in your Keychain/);
  assert.match(await h.secret('auto-unlock off'), /^Auto-unlock is off\./);
  assert.deepEqual(h.items(), {});
});

test('auto-unlock on: a wrong password stores nothing, counts like a wrong unlock, and a right one still works', async (t) => {
  const h = await start(t);
  const u = linkIn(await h.secret('auto-unlock on'));
  const r = await submit(u, 'Wrong-Pass-99');
  assert.deepEqual([r.status, r.error], [403, 'invalid vault passphrase']);
  assert.deepEqual(h.items(), {});
  assert.ok(!h.calls.some((a) => a[0] === '-i'));
  assert.equal(h.vault().keychain_service, undefined);
  assert.match(h.audit(), /"drop-auto-unlock".*"failed"/);
  await new Promise((r2) => { setTimeout(r2, 1100); }); // the back-off of the form
  assert.equal((await submit(u, PASS)).status, 200);
  clean(h, PASS, 'Wrong-Pass-99');
});

test('auto-unlock on: each step that fails leaves the Keychain and the policy as they were', async (t) => {
  const cases = {
    'add refused': [(a) => (a[0] === '-i' ? code(51) : null), /macOS refused.*Nothing was changed/],
    // `security -i` can answer 0 for a line that failed.
    'add lies': [(a) => (a[0] === '-i' ? code(0) : null), /did not give the password back\. Nothing was changed/],
    'read back is another value': [(a, all) => (a.includes('-w') && all.some((x) => x[0] === '-i') ? { ...code(0), stdout: Buffer.from('other\n') } : null), /did not give the password back/],
    'locked': [() => code(36), /Keychain is locked.*Nothing was changed/],
    'no answer': [() => ({ ...code(null), timedOut: true }), /did not answer in time.*Nothing was changed/],
  };
  for (const [what, [fail, re]] of Object.entries(cases)) {
    const h = await start(t);
    const before = readFileSync(h.policyPath, 'utf8');
    h.fail = fail;
    const r = await turnOn(h);
    assert.equal(r.ok, false, what);
    assert.match(r.error, re, what);
    assert.deepEqual(h.items(), {}, what);
    assert.equal(readFileSync(h.policyPath, 'utf8'), before, what);
    clean(h, PASS);
  }

  // The policy cannot be changed: said before the password is asked for, and again when it changed in between.
  const h = await start(t);
  const u = linkIn(await h.secret('auto-unlock on'));
  writeFileSync(h.policyPath, `${readFileSync(h.policyPath, 'utf8')}approval_levels:\n  default: none\n`);
  assert.match((await submit(u, PASS)).error, /policy file differs.*Nothing was changed/);
  assert.deepEqual(h.items(), {});
  assert.match(await h.secret('auto-unlock on'), /^Auto-unlock is not turned on: the policy file differs/);
  // It changes while the Keychain works: the item goes back out.
  const h2 = await start(t);
  h2.fail = (a) => { if (a[0] === '-i') writeFileSync(h2.policyPath, `${readFileSync(h2.policyPath, 'utf8')}approval_levels:\n  default: none\n`); return null; };
  assert.match((await turnOn(h2)).error, /policy could not be changed.*Nothing was changed/);
  assert.deepEqual(h2.items(), {});
  // And when it cannot be taken out, that is said, also in the chat.
  const h3 = await start(t);
  h3.fail = (a, all) => (a.includes('-w') && all.some((x) => x[0] === '-i') || a[0] === 'delete-generic-password' ? code(51) : null);
  assert.match((await turnOn(h3)).error, /can still be in your Keychain .*auto-unlock off/);
  assert.match(h3.sent.at(-1), /was not turned on\. The vault password can still be/);
});

test('auto-unlock on with an old password in the item: replaced, or put back when that fails', async (t) => {
  const h = await start(t, { item: NAMED, stored: 'older-password' });
  let adds = 0;
  h.fail = (a) => (a[0] === '-i' && ++adds === 1 ? code(51) : null);
  assert.match((await turnOn(h)).error, /Nothing was changed/);
  assert.deepEqual(h.items(), { [`${NAMED.service}/${NAMED.account}`]: hex('older-password') });
  assert.equal((await turnOn(h)).status, 200);
  assert.deepEqual(h.items(), { [`${NAMED.service}/${NAMED.account}`]: hex(PASS) }, 'under the names in the policy');
  assert.equal(h.vault().keychain_account, NAMED.account);
  clean(h, PASS, 'older-password');
});

test('auto-unlock on: passwords that the Keychain gives back in another form', async (t) => {
  for (const pass of ['סיסמה-é-1', 'c3a9c3a9', '61626364', '  a "b" \\ \'c\' $x  ']) {
    const h = await start(t, { pass });
    assert.equal((await turnOn(h, pass)).status, 200, pass);
    await h.stop();
    await h.start();
    assert.match(await h.secret('status'), /: unlocked\./, pass);
    clean(h, pass);
  }
  for (const [pass, re] of [['tab\tin-it-123', /control characters/], ['x'.repeat(1025), /longer than 1024 bytes/]]) {
    const h = await start(t, { pass });
    assert.match((await turnOn(h, pass)).error, re);
    assert.deepEqual(h.items(), {});
    assert.ok(!h.calls.some((a) => a[0] === '-i'));
  }
  // A name that the line for `security -i` cannot carry never reaches it.
  const kc = createKeychain({ run: async () => assert.fail('must not run') });
  assert.equal((await kc.store({ service: 'a"b', account: 'c' }, Buffer.from('x'))).ok, false);
});

test('auto-unlock: a plain unlock link stores nothing, and the two kinds do not mix', async (t) => {
  const h = await start(t);
  const plain = linkIn(await h.secret('unlock'));
  assert.equal(plain.kind, 'unlock');
  assert.equal((await submit(plain, PASS, 'auto-unlock')).ok, false, 'the kind is bound into the encryption');
  assert.equal((await submit(linkIn(await h.secret('unlock')), PASS)).status, 200);
  assert.deepEqual(h.items(), {});
  assert.equal(h.vault().keychain_service, undefined);
  await h.secret('lock');
  const on = linkIn(await h.secret('auto-unlock on'));
  assert.equal((await submit(on, PASS, 'unlock')).ok, false);
  assert.match(await h.secret('status'), /: locked\./);
  assert.match(await h.secret('auto-unlock on via:cloudflared'), /forbidden over cloudflared/);
  for (const bad of ['maybe', 'off now', 'on please', 'on approval:x', 'on -- x']) assert.match(await h.secret(`auto-unlock ${bad}`), /^Usage: \/secret auto-unlock/, bad);
});

test('auto-unlock: only an owner in a private chat, and no route of an agent', async (t) => {
  const h = await start(t, { item: NAMED, stored: PASS });
  const reads = h.calls.length;
  for (const inbound of [{ sender: '15550100002@s.whatsapp.net' }, { isGroup: true }, { origin: 'ask' }, { surface: 'app' }, { heldAt: 1 }]) {
    for (const cmd of ['auto-unlock', 'auto-unlock on', 'auto-unlock off']) assert.match(await h.secret(cmd, inbound), /^Permission denied/);
  }
  assert.equal(h.calls.length, reads);

  // Every route that the plugin gives to agents, with a body that names all of this.
  const body = {
    kind: 'auto-unlock', op: 'off', on: false, ownerId: `whatsapp:${OWNER}`, path: '/owner/auto-unlock', transport: 'localhost',
    action: 'auto-unlock', target: 'auto-unlock', host: 'site.example', args: [], keychain_service: 'x', runId: 'x',
  };
  assert.ok(h.routes.length >= 8);
  for (const r of h.routes) {
    const out = /** @type {any} */ (await r.handler({ who: { kind: 'chat', key: `whatsapp:${OWNER}` }, token: 'x', body, query: new URLSearchParams(), json: (json, status = 200) => ({ json, status }) }));
    assert.equal(JSON.stringify(out.json).includes('/d/'), false, r.path);
  }
  assert.equal(h.calls.length, reads, 'no agent route touches the Keychain');
  assert.equal(h.vault().keychain_service, NAMED.service);
  assert.deepEqual(Object.keys(h.items()), [`${NAMED.service}/${NAMED.account}`]);
});

test('auto-unlock: the broker asks for an owner, has no "on" without the form, and policy edits stay closed', async (t) => {
  const dir = makeTempDir(t);
  const text = `version: 1\nowners: ["whatsapp:${OWNER}"]\nvault:\n  backend: kdbx\n  path: ${join(dir, 'v.kdbx')}\n  unlock: sealed\n`;
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, text, { mode: 0o600 });
  await new KdbxVault(join(dir, 'v.kdbx'), { kdf: KDF }).create(PASS);
  const policy = parseAndValidatePolicy(text);
  const never = createKeychain({ run: async () => assert.fail('the Keychain was used') });
  const make = (more) => {
    const vault = new KdbxVault(join(dir, 'v.kdbx'), { kdf: KDF });
    const b = new BrokerCore({
      policy, policyPath, policyLoadOpts: { enforceOwnership: false }, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false, requireChatAuth: false, allowInsecureDaemonRoutes: true, keychain: never, ...more,
    });
    t.after(() => b.shutdown());
    return b;
  };
  const ownerId = `whatsapp:${OWNER}`;
  const b = make();
  for (const op of ['status', 'off']) assert.equal((await b.handleAgentRequest('POST', '/owner/auto-unlock', { op, ownerId: 'whatsapp:15550100002' })).status, 403);
  assert.equal((await b.handleAgentRequest('POST', '/owner/drop/create', { kind: 'auto-unlock', transport: 'localhost' })).status, 403);
  assert.equal((await b.handleAgentRequest('POST', '/owner/auto-unlock', { op: 'on', ownerId })).status, 400);
  assert.equal((await b.handleAdminRequest('POST', '/admin/drop/create', { kind: 'auto-unlock', transport: 'localhost' })).status, 400);
  // Without the proof that the caller is the daemon.
  const strict = make({ allowInsecureDaemonRoutes: false });
  assert.equal((await strict.handleAgentRequest('POST', '/owner/auto-unlock', { op: 'off', ownerId })).status, 403);
  // Without a Keychain (a server's broker).
  const server = make({ keychain: null });
  for (const [path, body] of [['/owner/auto-unlock', { op: 'off' }], ['/owner/drop/create', { kind: 'auto-unlock', transport: 'localhost' }]]) {
    assert.match((await server.handleAgentRequest('POST', path, { ...body, ownerId })).json.error, /only for a Mac/);
  }
  // A policy edit cannot name it, and a reload still refuses new Keychain keys.
  for (const op of ['auto-unlock', 'keychain']) {
    assert.throws(() => applyPolicyEdit(text, { op, item: NAMED }), /unknown policy edit/);
    assert.equal((await b.handleAgentRequest('POST', '/owner/policy', { ownerId, op, item: NAMED })).status, 400);
    assert.ok(parsePolicyCommand(op).error);
  }
  writeFileSync(policyPath, `${text}${keysOf(NAMED)}`);
  assert.match((await b.handleAdminRequest('POST', '/admin/reload-policy', {})).json.error, /broker restart is required/);
  assert.equal(b.policy.vault.keychain_service, undefined);
});

test('auto-unlock: Linux and broker mode get one line', async (t) => {
  for (const o of [{ platform: 'linux' }, { mode: 'broker' }]) {
    const h = await start(t, o);
    for (const cmd of ['auto-unlock', 'auto-unlock on', 'auto-unlock off']) assert.match(await h.secret(cmd), /^Auto-unlock is only for a Mac\. .*unlock: unattended[^\n]*$/);
    assert.deepEqual(h.calls, []);
    if (o.platform) assert.doesNotMatch(await h.secret('status'), /Auto-unlock/);
  }
});

test('auto-unlock on: what the policy does not allow with it is said before the password', async (t) => {
  const h = await start(t, { extra: '  auto_relock_minutes: 30\n' });
  assert.match(await h.secret('auto-unlock on'), /^Auto-unlock is not turned on: .*auto_relock_minutes/);
  rmSync(h.vaultPath);
  const h2 = await start(t);
  rmSync(h2.vaultPath);
  assert.equal((await turnOn(h2)).ok, false);
  assert.deepEqual([h2.items(), existsSync(h2.vaultPath)], [{}, false]);
});

test('auto-unlock: an "off" that comes while an "on" runs wins', async (t) => {
  for (const [what, hit] of /** @type {[string, (a: string[]) => boolean][]} */ ([['before it stores', (a) => a.includes('-w')], ['while it stores', (a) => a[0] === '-i']])) {
    const h = await start(t);
    let go;
    let reached;
    const there = new Promise((r) => { reached = r; });
    const held = new Promise((r) => { go = r; });
    let once = true;
    h.fail = async (a) => { if (once && hit(a)) { once = false; reached(); await held; } return null; };
    const on = turnOn(h);
    await there;
    const off = h.secret('auto-unlock off');
    go();
    assert.equal((await on).status, what === 'before it stores' ? 410 : 200, what);
    assert.match(await off, /is off/, what);
    assert.deepEqual(h.items(), {}, what);
    assert.equal(h.vault().keychain_service, undefined, what);
  }
});
