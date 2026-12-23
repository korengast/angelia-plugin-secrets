// PR #8 (simplify-2): confirmed bugs, security smalls and the Mode A async paths.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readdirSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { userInfo } from 'node:os';
import { makeTempDir, parseDropUrl } from './helpers/index.mjs';
import {
  assertNotInGitOrWorkspace,
  isInsidePath,
  logMetadataOnly,
  writeFileAtomicSafe,
  writeFileAtomicSafeAsync,
} from '../src/broker/security/fs-safe.mjs';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { SYSTEMD_UNIT_RE, unsafeRegexReason } from '../src/broker/policy.mjs';
import { defaultCheckMainPid } from '../src/broker/approvals.mjs';
import { request as httpRequest } from 'node:http';
import { DropStore, encryptDropSubmission } from '../src/broker/drops.mjs';
import { DropServer } from '../src/broker/web/drop-server.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import {
  findLinuxPidsByUid,
  findLinuxPidsByUidAsync,
  resolveRunnerIdentity,
  resolveRunnerIdentityAsync,
} from '../src/broker/runners/script-runner.mjs';

test('isInsidePath: a "..name" child is inside the root; ".." and "../x" are outside', () => {
  assert.equal(isInsidePath('/ws/..cache/x', '/ws'), true);
  assert.equal(isInsidePath('/ws/..', '/ws'), false);
  assert.equal(isInsidePath('/ws/../x', '/ws'), false);
  assert.equal(isInsidePath('/ws', '/ws'), true);
  assert.equal(isInsidePath('/wsx/a', '/ws'), false);
});

test('workspace guard refuses a path under <ws>/..cache (was a bypass)', (t) => {
  const ws = makeTempDir(t);
  mkdirSync(join(ws, '..cache'));
  assert.throws(
    () => assertNotInGitOrWorkspace(join(ws, '..cache', 'vault.kdbx'), [ws], { forbidGit: false }),
    /inside workspace/,
  );
});

test('yaml-lite: apostrophe in a plain scalar, list at the key indent; strict subset kept', () => {
  const doc = parseYamlLite([
    "note: don't # a comment",
    'hosts:',
    '- a.example',
    "- it's",
    'nested:',
    '  items:',
    '  - x: 1',
    '    y: two',
    '  after: true',
    "quoted: 'a # b'",
    'flow: [a, "b,c"]',
    '',
  ].join('\n'));
  assert.deepEqual(doc, {
    note: "don't",
    hosts: ['a.example', "it's"],
    nested: { items: [{ x: 1, y: 'two' }], after: true },
    quoted: 'a # b',
    flow: ['a', 'b,c'],
  });
  assert.throws(() => parseYamlLite("a: 'open"), /unterminated/);
  assert.throws(() => parseYamlLite('a:\n\t- x'), /tabs/);
  assert.throws(() => parseYamlLite('a: &anchor x'), /unsupported/);
  assert.throws(() => parseYamlLite('a: 1\na: 2'), /duplicate/);
  assert.deepEqual(parseYamlLite('list:\n- hosts:\n  - a\n  - b\n  name: x\n'), { list: [{ hosts: ['a', 'b'], name: 'x' }] });
  assert.throws(() => parseYamlLite('a:\n- - x\n'), /nested inline sequence/);
  assert.throws(() => parseYamlLite("approval: ['auto', 'ask'] 's"), /text after/);
  assert.throws(() => parseYamlLite('a: "x" y'), /text after/);
});

test('exclusive atomic write: an existing target is never replaced (keyfile race)', (t) => {
  const dir = makeTempDir(t);
  const target = join(dir, 'unattended.key');
  writeFileSync(target, 'first\n', { mode: 0o600 });
  assert.throws(
    () => writeFileAtomicSafe(target, Buffer.from('second\n'), { exclusive: true, forbidGit: false }),
    (err) => err.code === 'EEXIST',
  );
  assert.equal(readFileSync(target, 'utf8'), 'first\n');
  assert.deepEqual(readdirSync(dir).filter((n) => n.startsWith('.tmp-')), [], 'tmp file removed');
});

test('UnlockManager.ensureKeyfile keeps a keyfile that another process wrote first', (t) => {
  const dir = makeTempDir(t);
  const keyfilePath = join(dir, 'vault.key');
  const vault = { path: join(dir, 'v.kdbx'), isUnlocked: () => false, lock() {} };
  const um = new UnlockManager({ vault, mode: 'unattended', keyfilePath, forbidGit: false });
  assert.equal(um.ensureKeyfile(), keyfilePath);
  const first = readFileSync(keyfilePath, 'utf8');
  assert.match(first, /^[0-9a-f]{64}\n$/);
  assert.equal(statSync(keyfilePath).mode & 0o777, 0o600);
  assert.equal(um.ensureKeyfile(), keyfilePath);
  assert.equal(readFileSync(keyfilePath, 'utf8'), first);
});

test('writeFileAtomicSafeAsync: same checks as the sync writer', async (t) => {
  const dir = makeTempDir(t);
  const target = join(dir, 'state.json');
  await writeFileAtomicSafeAsync(target, Buffer.from('{"a":1}\n'), { forbidGit: false });
  assert.equal(readFileSync(target, 'utf8'), '{"a":1}\n');
  assert.equal(statSync(target).mode & 0o777, 0o600);
  await writeFileAtomicSafeAsync(target, '{"a":2}\n', { forbidGit: false });
  assert.equal(readFileSync(target, 'utf8'), '{"a":2}\n');
  await assert.rejects(
    writeFileAtomicSafeAsync(target, 'x', { exclusive: true, forbidGit: false }),
    (err) => err.code === 'EEXIST',
  );
  const link = join(dir, 'link.json');
  symlinkSync(target, link);
  await assert.rejects(writeFileAtomicSafeAsync(link, 'x', { forbidGit: false }), /symbolic link/);
  await assert.rejects(writeFileAtomicSafeAsync(`${dir}/a/../b`, 'x', { forbidGit: false }), /\.\. segment/);
  assert.deepEqual(readdirSync(dir).filter((n) => n.startsWith('.tmp-')), []);
});

test('allow_args ReDoS guard: alternation or a quantifier inside a quantified group is refused', () => {
  for (const bad of ['(a|a){2,}', '(a|b){1,100}', '(?:x+)+?', '((?:a|b)?)+', '(a|a)*', '(a|aa)+', '(?:x|y){2,}', '((a|b))+', '(a+)+', '(a*)*', '(\\d)\\1']) {
    assert.notEqual(unsafeRegexReason(bad), null, bad);
  }
  for (const ok of ['(?:prod|staging)?', '--since=\\d{4}(?:-\\d{2})?', '(?:[a-z]{2})?', '(?:a|b){0}', '(?:a|b){1,3}', '(?<n>ab)+', '(?=a)b', '[]a]+', '(?:a+?b)', '(?:a|b)', 'a|b', '[a-z]+', '^[\\w.-]{1,64}$', '--since=\\d{4}-\\d{2}-\\d{2}', '[(|)]+', '(?:ab)+', '\\(a|b\\)*']) {
    assert.equal(unsafeRegexReason(ok), null, ok);
  }
});

test('systemd unit name: validated before systemctl (no leading "-")', async () => {
  assert.equal(SYSTEMD_UNIT_RE.test('angelia.service'), true);
  assert.equal(SYSTEMD_UNIT_RE.test('user@1001.service'), true);
  assert.equal(SYSTEMD_UNIT_RE.test('--help'), false);
  assert.equal(SYSTEMD_UNIT_RE.test('-H host'), false);
  assert.equal(SYSTEMD_UNIT_RE.test('a b'), false);
  const res = await defaultCheckMainPid('--host=evil', { platform: 'linux' });
  assert.deepEqual(res, { ok: false, reason: 'invalid systemd unit name' });
});

test('DropStore: the expiry timer leaves a drop alone while it is being submitted', (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  const store = new DropStore();
  const drop = store.createDrop({ kind: 'set', target: 'K', transport: 'localhost', ttlSeconds: 60 });
  assert.equal(store.beginConsume(drop), true);
  assert.equal(store.beginConsume(drop), false, 'a second submit is refused while consuming');
  t.mock.timers.tick(61_000);
  assert.ok(!drop.inactive, 'timer did not expire a consuming drop');
  store.abortConsume(drop);
  assert.equal(drop.inactive, true, 'abort after the expiry ends the drop');
  store.shutdown();
});

test('DropStore: abortConsume before expiry restores the drop for one more try', () => {
  const store = new DropStore();
  const drop = store.createDrop({ kind: 'set', target: 'K', transport: 'localhost', ttlSeconds: 60 });
  assert.equal(store.beginConsume(drop), true);
  store.abortConsume(drop);
  assert.ok(!drop.inactive);
  assert.equal(store.beginConsume(drop), true);
  assert.equal(store.completeConsume(drop), true);
  assert.equal(drop.inactive, true);
  assert.equal(store.beginConsume(drop), false, 'one-time: consumed drops stay consumed');
  store.shutdown();
});

test('findLinuxPidsByUidAsync gives the same answer as the sync scan', async (t) => {
  const fakeProc = makeTempDir(t);
  const put = (pid, status, tasks = {}) => {
    mkdirSync(join(fakeProc, pid), { recursive: true });
    writeFileSync(join(fakeProc, pid, 'status'), status);
    for (const [tid, tStatus] of Object.entries(tasks)) {
      mkdirSync(join(fakeProc, pid, 'task', tid), { recursive: true });
      writeFileSync(join(fakeProc, pid, 'task', tid, 'status'), tStatus);
    }
  };
  put('1', 'State:\tS (sleeping)\nUid:\t0\t0\t0\t0\n');
  put('42001', 'State:\tS (sleeping)\nUid:\t0\t65534\t0\t0\n');
  put('42002', 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n');
  put('42004', 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n', {
    42004: 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n',
    42005: 'State:\tS (sleeping)\nUid:\t65534\t65534\t65534\t65534\n',
  });
  put('42006', 'State:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n');
  const opts = { procDir: fakeProc, selfPid: 99999, currentUid: 0 };
  const syncPids = findLinuxPidsByUid(65534, opts).sort((a, b) => a - b);
  const asyncPids = (await findLinuxPidsByUidAsync(65534, opts)).sort((a, b) => a - b);
  assert.deepEqual(asyncPids, syncPids);
  assert.deepEqual(asyncPids, [42001, 42004]);
  await assert.rejects(findLinuxPidsByUidAsync(0, opts), /invalid runner uid/);
});

test('async runner lookup matches the sync one and accepts a sync or async lookupFn', async () => {
  const me = userInfo().username;
  assert.deepEqual(await resolveRunnerIdentityAsync({ uid_user: me }), resolveRunnerIdentity({ uid_user: me }));
  const ids = await resolveRunnerIdentityAsync({ uid_user: 'runner' }, async (flag) => (flag === '-u' ? 5001 : 5002));
  assert.deepEqual(ids, { uid: 5001, gid: 5002 });
  const ids2 = await resolveRunnerIdentityAsync({ uid_user: 'runner' }, (flag) => (flag === '-u' ? 5003 : 5004));
  assert.deepEqual(ids2, { uid: 5003, gid: 5004 });
  await assert.rejects(resolveRunnerIdentityAsync({ uid_user: 'root' }), /never be root/);
});

test('logMetadataOnly prints the place, event and error code, never the message', (t) => {
  const lines = [];
  const orig = process.stderr.write;
  process.stderr.write = (chunk) => {
    lines.push(String(chunk));
    return true;
  };
  t.after(() => {
    process.stderr.write = orig;
  });
  const err = Object.assign(new Error('value hunter2 leaked'), { code: 'ENOSPC' });
  logMetadataOnly('core', 'drop-set-audit-failed', err);
  logMetadataOnly('core', 'notice-failed', new TypeError('secret=abc'));
  process.stderr.write = orig;
  assert.deepEqual(lines, [
    'angelia-secrets: core drop-set-audit-failed (ENOSPC)\n',
    'angelia-secrets: core notice-failed (TypeError)\n',
  ]);
});

function rawHttp({ port, method = 'GET', path = '/', headers = {}, body = undefined }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ hostname: '127.0.0.1', port, method, path, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
        resolveReq({ status: res.statusCode, json });
      });
    });
    req.on('error', rejectReq);
    if (body !== undefined) req.end(body);
    else req.end();
  });
}

test('drop submit: consumed only after the handler; a failed set store is restored, a refusal is not', async (t) => {
  const answers = [];
  let onSubmitHook = null;
  const store = new DropStore({ failureBackoffMs: 0, onDropInactive: (d) => server.handleDropInactive(d) });
  const tunnelManager = {
    async acquire() {
      return { baseUrl: 'https://t.ts.net:8443', allowedHosts: ['t.ts.net:8443', 't.ts.net'], handle: { transport: 'tailscale', generation: 1 } };
    },
    async release() {},
    async verifyNotFunneled() {},
  };
  const server = new DropServer({
    dropStore: store,
    tunnelManager,
    onSubmit: async () => {
      if (onSubmitHook) await onSubmitHook();
      const next = answers.shift();
      if (next instanceof Error) throw next;
      return next;
    },
  });
  t.after(async () => {
    await server.shutdown();
    store.shutdown();
  });
  const live = (d) => store.getById(d.id) !== null;
  const submit = async (drop) => {
    const open = await server.openDropTransport(drop, 'tailscale');
    const parsed = parseDropUrl(open.url);
    return rawHttp({
      port: server.port,
      method: 'POST',
      path: `/d/${parsed.dropId}/submit`,
      headers: { host: parsed.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'v' })),
    });
  };

  // A set drop is restored only on an explicit retryable answer (nothing stored).
  const setDrop = store.createDrop({ kind: 'set', target: 'K', transport: 'tailscale' });
  answers.push({ status: 423, retryable: true, json: { ok: false, error: 'vault is locked' } });
  assert.equal((await submit(setDrop)).status, 423);
  assert.equal(live(setDrop), true, 'restored after a retryable 423');
  answers.push({ status: 200, json: { ok: true, status: 'stored' } });
  const okRes = await submit(setDrop);
  assert.equal(okRes.status, 200, JSON.stringify(okRes.json));
  assert.equal(live(setDrop), false, 'consumed after success');

  // A throw: it is not known whether a value was written, so the drop is consumed.
  const thrownDrop = store.createDrop({ kind: 'set', target: 'K3', transport: 'tailscale' });
  answers.push(new Error('disk full /secret/path'));
  assert.equal((await submit(thrownDrop)).status, 500);
  assert.equal(live(thrownDrop), false, 'consumed after a throw');

  // A 5xx without the retryable signal also consumes it.
  const failed = store.createDrop({ kind: 'set', target: 'K4', transport: 'tailscale' });
  answers.push({ status: 500, json: { ok: false, error: 'x' } });
  assert.equal((await submit(failed)).status, 500);
  assert.equal(live(failed), false);

  // A refusal (409) will not change on a retry: the drop is consumed.
  const refused = store.createDrop({ kind: 'set', target: 'K2', transport: 'tailscale' });
  answers.push({ status: 409, json: { ok: false, error: 'requires ask-2fa' } });
  assert.equal((await submit(refused)).status, 409);
  assert.equal(live(refused), false);

  // A once drop (an action may have run) is consumed even on a 500.
  const once = store.createDrop({
    kind: 'once',
    target: 'act',
    transport: 'tailscale',
    consumer: { kind: 'action', action: 'act', secretName: 'K', args: [] },
  });
  answers.push({ status: 500, json: { ok: false, error: 'action failed' } });
  assert.equal((await submit(once)).status, 500);
  assert.equal(live(once), false);

  // Cancel during submission: not reported as cancelled; the value counts as used.
  const racing = store.createDrop({ kind: 'set', target: 'K5', transport: 'tailscale' });
  let cancelResult = null;
  onSubmitHook = async () => {
    onSubmitHook = null;
    cancelResult = store.cancel(racing.id);
    assert.equal(store.cancelAll(), 0, 'cancelAll skips a drop in submission');
  };
  answers.push({ status: 200, json: { ok: true, status: 'stored' } });
  assert.equal((await submit(racing)).status, 200);
  assert.equal(cancelResult, false, 'cancel() refuses a drop in submission');
  assert.equal(live(racing), false);
  assert.equal(store.recentInactive(racing.dropId)?.reason, 'consumed');

  // Cancel requested during a retryable failure: ends as cancelled, no restore.
  const racing2 = store.createDrop({ kind: 'set', target: 'K6', transport: 'tailscale' });
  onSubmitHook = async () => {
    onSubmitHook = null;
    store.cancel(racing2.id);
  };
  answers.push({ status: 423, retryable: true, json: { ok: false, error: 'vault is locked' } });
  assert.equal((await submit(racing2)).status, 423);
  assert.equal(live(racing2), false);
  assert.equal(store.recentInactive(racing2.dropId)?.reason, 'cancelled');
});

test('2FA server: an internal error answers a fixed text, never err.message', async (t) => {
  const engine = {
    get2faChallengeViewByToken() {
      throw new Error('ENOENT /home/owner/secret-path/2fa.json');
    },
  };
  const server = new Auth2faServer({ approvalEngine: engine, host: '127.0.0.1', port: 0 });
  const stderr = process.stderr.write;
  process.stderr.write = () => true;
  t.after(async () => {
    process.stderr.write = stderr;
    await server.stop();
  });
  const base = await server.start();
  const port = Number(new URL(base).port);
  const res = await rawHttp({ port, path: `/2fa/${'a'.repeat(64)}`, headers: { host: `127.0.0.1:${port}` } });
  assert.equal(res.status, 500);
  assert.deepEqual(res.json, { error: 'internal error' });
});

test('KDBX: lock() during the awaited vault write leaves no vault state behind', async (t) => {
  const dir = makeTempDir(t);
  const vault = new KdbxVault(join(dir, 'v.kdbx'), { kdf: { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 } });
  await vault.create(Buffer.from('lock-during-write-passphrase'));
  // Lock the vault when the write has started (its tmp file exists).
  let lockedDuringWrite = false;
  const watcher = setInterval(() => {
    if (!lockedDuringWrite && readdirSync(dir).some((n) => n.startsWith('.tmp-v.kdbx'))) {
      lockedDuringWrite = true;
      vault.lock();
    }
  }, 0);
  t.after(() => clearInterval(watcher));
  let err = null;
  for (let i = 0; i < 20 && !lockedDuringWrite; i++) {
    if (!vault.isUnlocked()) break;
    try {
      await vault.set(`K${i}`, Buffer.from('value'));
    } catch (e) {
      err = e;
    }
  }
  clearInterval(watcher);
  if (!lockedDuringWrite) {
    t.skip('the write finished before the timer could lock (fast fsync)');
    return;
  }
  assert.match(String(err?.message), /locked/, "the set() in flight fails closed");
  assert.equal(vault.isUnlocked(), false);
  assert.throws(() => vault.list(), /locked/);
});

// Mode A with gdrive sync is refused on Linux (plaintext Drive credentials), so this runs on macOS.
test('plugin local mode with gdrive sync starts without a scope error (A1)', { skip: process.platform !== 'darwin' && 'Mode A + gdrive is macOS only' }, async (t) => {
  const dir = makeTempDir(t);
  const ws = join(dir, 'ws');
  const stateDir = join(dir, 'state');
  mkdirSync(ws, { mode: 0o700 });
  mkdirSync(stateDir, { mode: 0o700 });
  const kdbxPath = join(dir, 'v.kdbx');
  const pre = new KdbxVault(kdbxPath, { kdf: { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 } });
  await pre.create(Buffer.from('a1-passphrase-123456'));
  pre.lock();
  const credsPath = join(dir, 'gdrive.json');
  writeFileSync(credsPath, JSON.stringify({ client_id: 'c', client_secret: 's', refresh_token: 'r' }), { mode: 0o600 });
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, [
    'version: 1',
    'owners:',
    '  - whatsapp:10000000001',
    'vault:',
    '  backend: kdbx',
    `  path: ${kdbxPath}`,
    '  unlock: sealed',
    '  sync:',
    '    kind: gdrive',
    '    file_id: driveFileId_0001',
    `    credentials_path: ${credsPath}`,
    'actions: {}',
    'profiles: {}',
    '',
  ].join('\n'), { mode: 0o600 });
  const logs = [];
  const startHooks = [];
  const noop = () => {};
  const api = {
    id: 'secrets', apiVersion: 1, angeliaVersion: '0.4.35', features: ['private-paths', 'cli-call'], mode: 'daemon',
    pluginDir: '/tmp/plugin-secrets', stateDir, workspaceDir: ws, configPath: '/tmp/routing.yaml',
    cfg: {
      turn_origin: { owners: ['whatsapp:10000000001'] },
      defaults: { handoff: 'whatsapp:10000000001', private_paths: [dir, stateDir] },
      profiles: {},
      routes: [],
    },
    config: { mode: 'local', policy_path: policyPath, local_dir: join(stateDir, 'secrets'), approval_chat: 'whatsapp:10000000001' },
    log: (line) => logs.push(String(line)),
    notifyOwner: async () => true,
    emitEvent: noop, onStart: (fn) => startHooks.push(fn), onStop: noop, registerPlatform: noop, registerApiRoute: noop,
    registerHealthFeature: noop, registerTokenVerifier: noop, onEvent: noop, registerCliCommand: noop,
    registerProfileSubcommand: noop, registerChatCommand: noop, registerChatStatus: noop, registerStatusProvider: noop,
    registerConfigChecker: noop, registerTurnHook: noop, registerBrainHook: noop, registerStopCheck: noop,
  };
  const plugin = (await import('../index.mjs')).default;
  plugin.register(api);
  for (const fn of startHooks) await fn({ send: async () => true });
  assert.equal(logs.some((l) => /is not defined|ReferenceError/.test(l)), false, logs.join('\n'));
  assert.equal(logs.some((l) => /local mode refused/.test(l)), false, logs.join('\n'));
});
