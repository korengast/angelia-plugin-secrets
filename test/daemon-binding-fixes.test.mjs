import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { clearListenEnv, parseSystemdListenFds } from '../bin/angelia-secrets-broker.mjs';
import { defaultCheckMainPid } from '../src/broker/approvals.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { resolvePython3Path, wrapLaunchCloseInheritedFds } from '../src/broker/runners/script-runner.mjs';
import { makeTempDir } from './helpers/index.mjs';

const POLICY_HEAD = `
version: 1
vault:
  backend: local-aes
  path: /tmp/gate5-vault.enc
  unlock: sealed
transport:
`;

test('macOS runs Mode A: daemon_launchd_label is refused and darwin has no daemon PID check', async () => {
  assert.throws(
    () => parseAndValidatePolicy(`${POLICY_HEAD}  daemon_launchd_label: system/angelia.daemon\n`),
    /daemon_launchd_label is removed: macOS runs Mode A/,
  );
  const r = await defaultCheckMainPid('system/angelia.daemon', { platform: 'darwin' });
  assert.equal(r.ok, false);
  assert.match(r.reason, /unsupported platform/);
});

test('Hardening: LISTEN_* hand-off is cleared after the fds are taken', () => {
  const env = { LISTEN_PID: '42', LISTEN_FDS: '2', LISTEN_FDNAMES: 'agent:admin', LISTEN_PIDFDID: '7', KEEP: '1' };
  assert.deepEqual(parseSystemdListenFds(env, 42), { agentFd: 3, adminFd: 4 });
  clearListenEnv(env);
  assert.deepEqual(env, { KEEP: '1' });
  assert.equal(parseSystemdListenFds(env, 42), null);
});

function runAndListFds(launch, extraStdio) {
  return new Promise((resolve, reject) => {
    const child = spawn(launch.cmd, launch.spawnArgs, { stdio: ['ignore', 'pipe', 'pipe', ...extraStdio] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, fds: out.trim().split(/\s+/).filter(Boolean).map(Number) }));
  });
}

test('Hardening: Linux action launch closes every inherited fd above stdio (and fd 3 for inject=fd keeps only 3)', async (t) => {
  const python3Path = resolvePython3Path();
  if (!python3Path) { t.skip('python3 not available'); return; }
  assert.throws(() => wrapLaunchCloseInheritedFds({ cmd: '/bin/true', spawnArgs: [] }, 5, { python3Path }), /invalid keepMax/);
  assert.throws(() => wrapLaunchCloseInheritedFds({ cmd: '/bin/true', spawnArgs: [] }, 2, { python3Path: null }), /python3 is required/);

  const lister = { cmd: python3Path, spawnArgs: ['-I', '-c', 'import os\nfor f in range(64):\n    try:\n        os.fstat(f); print(f)\n    except OSError: pass\n'] };
  const fd = openSync('/dev/null', 'r');
  try {
    // Without the shim, the extra fds 3 and 4 reach the child (simulating the systemd hand-off).
    const raw = await runAndListFds(lister, [fd, fd]);
    assert.equal(raw.fds.includes(4), true);

    const keep2 = wrapLaunchCloseInheritedFds(lister, 2, { python3Path });
    assert.equal(keep2.useSpawnUidGid, undefined);
    const r2 = await runAndListFds(keep2, [fd, fd]);
    assert.equal(r2.code, 0);
    assert.deepEqual(r2.fds.filter((n) => n > 2), []);

    const keep3 = wrapLaunchCloseInheritedFds(lister, 3, { python3Path });
    const r3 = await runAndListFds(keep3, [fd, fd]);
    assert.deepEqual(r3.fds.filter((n) => n > 2), [3]);
  } finally {
    closeSync(fd);
  }
});

test('Hardening R1: broker python is pinned or absolute, never PATH; action PATH skips /usr/local on macOS', async () => {
  const { brokerPython3Path, actionSearchPath } = await import('../src/broker/security/python-path.mjs');
  assert.equal(brokerPython3Path({ env: { ANGELIA_SECRETS_PYTHON3: '/opt/x/python3.9' } }), '/opt/x/python3.9');
  for (const bad of ['python3', '/opt/../x', '/a b']) {
    assert.throws(() => brokerPython3Path({ env: { ANGELIA_SECRETS_PYTHON3: bad } }), /safe absolute path/);
  }
  assert.equal(brokerPython3Path({ env: {}, existsFn: (p) => p === '/usr/bin/python3' }), '/usr/bin/python3');
  assert.equal(brokerPython3Path({ env: {}, existsFn: () => false }), null);
  assert.equal(actionSearchPath('darwin'), '/usr/bin:/bin:/usr/sbin:/sbin');
  assert.doesNotMatch(actionSearchPath('darwin'), /\/usr\/local/);
  assert.equal(actionSearchPath('linux'), '/usr/local/bin:/usr/bin:/bin');
});

test('Hardening R1: tunnel binaries come only from pinned absolute env paths', async () => {
  const { tunnelBinOptions } = await import('../bin/angelia-secrets-broker.mjs');
  assert.deepEqual(tunnelBinOptions({}), {});
  // The Linux unit pins tailscale: without this line no /secret set link works on a server.
  const unit = readFileSync(new URL('../deploy/linux/angelia-secrets.service', import.meta.url), 'utf8');
  const env = Object.fromEntries([...unit.matchAll(/^Environment=(\w+)=(.*)$/gm)].map((m) => [m[1], m[2]]));
  assert.deepEqual(tunnelBinOptions(env), { tailscaleBin: '/usr/bin/tailscale' });
  assert.deepEqual(
    tunnelBinOptions({ ANGELIA_SECRETS_TAILSCALE_BIN: '/Applications/Tailscale.app/Contents/MacOS/Tailscale', ANGELIA_SECRETS_CLOUDFLARED_BIN: '/usr/bin/cloudflared' }),
    { tailscaleBin: '/Applications/Tailscale.app/Contents/MacOS/Tailscale', cloudflaredBin: '/usr/bin/cloudflared' },
  );
  assert.throws(() => tunnelBinOptions({ ANGELIA_SECRETS_TAILSCALE_BIN: 'tailscale' }), /safe absolute path/);
  assert.throws(() => tunnelBinOptions({ ANGELIA_SECRETS_CLOUDFLARED_BIN: '/usr/../tmp/x' }), /safe absolute path/);
});

test('Hardening R1: register() ignores a second argument; only the test export injects a tunnel manager', async () => {
  const mod = await import('../src/plugin/index.mjs');
  assert.equal(mod.register.length, 1);
  assert.equal(typeof mod.registerWithTestOverridesForTests, 'function');
  assert.equal(mod.default.register, mod.register);
  // Source-text check kept: it asserts an absent dependency, which has no behaviour to call.
  // A src change that made the key provider an injected option of register() would allow a behavioural check.
  const src = readFileSync(new URL('../src/plugin/index.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /createKeychainKeyProvider/);
});

test('Hardening design: daemon routes are bound to the daemon process identity, not to its PID or time', async () => {
  const { BrokerCore } = await import('../src/broker/core.mjs');
  const { LocalAesVault } = await import('../src/broker/storage/local-aes.mjs');
  const { UnlockManager } = await import('../src/broker/storage/unlock.mjs');
  const { AuditLogger } = await import('../src/broker/security/audit.mjs');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'gate5-pid-')));
  try {
    const wsDir = join(dir, 'ws');
    mkdirSync(wsDir, { mode: 0o700 });
    const policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  daemon_systemd_unit: angelia.service
`);
    const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 }, workspaceDirs: [wsDir] });
    await vault.create('gate5-pw');
    const unlockManager = new UnlockManager({ vault, mode: 'sealed', workspaceDirs: [wsDir] });
    await unlockManager.initOrStart();
    let daemonIdentity = 'test:4242:gen1';
    let identityCalls = 0;
    const core = new BrokerCore({
      policy,
      policyLoadOpts: { enforceOwnership: false, workspaceDirs: [wsDir] },
      vault,
      unlockManager,
      audit: new AuditLogger(join(dir, 'audit.jsonl')),
      stagingRoot: join(dir, 'staging'),
      workspaceDirs: [wsDir],
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      requireChatAuth: false,
      expectedDaemonUid: 1000,
      platform: 'linux',
      checkMainPid: async () => ({ ok: true, pid: 4242 }),
      processIdentity: async (pid) => {
        identityCalls += 1;
        if (daemonIdentity === null) throw new Error('no such process');
        assert.equal(pid, 4242);
        return daemonIdentity;
      },
      now: () => nowMs,
    });
    let nowMs = 1_000_000;
    const meta = (identity) => ({ getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, ...(identity ? { identity } : {}) }) });
    const call = (identity) => core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, meta(identity));
    // The connection came from the current daemon process: accepted.
    assert.equal((await call('test:4242:gen1')).status, 200);
    // Same PID, other process generation (an earlier or later process with this PID): refused.
    const reused = await call('test:4242:gen0');
    assert.equal(reused.status, 403);
    assert.match(JSON.stringify(reused), /not made by the current daemon process/);
    // No peer identity (helper missing or unsupported kernel): fails closed.
    nowMs += 10_000;
    assert.equal((await call(null)).status, 403);
    // Daemon identity cannot be read: fails closed.
    nowMs += 10_000;
    daemonIdentity = null;
    assert.equal((await call('test:4242:gen1')).status, 403);
    // The daemon restarted with the same PID: the new identity is read after the cache TTL.
    nowMs += 10_000;
    daemonIdentity = 'test:4242:gen2';
    assert.equal((await call('test:4242:gen1')).status, 403);
    nowMs += 10_000;
    assert.equal((await call('test:4242:gen2')).status, 200);
    assert.equal(identityCalls >= 3, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening R2: helper spawns close inherited listen fds on Linux once the broker took them', async () => {
  const { markInheritedListenFds, wrapCloseInheritedFds, hasInheritedListenFds } = await import('../src/broker/security/python-path.mjs');
  markInheritedListenFds(false);
  assert.deepEqual(wrapCloseInheritedFds('/usr/bin/tailscale', ['status'], { platform: 'linux' }), { cmd: '/usr/bin/tailscale', args: ['status'] });
  markInheritedListenFds(true);
  try {
    assert.equal(hasInheritedListenFds(), true);
    const w = wrapCloseInheritedFds('/usr/bin/tailscale', ['status'], { platform: 'linux' });
    assert.match(w.cmd, /python3/);
    assert.deepEqual(w.args.slice(0, 2), ['-I', '-c']);
    assert.deepEqual(w.args.slice(3), ['2', '/usr/bin/tailscale', 'status']);
    assert.deepEqual(wrapCloseInheritedFds('/x', [], { platform: 'darwin' }), { cmd: '/x', args: [] });
  } finally {
    markInheritedListenFds(false);
  }
});

test('Hardening R2: env file child drops every capability on Linux (setpriv), refused on macOS (Mode A)', async () => {
  const { buildAsUserLaunch } = await import('../src/broker/runners/env-export.mjs');
  const lin = buildAsUserLaunch(1000, 1001, ['-I', '-c', 'x'], { platform: 'linux', existsFn: (p) => p === '/usr/bin/setpriv', canDropBounding: true });
  assert.equal(lin.args.includes('/usr/bin/setpriv'), true);
  assert.deepEqual(lin.spawnIds, {});
  for (const flag of ['--reuid', '--regid', '--clear-groups', '--inh-caps', '--ambient-caps', '--bounding-set', '--no-new-privs']) {
    assert.equal(lin.args.includes(flag), true, flag);
  }
  assert.equal(lin.args[lin.args.indexOf('--reuid') + 1], '1000');
  assert.throws(() => buildAsUserLaunch(1000, 1001, [], { platform: 'linux', existsFn: () => false }), /setpriv is required/);
  assert.throws(() => buildAsUserLaunch(1000, 1001, ['-I'], { platform: 'darwin' }), /Linux only; macOS runs Mode A/);
});

test('Hardening RC2: close-fds shim resolves a bare tool name through PATH (execvp)', async (t) => {
  const { wrapCloseInheritedFds, brokerPython3Path } = await import('../src/broker/security/python-path.mjs');
  const { spawnSync } = await import('node:child_process');
  if (!brokerPython3Path()) { t.skip('python3 not available'); return; }
  const w = wrapCloseInheritedFds('echo', ['bare-ok'], { platform: 'linux', force: true });
  const r = spawnSync(w.cmd, w.args, { encoding: 'utf8', env: { PATH: '/usr/bin:/bin' } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), 'bare-ok');
});

test('Hardening RC2: Linux env file child is started by the root close-fds shim before setpriv', async () => {
  const { buildAsUserLaunch } = await import('../src/broker/runners/env-export.mjs');
  const lin = buildAsUserLaunch(1000, 1001, ['-I', '-c', 'x'], { platform: 'linux', existsFn: (p) => p === '/usr/bin/setpriv', canDropBounding: false });
  assert.match(lin.cmd, /python3/);
  assert.equal(lin.args[3], '2');
  assert.equal(lin.args[4], '/usr/bin/setpriv');
});

test('Hardening design: the broker no longer trusts a turn-origin socket file (no birth time, no outbound connect)', async () => {
  // Source-text check kept for birthtimeMs only: the absence of a file-time trust path has no
  // behaviour to call. The removed export is checked behaviourally below.
  const src = readFileSync(new URL('../src/broker/approvals.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /birthtimeMs/);
  const approvals = await import('../src/broker/approvals.mjs');
  assert.equal(approvals.verifyTurnOriginSocket, undefined);
});

test('Hardening RC2: plugin socket client never pools connections', async (t) => {
  const { createServer: createHttpServer } = await import('node:http');
  const { BrokerSocketClient } = await import('../src/plugin/socket-client.mjs');
  const dir = makeTempDir(t, 'g5-pool-');
  const sock = join(dir, 'b.sock');
  let connections = 0;
  // keepAlive on the server side: a pooling client would reuse one connection.
  const srv = createHttpServer({ keepAlive: true, keepAliveTimeout: 5000 }, (q, r) => {
    r.writeHead(200, { 'content-type': 'application/json' });
    r.end('{"ok":true}');
  });
  srv.on('connection', () => { connections += 1; });
  await new Promise((r) => srv.listen(sock, r));
  t.after(() => new Promise((r) => { srv.closeAllConnections?.(); srv.close(() => r()); }));
  const client = new BrokerSocketClient({ socketPath: sock, timeoutMs: 5000 });
  for (let i = 0; i < 3; i += 1) {
    const res = await client.request('GET', '/status');
    assert.equal(res.status, 200);
  }
  assert.equal(connections, 3, 'each request opens its own connection');
});

test('Hardening RC2: a root process on macOS needs the vetted python pin (no shim fallback)', async () => {
  const { brokerPython3Path } = await import('../src/broker/security/python-path.mjs');
  assert.equal(brokerPython3Path({ env: {}, existsFn: () => true, platform: 'darwin', uid: 0 }), null);
  assert.equal(brokerPython3Path({ env: { ANGELIA_SECRETS_PYTHON3: '/Library/Developer/CommandLineTools/usr/bin/python3' }, platform: 'darwin', uid: 0 }), '/Library/Developer/CommandLineTools/usr/bin/python3');
  assert.equal(brokerPython3Path({ env: {}, existsFn: (p) => p === '/usr/bin/python3', platform: 'linux', uid: 0 }), '/usr/bin/python3');
});
