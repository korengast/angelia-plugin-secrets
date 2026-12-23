import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { answerOriginRequest } from '../src/plugin/origin-relay.mjs';
import {
  defaultCheckMainPid,
  parseSystemdUnitProperties,
  verifyOwnerTurn,
} from '../src/broker/approvals.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import {
  buildSetprivSpawnSpec,
  resolveCgroupV2Root,
  resolveSetprivPath,
  runPinnedAction,
} from '../src/broker/runners/script-runner.mjs';
import { readFileSafe, writeFileAtomicSafe } from '../src/broker/security/fs-safe.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { checkSecretsConfig, assertLocalModeAllowed } from '../src/plugin/checks.mjs';
import { BrokerSocketClient } from '../src/plugin/socket-client.mjs';

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

function makeTempDir(prefix = 'secrets-t51-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeFakeInstallerShims(binDir, logFile, opts = {}) {
  const existingGroups = new Set(opts.existingGroups ?? []);
  const existingUsers = new Set(opts.existingUsers ?? ['angelia']);
  mkdirSync(binDir, { recursive: true, mode: 0o755 });

  const writeShim = (name, body) => {
    const p = join(binDir, name);
    writeFileSync(p, `#!/usr/bin/env bash\nset -euo pipefail\n${body}\n`, { mode: 0o755 });
    chmodSync(p, 0o755);
  };

  writeShim(
    'getent',
    `if [[ "\${1:-}" == "group" ]]; then
  for g in ${Array.from(existingGroups).join(' ')}; do
    if [[ "$2" == "$g" ]]; then exit 0; fi
  done
  exit 2
fi
exec /usr/bin/getent "$@"`,
  );

  writeShim(
    'id',
    `if [[ "\${1:-}" == "-u" && $# -eq 1 ]]; then
  printf '%s\\n' "${opts.selfUid ?? 0}"
  exit 0
fi
if [[ "\${1:-}" == "-u" && $# -eq 2 ]]; then
  for u in ${Array.from(existingUsers).join(' ')}; do
    if [[ "$2" == "$u" ]]; then printf '1001\\n'; exit 0; fi
  done
  exit 1
fi
exec /usr/bin/id "$@"`,
  );

  for (const tool of ['groupadd', 'useradd', 'usermod', 'chown']) {
    writeShim(tool, `printf '${tool} %s\\n' "$*" >> "${logFile}"`);
  }
  writeShim('setpriv', 'exit 0');
}

function parseSystemdAnalyzeAvailable() {
  try {
    execFileSync('systemd-analyze', ['--version'], { stdio: 'pipe', timeout: 5000 });
    return true;
  } catch {
    return false;
  }
}

test('deploy/linux unit files, tmpfiles, policy.example.yaml, and bash syntax verify cleanly', () => {
  const installScript = join(REPO_ROOT, 'deploy', 'install-broker.sh');
  const agentSock = readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets-agent.socket'), 'utf8');
  const adminSock = readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets-admin.socket'), 'utf8');
  const serviceUnit = readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets.service'), 'utf8');
  const tmpfilesConf = readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets-tmpfiles.conf'), 'utf8');
  const daemonExample = readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'angelia-daemon.service.example'), 'utf8');
  const policyExample = readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'policy.example.yaml'), 'utf8');

  assert.equal((statSync(installScript).mode & 0o111) !== 0, true);
  if (process.platform === 'linux') {
    execFileSync('bash', ['-n', installScript], { stdio: 'pipe', timeout: 5000 });
  }

  // Structural & hardening checks across systemd units
  assert.match(agentSock, /^ListenStream=\/run\/angelia-secrets\/agent\.sock$/m);
  assert.match(agentSock, /^FileDescriptorName=agent$/m);
  assert.match(agentSock, /^SocketUser=angelia-secrets$/m);
  assert.match(agentSock, /^SocketGroup=angelia$/m);
  assert.match(agentSock, /^SocketMode=0660$/m);

  assert.match(adminSock, /^ListenStream=\/run\/angelia-secrets\/admin\.sock$/m);
  assert.match(adminSock, /^FileDescriptorName=admin$/m);
  assert.match(adminSock, /^SocketUser=root$/m);
  assert.match(adminSock, /^SocketGroup=root$/m);
  assert.match(adminSock, /^SocketMode=0600$/m);

  assert.match(serviceUnit, /^User=angelia-secrets$/m);
  assert.match(serviceUnit, /^Group=angelia-secrets$/m);
  assert.match(serviceUnit, /^SupplementaryGroups=angelia-origin$/m);
  assert.doesNotMatch(serviceUnit, /^SupplementaryGroups=.*\bangelia\b(?![-_])/m);
  assert.match(serviceUnit, /^Sockets=angelia-secrets-agent\.socket angelia-secrets-admin\.socket$/m);
  assert.match(serviceUnit, /^Delegate=yes$/m);
  assert.match(serviceUnit, /^StateDirectory=angelia-secrets$/m);
  assert.match(serviceUnit, /^StateDirectoryMode=0700$/m);
  assert.match(serviceUnit, /^RuntimeDirectory=angelia-secrets\/staging$/m);
  assert.match(serviceUnit, /^RuntimeDirectoryMode=0711$/m);
  assert.match(serviceUnit, /^AmbientCapabilities=.*CAP_SETUID.*CAP_SETGID.*CAP_CHOWN.*CAP_KILL.*CAP_DAC_OVERRIDE/m);
  assert.match(serviceUnit, /^NoNewPrivileges=yes$/m);
  // Hardening: caps ceiling, MainPID pinning, syscall filter, home exposure.
  const ambient = serviceUnit.match(/^AmbientCapabilities=(.*)$/m)[1].split(/\s+/).sort();
  const bounding = serviceUnit.match(/^CapabilityBoundingSet=(.*)$/m)[1].split(/\s+/).sort();
  assert.deepEqual(ambient, bounding);
  assert.deepEqual(ambient, ['CAP_CHOWN', 'CAP_DAC_OVERRIDE', 'CAP_KILL', 'CAP_SETGID', 'CAP_SETPCAP', 'CAP_SETUID']);
  assert.match(serviceUnit, /^SecureBits=noroot noroot-locked$/m);
  assert.match(serviceUnit, /^Type=simple$/m);
  assert.match(serviceUnit, /^NotifyAccess=none$/m);
  assert.doesNotMatch(serviceUnit, /^PIDFile=/m);
  assert.doesNotMatch(daemonExample, /^PIDFile=/m);
  assert.match(daemonExample, /^NotifyAccess=none$/m);
  assert.match(daemonExample, /^Type=simple$/m);
  assert.match(serviceUnit, /^SystemCallFilter=@system-service$/m);
  assert.match(serviceUnit, /^SystemCallFilter=~.*@mount.*@module.*@raw-io.*@debug/m);
  assert.match(serviceUnit, /^SystemCallErrorNumber=EPERM$/m);
  assert.match(serviceUnit, /^ProtectHome=tmpfs$/m);
  assert.match(serviceUnit, /^BindPaths=-\/home\/angelia\/\.angelia$/m);
  assert.doesNotMatch(serviceUnit, /^ProtectHome=yes$/m);
  assert.match(serviceUnit, /^ProtectSystem=strict$/m);
  assert.match(serviceUnit, /^ProtectControlGroups=no$/m);
  assert.match(serviceUnit, /^ReadOnlyPaths=\/opt\/angelia-secrets \/etc\/angelia-secrets$/m);
  assert.doesNotMatch(serviceUnit, /^MemoryDenyWriteExecute=yes$/m);
  assert.doesNotMatch(serviceUnit, /^ProtectProc=invisible$/m);

  assert.match(tmpfilesConf, /^d \/run\/angelia-secrets 0755 root root -$/m);
  assert.match(tmpfilesConf, /^d \/run\/angelia-origin 0750 angelia angelia-origin -$/m);
  assert.match(daemonExample, /^User=angelia$/m);
  assert.match(daemonExample, /^SupplementaryGroups=angelia-origin$/m);

  // policy.example.yaml validates cleanly outside git with fail-closed empty owners/actions/profiles
  const dir = makeTempDir('secrets-t51-pol-');
  try {
    const tmpPolicyPath = join(dir, 'policy.yaml');
    writeFileSync(tmpPolicyPath, policyExample, 'utf8');
    const parsed = parseAndValidatePolicy(readFileSync(tmpPolicyPath, 'utf8'));
    assert.equal(parsed.version, 1);
    assert.equal(parsed.angelia_user, 'angelia');
    assert.equal(parsed.runner.uid_user, 'angelia-secrets-run');
    assert.equal(parsed.transport.daemon_systemd_unit, 'angelia.service');
    assert.equal(parsed.transport.turn_origin_socket, '/run/angelia-origin/turn-origin.sock');
    assert.equal(parsed.transport.agent_group, 'angelia');
    assert.deepEqual(parsed.owners, []);
    // The website login is there, and no profile has it. It asks each time, and needs the kdbx vault.
    assert.deepEqual(Object.keys(parsed.actions), ['web-login']);
    assert.deepEqual([parsed.actions['web-login'].builtin, parsed.actions['web-login'].approval], ['login-browser', ['ask']]);
    assert.deepEqual([parsed.approval_levels.default.text, parsed.approval_levels.money.text, parsed.vault.backend], ['every', 'every', 'kdbx']);
    assert.deepEqual(Object.keys(parsed.profiles), []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  if (process.platform === 'linux' && parseSystemdAnalyzeAvailable()) {
    execFileSync(
      'systemd-analyze',
      [
        'verify',
        '--man=no',
        '--generators=no',
        join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets.service'),
        join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets-agent.socket'),
        join(REPO_ROOT, 'deploy', 'linux', 'angelia-secrets-admin.socket'),
      ],
      { stdio: 'pipe', timeout: 10_000 },
    );
  }
});

test('deploy/install-broker.sh validates args, dry-run, prefix install perms/groups, idempotency, and symlink refusal', (t) => {
  if (process.platform !== 'linux') { t.skip('not on this platform or not opted in'); return; }
  if (typeof process.getuid === 'function' && process.getuid() === 0) { t.skip('installer test runs unprivileged (--prefix is refused as root)'); return; }

  const dir = makeTempDir('secrets-t51-inst-');
  try {
    const installScript = join(REPO_ROOT, 'deploy', 'install-broker.sh');
    const shimBin = join(dir, 'shims');
    const cmdLog = join(dir, 'cmds.log');
    makeFakeInstallerShims(shimBin, cmdLog, { existingGroups: [], existingUsers: ['angelia'], selfUid: process.getuid() });
    const envWithShims = {
      ...process.env,
      PATH: `${shimBin}:${process.env.PATH ?? '/usr/bin:/bin'}`,
    };

    // 1. Bad arguments and privilege/safety checks fail closed
    const badArgCases = [
      ['--prefix', join(dir, 'p1'), '--allow-nonroot', '--runner-user', 'root'],
      ['--prefix', join(dir, 'p1'), '--allow-nonroot', '--broker-user', 'angelia', '--angelia-user', 'angelia'],
      ['--prefix', join(dir, 'p1'), '--allow-nonroot', '--origin-group', 'angelia'],
      ['--prefix', join(dir, 'p1'), '--allow-nonroot', '--origin-group', 'angelia-secrets'],
      ['--prefix', join(dir, 'p1'), '--allow-nonroot', '--etc-dir', '/etc/../tmp/evil'],
      ['--prefix', join(dir, 'p1'), '--allow-nonroot', '--install-dir', '/opt/bad;dir'],
      ['--allow-nonroot'], // refused without non-root --prefix
    ];
    for (const args of badArgCases) {
      assert.throws(() => {
        execFileSync('bash', [installScript, ...args], { env: envWithShims, stdio: 'pipe', timeout: 10_000 });
      });
    }

    // 2. --dry-run creates zero files or mutations
    const dryRoot = join(dir, 'dry-root');
    mkdirSync(dryRoot, { mode: 0o755 });
    const dryOut = execFileSync(
      'bash',
      [installScript, '--prefix', dryRoot, '--dry-run', '--skip-systemd', '--node-bin', process.execPath],
      { env: envWithShims, encoding: 'utf8', timeout: 10_000 },
    );
    assert.match(dryOut, /\[dry-run\]/);
    assert.deepEqual(readdirSync(dryRoot), []);
    assert.equal(existsSync(cmdLog), false);

    // 3. Full isolated --prefix install with custom names + shims
    const prefix = join(dir, 'rootfs');
    mkdirSync(prefix, { mode: 0o755 });
    execFileSync(
      'bash',
      [
        installScript,
        '--prefix', prefix,
        '--skip-systemd',
        '--allow-nonroot',
        '--node-bin', process.execPath,
        '--daemon-unit', 'angelia-demo.service',
      ],
      { env: envWithShims, stdio: 'pipe', timeout: 15_000 },
    );

    const logText = readFileSync(cmdLog, 'utf8');
    assert.match(logText, /^groupadd --system angelia-origin$/m);
    assert.match(logText, /^useradd --system .* --user-group angelia-secrets$/m);
    assert.match(logText, /^useradd --system .* --user-group angelia-secrets-run$/m);
    assert.match(logText, /^usermod -aG angelia-origin angelia-secrets$/m);
    assert.match(logText, /^usermod -aG angelia-origin angelia$/m);
    // Strict boundary: angelia is never added to angelia-secrets, and angelia-secrets is never added to angelia
    assert.doesNotMatch(logText, /usermod -aG angelia-secrets(?![-_])/);
    assert.doesNotMatch(logText, /usermod -aG angelia(?![-_])/);
    assert.doesNotMatch(logText, /usermod .* angelia-secrets-run$/m);

    // Exact directory & file permissions
    const etcDir = join(prefix, 'etc', 'angelia-secrets');
    const scriptsDir = join(etcDir, 'scripts');
    const policyFile = join(etcDir, 'policy.yaml');
    const stateDir = join(prefix, 'var', 'lib', 'angelia-secrets');
    const optDir = join(prefix, 'opt', 'angelia-secrets');
    const adminBin = join(prefix, 'usr', 'local', 'bin', 'angelia-secrets-admin');

    assert.equal(statSync(etcDir).mode & 0o777, 0o750);
    assert.equal(statSync(scriptsDir).mode & 0o777, 0o750);
    assert.equal(statSync(policyFile).mode & 0o777, 0o640);
    assert.equal(statSync(stateDir).mode & 0o777, 0o700);
    assert.equal(statSync(optDir).mode & 0o777, 0o755);
    assert.equal(statSync(join(optDir, 'bin', 'angelia-secrets-broker.mjs')).mode & 0o777, 0o755);
    assert.equal(statSync(join(optDir, 'bin', 'angelia-secrets-admin.mjs')).mode & 0o777, 0o755);
    assert.equal(statSync(adminBin).mode & 0o777, 0o755);
    // The agent's command: for everybody, and it keeps the environment (the chat token).
    const agentBin = join(prefix, 'usr', 'local', 'bin', 'angelia-secrets');
    assert.equal(statSync(agentBin).mode & 0o777, 0o755);
    assert.match(readFileSync(agentBin, 'utf8'), /^#!\/bin\/sh\nexec "[^"]+" "\/opt\/angelia-secrets\/bin\/angelia-secrets\.mjs" "\$@"\n$/);

    // Runtime payload includes only runtime dirs (never .git or test/)
    assert.equal(existsSync(join(optDir, '.git')), false);
    assert.equal(existsSync(join(optDir, 'test')), false);
    assert.equal(existsSync(join(optDir, 'vendor', 'kdbxweb.mjs')), true);

    // Admin wrapper syntax + installed admin CLI execution
    execFileSync('sh', ['-n', adminBin], { stdio: 'pipe', timeout: 5000 });
    const helpOut = execFileSync(
      process.execPath,
      [join(optDir, 'bin', 'angelia-secrets-admin.mjs'), 'help'],
      { encoding: 'utf8', timeout: 5000 },
    );
    assert.match(helpOut, /Usage: angelia-secrets-admin/);

    // Custom daemon-unit propagated into rendered policy + valid parse + systemd-analyze verify
    const renderedPolicy = readFileSync(policyFile, 'utf8');
    assert.match(renderedPolicy, /daemon_systemd_unit: angelia-demo\.service/);
    const validatedRendered = parseAndValidatePolicy(renderedPolicy);
    assert.equal(validatedRendered.transport.daemon_systemd_unit, 'angelia-demo.service');

    {
      // The rendered unit binds back exactly the angelia user's ~/.angelia (export-angelia-env target).
      const renderedSvc = readFileSync(join(prefix, 'etc', 'systemd', 'system', 'angelia-secrets.service'), 'utf8');
      const binds = renderedSvc.match(/^BindPaths=.*$/gm) ?? [];
      assert.equal(binds.length, 1);
      assert.match(binds[0], /^BindPaths=-\/[^\s]+\/\.angelia$/);
      assert.match(renderedSvc, /^ProtectHome=tmpfs$/m);
      assert.match(renderedSvc, /^NotifyAccess=none$/m);
      assert.ok(renderedSvc.includes(`\nExecStopPost=-${process.execPath} ${/^ExecStart=\S+ (\S+)$/m.exec(renderedSvc)?.[1]} --remove-serve\n`), 'the cleanup after a crash runs the same program');
    }
    if (parseSystemdAnalyzeAvailable()) {
      const sysdDir = join(prefix, 'etc', 'systemd', 'system');
      execFileSync(
        'systemd-analyze',
        [
          'verify',
          '--man=no',
          '--generators=no',
          join(sysdDir, 'angelia-secrets.service'),
          join(sysdDir, 'angelia-secrets-agent.socket'),
          join(sysdDir, 'angelia-secrets-admin.socket'),
        ],
        { stdio: 'pipe', timeout: 10_000 },
      );
    }

    // 4. Idempotency: custom policy.yaml edits must survive re-run
    const customMarker = '# operator-preserved-marker\n';
    writeFileSync(policyFile, renderedPolicy + customMarker, 'utf8');
    execFileSync(
      'bash',
      [
        installScript,
        '--prefix', prefix,
        '--skip-systemd',
        '--allow-nonroot',
        '--node-bin', process.execPath,
        '--daemon-unit', 'angelia-demo.service',
      ],
      { env: envWithShims, stdio: 'pipe', timeout: 15_000 },
    );
    assert.equal(readFileSync(policyFile, 'utf8').includes(customMarker), true);

    // An upgrade from the old vault format: said in one line, and neither the policy nor the vault changes.
    const oldPolicy = renderedPolicy.replace('backend: kdbx', 'backend: local-aes').replace('vault.kdbx', 'vault.enc').replace(/  web-login:\n    builtin: login-browser\n    approval: \[ask\]\n/, '');
    assert.match(oldPolicy, /backend: local-aes/);
    writeFileSync(policyFile, oldPolicy);
    writeFileSync(join(stateDir, 'vault.enc'), 'entries');
    const again = [installScript, '--prefix', prefix, '--skip-systemd', '--allow-nonroot', '--node-bin', process.execPath, '--daemon-unit', 'angelia-demo.service'];
    const said = execFileSync('bash', again, { env: envWithShims, encoding: 'utf8', timeout: 15_000 });
    const notes = said.split('\n').filter((l) => l.startsWith('NOTE:'));
    assert.equal(notes.length, 1, said);
    assert.match(notes[0], /"backend: kdbx" and "path: \/var\/lib\/angelia-secrets\/vault\.kdbx" under "vault:" in \/etc\/angelia-secrets\/policy\.yaml, and add the action "web-login:/);
    assert.equal(readFileSync(policyFile, 'utf8'), oldPolicy);
    assert.equal(readFileSync(join(stateDir, 'vault.enc'), 'utf8'), 'entries');
    writeFileSync(policyFile, renderedPolicy);
    assert.doesNotMatch(execFileSync('bash', again, { env: envWithShims, encoding: 'utf8', timeout: 15_000 }), /NOTE:/);

    // 5. Symlink refusal at policy.yaml, state-dir, and install-dir
    const targetDecoy = join(dir, 'decoy.txt');
    writeFileSync(targetDecoy, 'UNTOUCHED', 'utf8');

    const symRoot1 = join(dir, 'sym-pol');
    mkdirSync(join(symRoot1, 'etc', 'angelia-secrets'), { recursive: true, mode: 0o750 });
    symlinkSync(targetDecoy, join(symRoot1, 'etc', 'angelia-secrets', 'policy.yaml'));
    assert.throws(() => {
      execFileSync(
        'bash',
        [installScript, '--prefix', symRoot1, '--skip-systemd', '--allow-nonroot', '--node-bin', process.execPath],
        { env: envWithShims, stdio: 'pipe', timeout: 10_000 },
      );
    });
    assert.equal(readFileSync(targetDecoy, 'utf8'), 'UNTOUCHED');

    const symRoot2 = join(dir, 'sym-state');
    const decoyDir = join(dir, 'decoy-dir');
    mkdirSync(decoyDir, { mode: 0o755 });
    mkdirSync(join(symRoot2, 'var', 'lib'), { recursive: true, mode: 0o755 });
    symlinkSync(decoyDir, join(symRoot2, 'var', 'lib', 'angelia-secrets'));
    assert.throws(() => {
      execFileSync(
        'bash',
        [installScript, '--prefix', symRoot2, '--skip-systemd', '--allow-nonroot', '--node-bin', process.execPath],
        { env: envWithShims, stdio: 'pipe', timeout: 10_000 },
      );
    });

    const symRoot3 = join(dir, 'sym-opt');
    mkdirSync(join(symRoot3, 'opt'), { recursive: true, mode: 0o755 });
    symlinkSync(decoyDir, join(symRoot3, 'opt', 'angelia-secrets'));
    assert.throws(() => {
      execFileSync(
        'bash',
        [installScript, '--prefix', symRoot3, '--skip-systemd', '--allow-nonroot', '--node-bin', process.execPath],
        { env: envWithShims, stdio: 'pipe', timeout: 10_000 },
      );
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('real Linux systemd LISTEN_PID/LISTEN_FDS/LISTEN_FDNAMES socket activation + fail-closed swapped FDs', async (t) => {
  if (process.platform !== 'linux') { t.skip('not on this platform or not opted in'); return; }

  const dir = makeTempDir('secrets-t51-sockact-');
  const launchWithListenFds = (agentSock, adminSock, fdNames, brokerArgs) => {
    const pyScript = `
import os, socket, sys

agent_path, admin_path, fd_names, node_bin = sys.argv[1:5]
broker_args = sys.argv[5:]

def bind_unix(p):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(p)
    s.listen(16)
    return s

s1 = bind_unix(agent_path)
s2 = bind_unix(admin_path)
fd1 = s1.fileno()
fd2 = s2.fileno()
# Move above 3/4 cleanly to avoid collisions, then dup2 to exact systemd FDs 3 and 4
t1 = os.dup(fd1)
t2 = os.dup(fd2)
s1.close()
s2.close()
os.dup2(t1, 3)
os.dup2(t2, 4)
os.close(t1)
os.close(t2)
os.set_inheritable(3, True)
os.set_inheritable(4, True)

env = os.environ.copy()
env['LISTEN_PID'] = str(os.getpid())
env['LISTEN_FDS'] = '2'
env['LISTEN_FDNAMES'] = fd_names
os.execvpe(node_bin, [node_bin, *broker_args], env)
`;
    return spawn('python3', ['-I', '-c', pyScript, agentSock, adminSock, fdNames, process.execPath, ...brokerArgs], {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  };

  try {
    const wsDir = join(dir, 'ws');
    const stateDir = join(dir, 'state');
    const runDir = join(dir, 'run');
    const stagingDir = join(runDir, 'staging');
    mkdirSync(wsDir, { mode: 0o755 });
    mkdirSync(stateDir, { mode: 0o700 });
    mkdirSync(runDir, { mode: 0o755 });

    const policyPath = join(dir, 'policy.yaml');
    writeFileSync(
      policyPath,
      `version: 1
owners:
  - whatsapp:10000000001
workspace_dirs:
  - ${wsDir}
vault:
  backend: local-aes
  path: ${join(stateDir, 'vault.enc')}
  unlock: unattended
  keyfile: ${join(stateDir, 'vault.key')}
transport:
  drop_default: localhost
  daemon_systemd_unit: angelia.service
profiles: {}
`,
      { mode: 0o600 },
    );

    const agentSock = join(runDir, 'agent.sock');
    const adminSock = join(runDir, 'admin.sock');
    const brokerBin = join(REPO_ROOT, 'bin', 'angelia-secrets-broker.mjs');
    const baseArgs = [
      brokerBin,
      '--policy', policyPath,
      '--state-dir', stateDir,
      '--agent-socket', agentSock,
      '--admin-socket', adminSock,
      '--staging-dir', stagingDir,
      '--2fa-port', '0',
      '--no-policy-root-check',
      '--no-socket-parent-check',
      '--no-main-pid-check',
      '--insecure-no-chat-auth',
      '--no-distinct-runner-check',
      '--allow-no-cgroup',
    ];

    // 1. Valid agent:admin socket activation boots cleanly
    const child = launchWithListenFds(agentSock, adminSock, 'agent:admin', baseArgs);
    let stdoutBuf = '';
    let stderrBuf = '';
    let childExited = false;
    child.once('exit', () => { childExited = true; });
    child.stdout.on('data', (c) => { stdoutBuf += c.toString('utf8'); });
    child.stderr.on('data', (c) => { stderrBuf += c.toString('utf8'); });

    try {
      await new Promise((resolveReady, rejectReady) => {
        if (childExited || child.exitCode !== null) {
          rejectReady(new Error(`broker exited early (${child.exitCode}): ${stderrBuf}`));
          return;
        }
        const timer = setTimeout(() => {
          rejectReady(new Error(`broker startup timed out (stdout=${stdoutBuf}, stderr=${stderrBuf})`));
        }, 8000);
        const onEarlyExit = (code) => {
          clearTimeout(timer);
          rejectReady(new Error(`broker exited early with ${code}: ${stderrBuf}`));
        };
        child.once('exit', onEarlyExit);
        const check = () => {
          if (stdoutBuf.includes('angelia-secrets-broker ready')) {
            clearTimeout(timer);
            child.off('exit', onEarlyExit);
            resolveReady();
          } else if (!childExited && child.exitCode === null) {
            setTimeout(check, 25);
          }
        };
        check();
      });

      const adminClient = new BrokerSocketClient({ socketPath: adminSock });
      const agentClient = new BrokerSocketClient({ socketPath: agentSock });

      const statusRes = await adminClient.request('GET', '/admin/status');
      assert.equal(statusRes.status, 200);
      assert.equal(statusRes.json.ok, true);
      assert.equal(statusRes.json.unlocked, true);

      const summaryRes = await agentClient.request('GET', '/config-summary');
      assert.equal(summaryRes.status, 200);
      assert.equal(summaryRes.json.ok, true);
      assert.equal(summaryRes.json.hasDaemonSystemdUnit, true);

      // Admin route rejected on agent.sock (strict socket boundary)
      const adminOnAgent = await agentClient.request('POST', '/admin/set', { name: 'X', value: 'Y' });
      assert.equal(adminOnAgent.status, 404);
    } finally {
      if (!childExited && child.exitCode === null && child.signalCode === null) {
        child.kill('SIGTERM');
        await new Promise((r) => child.once('exit', () => r()));
      }
    }

    // 2. Swapped LISTEN_FDNAMES (admin:agent vs bound sockets) MUST fail closed via getsockname() check
    const agentSock2 = join(runDir, 'agent2.sock');
    const adminSock2 = join(runDir, 'admin2.sock');
    const badChild = launchWithListenFds(agentSock2, adminSock2, 'admin:agent', [
      brokerBin,
      '--policy', policyPath,
      '--state-dir', stateDir,
      '--agent-socket', agentSock2,
      '--admin-socket', adminSock2,
      '--staging-dir', stagingDir,
      '--2fa-port', '0',
      '--no-policy-root-check',
      '--no-socket-parent-check',
      '--no-main-pid-check',
      '--insecure-no-chat-auth',
      '--no-distinct-runner-check',
      '--allow-no-cgroup',
    ]);
    let badStderr = '';
    badChild.stderr.on('data', (c) => { badStderr += c.toString('utf8'); });
    const badExit = await new Promise((r) => badChild.once('exit', (code) => r(code)));
    assert.notEqual(badExit, 0);
    assert.match(badStderr, /inherited fd \d+ is bound to/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Mode C checks, SO_PEERCRED + MainPID + acceptEdits enforcement, and Linux setpriv/EACCES isolation', async () => {
  const dir = makeTempDir('secrets-t51-hard-');
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;

  try {
    // 1. checks.mjs Mode C regressions: tunnelManager forbidden, runnerGroup conflict, platform daemon key wording
    const baseCfg = {
      turn_origin: {
        owners: ['whatsapp:10000000001'],
        socket: { path: join(dir, 'origin.sock'), group: 'angelia-origin' },
      },
      defaults: { handoff: 'whatsapp:10000000001', private_paths: [join(dir, '/**')] },
      profiles: {
        ops: { backend: 'claude-code', sandbox: true, permission_mode: 'acceptEdits', isolated: true },
      },
      routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
    };

    const tmLocalPolicy = parseAndValidatePolicy(`version: 1
vault:
  backend: local-aes
  path: ${join(dir, 'local.enc')}
  unlock: sealed
`);
    assert.throws(
      () => assertLocalModeAllowed(baseCfg, join(dir, 'state'), { mode: 'local', tunnelManager: {} }, tmLocalPolicy, { platform: 'darwin' }),
      /tunnelManager is forbidden/,
    );
    const tmIssues = await checkSecretsConfig(
      baseCfg,
      join(dir, 'state'),
      { mode: 'broker', agent_socket: join(dir, 'missing.sock'), approval_chat: 'whatsapp:10000000001', tunnelManager: {} },
      { platform: 'linux', skipSocketCheck: true },
    );
    assert.equal(tmIssues.some((m) => m.includes('tunnelManager is forbidden')), true);

    const runnerGrpIssues = await checkSecretsConfig(
      {
        ...baseCfg,
        turn_origin: {
          owners: ['whatsapp:10000000001'],
          socket: { path: join(dir, 'origin.sock'), group: 'angelia-secrets-run' },
        },
      },
      join(dir, 'state'),
      { mode: 'broker', agent_socket: join(dir, 'missing.sock'), approval_chat: 'whatsapp:10000000001' },
      { platform: 'linux', skipSocketCheck: true },
    );
    assert.equal(runnerGrpIssues.some((m) => m.includes('dedicated shared group')), true);

    const macNoticeMsgIssues = await checkSecretsConfig(
      baseCfg,
      join(dir, 'state'),
      { mode: 'broker', approval_chat: 'whatsapp:10000000001' },
      {
        platform: 'darwin',
        skipSocketCheck: true,
        brokerSummary: {
          unlockMode: 'unattended',
          requireChatAuth: true,
          hasTurnOriginSocket: true,
          hasNoticeChannel: false,
          hasOwners: true,
          agentGroup: 'angelia',
          ownerTurnProfiles: [],
          profiles: {},
        },
      },
    );
    assert.equal(macNoticeMsgIssues.some((m) => m.includes('not supported on macOS: macOS runs Mode A')), true);

    // Owner-turn checkSecretsConfig rejects bypassPermissions and non-isolated profile
    const bypassTurnIssues = await checkSecretsConfig(
      {
        ...baseCfg,
        profiles: { ops: { backend: 'claude-code', sandbox: true, permission_mode: 'bypassPermissions', isolated: true } },
      },
      join(dir, 'state'),
      { mode: 'broker', approval_chat: 'whatsapp:10000000001' },
      {
        platform: 'linux',
        skipSocketCheck: true,
        brokerSummary: {
          unlockMode: 'unattended',
          requireChatAuth: true,
          hasTurnOriginSocket: true,
          hasNoticeChannel: true,
          hasDaemonSystemdUnit: true,
          hasOwners: true,
          agentGroup: 'angelia',
          ownerTurnProfiles: ['ops'],
          profiles: { ops: { acceptEditsSandboxed: true, chatsCount: 1, usesOwnerTurnAction: true } },
        },
      },
    );
    assert.equal(bypassTurnIssues.some((m) => m.includes('permission_mode="acceptEdits"') && m.includes('isolated=true')), true);

    // 2. Live Unix SO_PEERCRED + MainPID + accept_edits_sandboxed verification on turn-origin.sock
    const originDir = join(dir, 'origin-run');
    mkdirSync(originDir, { mode: 0o750 });
    const originSock = join(originDir, 'turn-origin.sock');
    const originSrv = createServer((req, res) => {
      if (req.url === '/turn-origin/check' && req.method === 'POST') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ valid: true, turn: 'turn-mode-c-1' }));
      } else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise((r) => originSrv.listen(originSock, r));
    chmodSync(originSock, 0o660);

    try {
      const turnPolicy = parseAndValidatePolicy(`version: 1
owners: [whatsapp:10000000001]
vault:
  backend: local-aes
  path: ${join(dir, 'tv.enc')}
  unlock: unattended
transport:
  turn_origin_socket: ${originSock}
  daemon_systemd_unit: angelia.service
profiles:
  accepted:
    accept_edits_sandboxed: true
    chats: [whatsapp:10000000001]
  untrusted:
    accept_edits_sandboxed: false
    chats: [whatsapp:10000000002]
`);
      if (process.platform === 'linux') {
        // the broker asks through the daemon relay; the daemon side answers only
        // when the turn-origin listener is its own process (SO_PEERCRED pid == own pid).
        const okTurn = await verifyOwnerTurn({
          policy: turnPolicy,
          profile: 'accepted',
          chatKey: 'whatsapp:10000000001',
          turnGrant: 'g1',
          turnSecret: 's1',
          chatToken: 't1',
          originAsk: (req) => answerOriginRequest(req, { socketPath: originSock }),
        });
        assert.equal(okTurn.ok, true);

        const badPid = await verifyOwnerTurn({
          policy: turnPolicy,
          profile: 'accepted',
          chatKey: 'whatsapp:10000000001',
          turnGrant: 'g1',
          turnSecret: 's1',
          chatToken: 't1',
          originAsk: (req) => answerOriginRequest(req, { socketPath: originSock, selfPid: process.pid + 99999 }),
        });
        assert.equal(badPid.ok, false);
        assert.match(badPid.reason, /peer pid mismatch/i);
      }

      const notAcceptEdits = await verifyOwnerTurn({
        policy: turnPolicy,
        profile: 'untrusted',
        chatKey: 'whatsapp:10000000002',
        turnGrant: 'g1',
        turnSecret: 's1',
        chatToken: 't1',
      });
      assert.equal(notAcceptEdits.ok, false);
      assert.match(notAcceptEdits.reason, /accept_edits_sandboxed: true/);
    } finally {
      await new Promise((r) => originSrv.close(r));
    }

    // 3. Linux systemd parser + live setpriv NoNewPrivs=1/zero-caps + staging-inside-stateDir refusal + kernel EACCES boundary
    const parsedProps = parseSystemdUnitProperties('ActiveState=active\nMainPID=4242\n');
    assert.equal(parsedProps.get('ActiveState'), 'active');
    assert.equal(parsedProps.get('MainPID'), '4242');

    if (process.platform === 'linux') {
      // Inactive system unit returns ok=false without crashing
      const missingUnit = await defaultCheckMainPid('angelia-nonexistent-test-unit.service', { platform: 'linux' });
      assert.equal(missingUnit.ok, false);

      // setpriv kernel capability + NoNewPrivs=1 verification
      if (resolveSetprivPath()) {
        const spec = buildSetprivSpawnSpec({
          execTarget: '/bin/cat',
          args: ['/proc/self/status'],
          dropUid: false,
          platform: 'linux',
        });
        const statusOut = execFileSync(spec.cmd, spec.spawnArgs, { encoding: 'utf8', timeout: 5000 });
        assert.match(statusOut, /^NoNewPrivs:\s*1$/m);
        assert.match(statusOut, /^CapInh:\s*0+$/m);
        assert.match(statusOut, /^CapEff:\s*0+$/m);
        assert.match(statusOut, /^CapAmb:\s*0+$/m);
      }

      // stagingDir inside 0700 stateDir is rejected at broker startup, while external 0711 stagingRoot works
      const innerBrokerBin = join(REPO_ROOT, 'bin', 'angelia-secrets-broker.mjs');
      const isolatedState = join(dir, 'iso-state');
      mkdirSync(isolatedState, { mode: 0o700 });
      const isoPolicy = join(dir, 'iso-policy.yaml');
      writeFileSync(
        isoPolicy,
        `version: 1
workspace_dirs: [${join(dir, 'ws')}]
vault:
  backend: local-aes
  path: ${join(isolatedState, 'v.enc')}
  unlock: sealed
runner:
  uid_user: ${process.env.USER || 'angelia'}
transport:
  turn_origin_socket: ${join(dir, 'missing-origin.sock')}
`,
        { mode: 0o600 },
      );
      mkdirSync(join(dir, 'ws'), { mode: 0o755 });
      assert.throws(() => {
        execFileSync(
          process.execPath,
          [
            innerBrokerBin,
            '--policy', isoPolicy,
            '--state-dir', isolatedState,
            '--staging-dir', join(isolatedState, 'staging'),
            '--no-policy-root-check',
            '--no-socket-parent-check',
          ],
          { encoding: 'utf8', stdio: 'pipe', timeout: 8000 },
        );
      }, /stagingDir .* must not be inside 0700 stateDir/);

      // runPinnedAction fails closed when runner UID != currentUid without CAP_SETUID+CAP_SETGID+CAP_CHOWN+CAP_KILL+CAP_DAC_OVERRIDE
      const pinnedScript = join(dir, 'pinned.sh');
      const scriptBytes = Buffer.from('#!/bin/sh\necho OK\n', 'utf8');
      writeFileAtomicSafe(pinnedScript, scriptBytes, { mode: 0o700, forbidGit: false });
      const scriptHash = execFileSync('sha256sum', [pinnedScript], { encoding: 'utf8' }).trim().split(/\s+/)[0];
      const vPath = join(dir, 'runner-v.enc');
      const v = new LocalAesVault(vPath, { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 } });
      await v.create('pass-123');
      const extStaging = join(dir, 'ext-staging');
      mkdirSync(extStaging, { mode: 0o711 });

      await assert.rejects(
        () => runPinnedAction({
          actionName: 'pinned',
          action: { script: pinnedScript, sha256: scriptHash, secrets: [], inject: 'stdin', allow_args: [], timeout_seconds: 5, max_output_bytes: 4096 },
          vault: v,
          runnerConfig: { uid_user: 'runner-other' },
          stagingRoot: extStaging,
          enforceRootOwnership: false,
          enforceDistinctRunnerUid: true,
          lookupUserId: (flag) => (flag === '-u' ? currentUid + 500 : currentUid + 500),
          setuidCapable: false,
          chownCapable: false,
          killCapable: false,
          dacOverrideCapable: false,
        }),
        /requires root or CAP_SETUID/,
      );

      // Kernel EACCES verification when read permission is stripped (0000) unless root
      if (currentUid !== 0) {
        const lockedSecret = join(isolatedState, 'keyfile');
        writeFileSync(lockedSecret, 'secret-key-bytes\n', { mode: 0o000 });
        assert.throws(() => readFileSafe(lockedSecret), /EACCES|permission denied/i);
        chmodSync(lockedSecret, 0o600);
      }

      // Live Linux cgroup v2 check + real execution under current delegated cgroup (if available)
      const cg = resolveCgroupV2Root();
      if (cg) {
        const cgAction = await runPinnedAction({
          actionName: 'pinned',
          action: { script: pinnedScript, sha256: scriptHash, secrets: [], inject: 'stdin', allow_args: [], timeout_seconds: 5, max_output_bytes: 4096 },
          vault: v,
          runnerConfig: {},
          stagingRoot: extStaging,
          enforceRootOwnership: false,
          enforceDistinctRunnerUid: false,
          cgroupRootOverride: cg,
        });
        assert.equal(cgAction.exitCode, 0);
        assert.match(cgAction.stdout, /OK/);
      }
    }

    // Verify Unix connection check compiles & runs cleanly
    assert.equal(typeof createConnection, 'function');
    assert.equal(lstatSync(dir).isDirectory(), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('--daemon: the unit of the daemon has no program, table or PATH folder of the agents, for another home too', (t) => {
  if (process.getuid?.() === 0) { t.skip('runs unprivileged (--prefix is refused as root)'); return; }
  const dir = makeTempDir('secrets-t51-daemon-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const shims = join(dir, 'shims');
  makeFakeInstallerShims(shims, join(dir, 'cmds.log'), { selfUid: process.getuid?.() });
  // Only text is made here, so it runs on macOS too.
  for (const [name, sh] of [['uname', 'echo Linux'], ['getent', 'if [[ $1 == passwd && $2 == angelia ]]; then echo "angelia:x:1001:1001::/srv/agents:/bin/bash"; else exit 2; fi']]) {
    writeFileSync(join(shims, name), `#!/usr/bin/env bash\n${sh}\n`, { mode: 0o755 });
  }
  const root = join(dir, 'root');
  mkdirSync(join(root, 'usr', 'bin'), { recursive: true, mode: 0o755 });
  mkdirSync(join(root, 'etc', 'angelia'), { recursive: true, mode: 0o755 });
  const run = () => spawnSync('bash', [join(REPO_ROOT, 'deploy', 'install-broker.sh'), '--prefix', root, '--skip-systemd', '--allow-nonroot', '--node-bin', process.execPath, '--daemon-unit', 'angelia-demo.service', '--daemon'],
    { env: { ...process.env, PATH: `${shims}:${process.env.PATH}` }, encoding: 'utf8', timeout: 30_000 });
  const refused = (re) => {
    const r = run();
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, re);
    assert.match(r.stderr, /nothing was changed/);
    assert.equal(existsSync(join(root, 'opt')), false);
  };
  const program = join(root, 'usr', 'bin', 'angelia');
  const table = join(root, 'etc', 'angelia', 'routing.yaml');
  refused(/not found: \/usr\/bin\/angelia/);
  writeFileSync(program, '#!/bin/sh\n', { mode: 0o755 });
  refused(/not found: \/etc\/angelia\/routing\.yaml/);
  writeFileSync(table, 'profiles: {}\n');
  chmodSync(table, 0o660);
  refused(/can change it: .*routing\.yaml/);
  chmodSync(table, 0o640);
  chmodSync(join(root, 'etc', 'angelia'), 0o777);
  refused(/can change it: .*etc\/angelia$/m);
  chmodSync(join(root, 'etc', 'angelia'), 0o755);
  // npm makes a link: its folder and each folder on the way to the real file count.
  const lib = join(root, 'usr', 'lib', 'angelia');
  mkdirSync(lib, { recursive: true, mode: 0o755 });
  writeFileSync(join(lib, 'cli.js'), '', { mode: 0o755 });
  rmSync(program);
  symlinkSync('../lib/angelia/cli.js', program);
  chmodSync(lib, 0o775);
  refused(/can change it: .*usr\/lib\/angelia$/m);
  chmodSync(lib, 0o755);
  chmodSync(join(root, 'usr', 'bin'), 0o777);
  refused(/can change it: .*usr\/bin$/m);
  chmodSync(join(root, 'usr', 'bin'), 0o755);
  const drop = join(root, 'etc', 'systemd', 'system', 'angelia-demo.service.d');
  mkdirSync(drop, { recursive: true, mode: 0o755 });
  writeFileSync(join(drop, 'override.conf'), '[Service]\nMemoryMax=1G\nEnvironment=PATH=/home/x/bin\n');
  refused(/override\.conf sets Environment/);
  writeFileSync(join(drop, 'override.conf'), '[Service]\nUnsetEnvironment=TMUX_TMPDIR\n');
  refused(/override\.conf sets UnsetEnvironment/);
  writeFileSync(join(drop, 'override.conf'), '[Service]\nMemoryMax=1G\n');
  const ok = run();
  assert.equal(ok.status, 0, ok.stderr);
  const file = join(root, 'etc', 'systemd', 'system', 'angelia-demo.service');
  const unit = readFileSync(file, 'utf8');
  const all = (key) => unit.split('\n').filter((l) => l.startsWith(key));
  assert.deepEqual(all('ExecStart='), [`ExecStart=${process.execPath} /usr/bin/angelia daemon /etc/angelia/routing.yaml`]);
  assert.deepEqual(all('ExecStartPre='), ['ExecStartPre=/usr/bin/mkdir -p -m 700 /srv/agents/.angelia/tui']);
  assert.deepEqual(all('Environment=TMUX_TMPDIR'), ['Environment=TMUX_TMPDIR=/srv/agents/.angelia/tui']);
  assert.deepEqual([all('PrivateTmp'), all('ProtectKernelTunables')], [['PrivateTmp=yes'], ['ProtectKernelTunables=no']]);
  assert.match(all('InaccessiblePaths').join(), /^InaccessiblePaths=-\/run\/user -\/run\/screen .* -\/srv\/agents\/\.vnc$/);
  assert.deepEqual(all('Environment=PATH'), ['Environment=PATH=/usr/local/bin:/usr/bin:/bin']);
  assert.deepEqual(all('Environment=ANGELIA_CONFIG'), ['Environment=ANGELIA_CONFIG=/etc/angelia/routing.yaml']);
  assert.deepEqual(all('ReadWritePaths'), ['ReadWritePaths=/srv/agents /run/angelia-origin']);
  assert.deepEqual(all('Environment=HOME'), ['Environment=HOME=/srv/agents']);
  assert.doesNotMatch(unit.replace(/^#.*$/gm, ''), /\/home\/angelia/);
  const tool = readFileSync(join(root, 'usr', 'local', 'sbin', 'angelia-daemon'), 'utf8');
  assert.match(tool, /^ANGELIA_USER=angelia\nANGELIA_HOME=\/srv\/agents\nUNIT=angelia-demo\.service$/m);
  assert.equal(run().status, 0, 'again: it renews its own unit');
  writeFileSync(file, '[Service]\nExecStart=/bin/true\n');
  const own = run();
  assert.notEqual(own.status, 0);
  assert.match(own.stderr, /did not make/);
  assert.match(readFileSync(file, 'utf8'), /bin\/true/);
});

test('angelia-daemon: moves to the system service, and goes back by itself when that does not run', (t) => {
  const dir = makeTempDir('secrets-t51-switch-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const shims = join(dir, 'shims');
  const log = join(dir, 'log');
  mkdirSync(shims);
  mkdirSync(join(dir, 'home'));
  mkdirSync(join(dir, 'etc', 'angelia'), { recursive: true });
  mkdirSync(join(dir, 'etc', 'systemd', 'system'), { recursive: true });
  const shim = (name, sh) => writeFileSync(join(shims, name), `#!/bin/bash\n${sh}\n`, { mode: 0o755 });
  shim('id', '[[ "$*" == -u ]] && echo 0 || echo 1001');
  // The command after "env -i A=b ..." runs with the test's own PATH, so that the shims are found.
  shim('setsid', `echo "own session" >> ${log}; shift; exec "$@"`);
  shim('timeout', 'shift; exec "$@"');
  shim('runuser', `[[ $1 != --pty ]] || { echo "new terminal" >> ${log}; shift; }; shift 5; e=(); while [[ $1 == *=* ]]; do [[ $1 == PATH=* ]] || e+=("$1"); shift; done; echo "user: $*" >> ${log}; exec env "\${e[@]}" "$@"`);
  shim('systemctl', `echo "systemctl $*" >> ${log}
case "$*" in
  *list-unit-files*) cat ${dir}/units; [[ -s ${dir}/units ]];;
  "--user disable"*) [[ -z "\${NODISABLE:-}" ]];;
  "--user is-active"*) [[ -z "\${OLDBROKEN:-}" ]];;
  "restart "*) [[ -n "\${BROKEN:-}" ]] || touch ${dir}/on;;
  "disable --now "*) rm -f ${dir}/on;;
  is-active*) [[ -e ${dir}/on ]];;
  *MainPID*) echo 4242;;
  *NRestarts*) echo 0;;
esac`);
  shim('angelia', `echo "angelia $* config=$ANGELIA_CONFIG" >> ${log}; [[ "$*" != "accept --check" ]] || echo "\${PENDING:-nothing new to accept}"`);
  shim('tmux', `echo "tmux $* tmp=\${TMUX_TMPDIR:-none}" >> ${log}; exit 1`);
  mkdirSync(join(dir, 'home', '.angelia'));
  const daemonPid = join(dir, 'home', '.angelia', 'daemon.pid');
  writeFileSync(daemonPid, '4242\n');
  shim('journalctl', 'echo why-it-failed');
  const tool = join(dir, 'tool');
  writeFileSync(tool, readFileSync(join(REPO_ROOT, 'deploy', 'linux', 'angelia-daemon.sh'), 'utf8').replaceAll('/etc/', `${dir}/etc/`).replaceAll('/usr/local/bin:/usr/bin:/bin', `${shims}:/usr/bin:/bin`).replace('ANGELIA_HOME=/home/angelia', `ANGELIA_HOME=${dir}/home`).replace('"/run/user/$(id -u "$ANGELIA_USER")"', `"${dir}"`));
  const go = (arg, env = {}) => {
    writeFileSync(log, '');
    const r = spawnSync('/bin/bash', [tool, ...arg], { env: { PATH: `${shims}:/usr/bin:/bin`, ANGELIA_DAEMON_WAIT: '0', ...env }, encoding: 'utf8' });
    return { ...r, log: readFileSync(log, 'utf8') };
  };
  const kept = join(dir, 'etc', 'angelia', 'user-units');
  writeFileSync(join(dir, 'units'), 'angelia.service enabled enabled\nangelia-watchdog.timer enabled enabled\nangelia.job.a.b.timer enabled enabled\n');
  assert.match(go(['on']).stderr, /run install-broker\.sh --daemon first/);
  writeFileSync(join(dir, 'etc', 'systemd', 'system', 'angelia.service'), '');
  const early = go(['on'], { PENDING: '2 change(s) not accepted yet' });
  assert.equal(early.status, 1);
  assert.doesNotMatch(early.log, /disable/);

  const on = go(['on']);
  assert.equal(on.status, 0, on.stderr);
  assert.equal(readFileSync(kept, 'utf8'), 'angelia-watchdog.timer\nangelia.job.a.b.timer\nangelia.service\n');
  assert.match(on.log, /--user disable --now angelia\.service[^]*tmux -L angelia kill-server tmp=none[^]*systemctl enable angelia\.service\nsystemctl restart angelia\.service/);
  assert.match(on.log, new RegExp(`angelia jobs install config=${dir}/etc/angelia/routing\\.yaml`));
  writeFileSync(join(dir, 'units'), '');
  const again = go(['on'], { NODISABLE: '1' });
  assert.equal(again.status, 0, 'a second time, with no old unit left (systemctl then exits 1)');
  assert.match(again.log, /systemctl restart angelia\.service/);
  assert.match(readFileSync(kept, 'utf8'), /^angelia\.service$/m, 'the old units are still noted');

  const off = go(['off']);
  assert.equal(off.status, 0, off.stderr);
  assert.match(off.log, /^systemctl disable --now angelia\.service\n[^]*--user enable --now angelia\.service/);
  assert.match(off.log, new RegExp(`angelia jobs install config=${dir}/home/\\.angelia/workspace/routing\\.yaml`));
  assert.equal(existsSync(kept), false);
  assert.match(off.stdout, /until you accept the one in the home:\n  angelia-daemon run env ANGELIA_CONFIG=\S+\/workspace\/routing\.yaml angelia accept/);
  const offAgain = go(['off']);
  assert.equal(offAgain.status, 0, 'nothing is noted');
  assert.match(offAgain.stdout, /system service is off\. No old user units/);

  writeFileSync(join(dir, 'units'), 'angelia.service enabled enabled\n');
  const broken = go(['on'], { BROKEN: '1' });
  assert.equal(broken.status, 1);
  assert.match(broken.stderr, /why-it-failed[^]*going back[^]*old user service again/);
  assert.match(broken.log, /systemctl disable --now angelia\.service\n[^]*--user enable --now angelia\.service\n/);
  assert.equal(existsSync(kept), false);

  const stuck = go(['on'], { NODISABLE: '1' });
  assert.equal(stuck.status, 0, 'a disable that fails does not stop the move half way');
  const oldFails = go(['off'], { OLDBROKEN: '1' });
  assert.equal(oldFails.status, 1);
  assert.match(oldFails.stderr, /the old user service does not run/);
  assert.doesNotMatch(oldFails.stdout, /runs as the old/);
  assert.equal(existsSync(kept), true, 'off can be tried again');
  assert.equal(go(['off']).status, 0);
  writeFileSync(daemonPid, '77\n');
  const second = go(['on']);
  assert.equal(second.status, 1);
  assert.match(second.stderr, /its process: 4242, the daemon that holds daemon\.pid: 77\); going back/);
  const say = go(['run', 'printenv', 'TMUX_TMPDIR']);
  assert.equal(say.stdout, `${dir}/home/.angelia/tui\n`);
  assert.match(say.log, /^own session\nuser: /, 'without a terminal, no way to the one of root');
});
