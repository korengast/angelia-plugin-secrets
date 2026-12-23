import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RollingScrubber, scrubText } from '../src/broker/runners/scrub.mjs';
import {
  buildSetprivSpawnSpec,
  clearPoisonedRunnerUids,
  poisonRunnerUid,
  findLinuxPidsByUid,
  hasLinuxAmbientCaps,
  hasLinuxCapChown,
  hasLinuxCapDacOverride,
  hasLinuxCapKill,
  hasLinuxCapSetpcap,
  hasLinuxSetuidAmbientCaps,
  hasLinuxSetuidCaps,
  isCgroupUnpopulated,
  isRunnerUidPoisoned,
  parseLinuxCapAmb,
  parseLinuxCapEff,
  parseProcStatusUids,
  reapRunnerUidProcesses,
  reapStaleRunCgroups,
  resolveCgroupV2Root,
  resolveRunnerIdentity,
  resolveSetprivPath,
  runPinnedAction,
  teardownRunCgroup,
  validateActionArgs,
  wrapLaunchWithCgroup,
} from '../src/broker/runners/script-runner.mjs';
import {
  assertValidSecretRef,
  parseAndValidatePolicy,
  parseSecretRef,
  profileAllowsSecretRef,
} from '../src/broker/policy.mjs';
import { exportAngeliaEnv, exportEnvTarget, formatEnvLine } from '../src/broker/runners/env-export.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { sha256Hex } from './helpers/index.mjs';

const FAST_KDF = { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 };

function makeTempDir(prefix = 'secrets-t22-') {
  return mkdtempSync(join(tmpdir(), prefix));
}


test('RollingScrubber redacts multi-encoding, Basic auth, 76-col wrapped base64, and form-urlencoded + across 1-byte chunks', () => {
  const secret = 'TopSecret Value/123=';
  const longSecret = 'LongSecret-Value-Alpha-Beta-Gamma-Delta-Epsilon-Zeta-Eta-Theta-1234567890';
  const shortSecret = '12345';
  const b64 = Buffer.from(secret, 'utf8').toString('base64');
  const b64u = Buffer.from(secret, 'utf8').toString('base64url');
  const uri = encodeURIComponent(secret);
  const formPlus = encodeURIComponent(secret).replace(/%20/g, '+');
  const hex = Buffer.from(secret, 'utf8').toString('hex');
  const basicAuth = Buffer.from(`api:${secret}`, 'utf8').toString('base64');
  const wrappedB64 = Buffer.from(longSecret, 'utf8').toString('base64').replace(/(.{76})/g, '$1\n');

  const input = [
    `raw=${secret}`,
    `b64=${b64}`,
    `b64u=${b64u}`,
    `uri=${uri}`,
    `form=${formPlus}`,
    `hex=${hex}`,
    `Authorization: Basic ${basicAuth}`,
    `wrapped=${wrappedB64}`,
    `short=${shortSecret}`,
  ].join('\n');

  const scrubber = new RollingScrubber([secret, longSecret, shortSecret]);
  let out = '';
  for (let i = 0; i < input.length; i++) {
    out += scrubber.push(input[i]);
  }
  out += scrubber.end();

  assert.equal(out.includes(secret), false);
  assert.equal(out.includes(longSecret), false);
  assert.equal(out.includes(b64), false);
  assert.equal(out.includes(b64u), false);
  assert.equal(out.includes(uri), false);
  assert.equal(out.includes(formPlus), false);
  assert.equal(out.includes(hex), false);
  assert.equal(out.includes(basicAuth), false);
  assert.equal(out.includes(wrappedB64.slice(0, 40)), false);
  assert.equal(out.includes('Authorization: Basic [REDACTED]'), true);
  assert.equal(out.includes('short=12345'), true);
  assert.equal(scrubText(`JSON: ${JSON.stringify('line1\nsecret-token-xyz')}`, ['line1\nsecret-token-xyz']).includes('secret-token-xyz'), false);

  // : multi-line secrets (such as PEM private keys) also redact when individual lines are emitted.
  const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ\nSecretPemBodyLine987654\n-----END PRIVATE KEY-----';
  const reindented = '  SecretPemBodyLine987654  \n  MIIEvQIBADANBgkqhkiG9w0BAQ';
  const pemOut = scrubText(reindented, [pem]);
  assert.equal(pemOut.includes('SecretPemBodyLine987654'), false);
  assert.equal(pemOut.includes('MIIEvQIBADANBgkqhkiG9w0BAQ'), false);

  // : Narrow 4-column wrapped base64 streamed 1 byte at a time is still completely redacted.
  const narrowWrapped = Buffer.from(longSecret, 'utf8').toString('base64').replace(/(.{4})/g, '$1\n');
  const narrowScrubber = new RollingScrubber([longSecret]);
  let narrowOut = '';
  for (let i = 0; i < narrowWrapped.length; i++) {
    narrowOut += narrowScrubber.push(narrowWrapped[i]);
  }
  narrowOut += narrowScrubber.end();
  assert.equal(narrowOut.includes('[REDACTED]'), true);
  assert.equal(narrowOut.replace(/\[REDACTED\]|\s/g, ''), '');

  // : RollingScrubber preserves exact cut coordinate when earlier Authorization replacements grow output length.
  const m3Secret = 'SUPERSECRETVALUE1234';
  const m3Payload = `${'A'.repeat(100)}Authorization: Basic abc\n${m3Secret}${'B'.repeat(37)}`;
  const m3MultiHeader = `${'Authorization: Basic x\n'.repeat(10)}${'A'.repeat(20)}${m3Secret}${'B'.repeat(40)}`;
  for (const sample of [m3Payload, m3MultiHeader]) {
    const sSingle = new RollingScrubber([m3Secret]);
    const outSingle = sSingle.push(sample) + sSingle.end();
    assert.equal(outSingle.includes('SUPERSE'), false);
    assert.equal(outSingle.includes(m3Secret), false);
    assert.equal(outSingle.includes('[REDACTED]'), true);

    const sStream = new RollingScrubber([m3Secret]);
    let outStream = '';
    for (let i = 0; i < sample.length; i++) outStream += sStream.push(sample[i]);
    outStream += sStream.end();
    assert.equal(outStream.includes('SUPERSE'), false);
    assert.equal(outStream.includes(m3Secret), false);
    assert.equal(outStream.includes('[REDACTED]'), true);
  }
  const splitAuth = new RollingScrubber([]);
  const splitAuthOut =
    splitAuth.push('hello Authorization: Basic super') +
    splitAuth.push('secret\nnext') +
    splitAuth.end();
  assert.equal(splitAuthOut, 'hello Authorization: Basic [REDACTED]\nnext');

  const longWsAuth = new RollingScrubber([]);
  const longWsOut =
    longWsAuth.push(`hdr Authorization:${' '.repeat(100)}`) +
    longWsAuth.push('Bearer tok123456\nend') +
    longWsAuth.end();
  assert.equal(longWsOut.includes('tok123456'), false);
  assert.equal(longWsOut.includes('Bearer [REDACTED]\nend'), true);

  // Newline whitespace holdback consistency & carry-preserving auth-at-end handling.
  const nlWsAuth = new RollingScrubber([]);
  const nlWsOut =
    nlWsAuth.push(`hdr Authorization:${'\n'.repeat(80)}`) +
    nlWsAuth.push('Bearer tok987654\nend') +
    nlWsAuth.end();
  assert.equal(nlWsOut.includes('tok987654'), false);
  assert.equal(nlWsOut.includes('Bearer [REDACTED]\nend'), true);

  const authCarry = new RollingScrubber(['CarryPrefixSecret99']);
  const part1 = authCarry.push(`${'A'.repeat(100)}CarryPrefix Authorization: Bearer tok1`);
  assert.equal(part1.includes('CarryPrefix'), false);
  const fullAuthCarry = part1 + authCarry.push('23\nCarryPrefixSecret99') + authCarry.end();
  assert.equal(fullAuthCarry.includes('CarryPrefixSecret99'), false);
  assert.equal(fullAuthCarry.includes('tok123'), false);
  assert.equal(fullAuthCarry.includes('Authorization: Bearer [REDACTED]'), true);
});

test('script-runner enforces sha256, anchored allow_args, sanitized env, direct 3rd-UID drop, scrubber, and privileged reap', async () => {
  const dir = makeTempDir();
  const stagingRoot = join(dir, 'staging');
  try {
    const scriptsDir = join(dir, 'scripts');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });

    const fdScriptPath = join(scriptsDir, 'fd-action.sh');
    const fdScript = `#!${process.execPath}
const fs = require('node:fs');
const data = JSON.parse(fs.readFileSync(3, 'utf8'));
const val = data.CRM_KEY;
process.stdout.write('ENV_LEAK=' + String(process.env.SECRET_TEST_LEAK || 'none') + '\\n');
process.stdout.write('ARGS=' + process.argv.slice(2).join(',') + '\\n');
process.stdout.write('RAW=' + val + ' B64=' + Buffer.from(val).toString('base64') + '\\n');
process.stderr.write('ERR=' + encodeURIComponent(val) + '\\n');
`;
    writeFileSync(fdScriptPath, fdScript, { mode: 0o750 });
    const fdHash = sha256Hex(fdScript);

    const stdinScriptPath = join(scriptsDir, 'stdin-action.sh');
    const stdinScript = `#!${process.execPath}
const fs = require('node:fs');
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
process.stdout.write('OK:' + (data.CRM_KEY === 'SuperSecretValue999') + '\\n');
`;
    writeFileSync(stdinScriptPath, stdinScript, { mode: 0o750 });
    const stdinHash = sha256Hex(stdinScript);

    const slowScriptPath = join(scriptsDir, 'slow.sh');
    const slowScript = '#!/bin/sh\nsleep 10\n';
    writeFileSync(slowScriptPath, slowScript, { mode: 0o750 });
    const slowHash = sha256Hex(slowScript);

    // Script that spawns a detached background sleep holding stdout open and exits immediately.
    const leakFdScriptPath = join(scriptsDir, 'grandchild.sh');
    const leakFdScript = `#!${process.execPath}
const { spawn } = require('node:child_process');
spawn('sleep', ['30'], { stdio: ['ignore', process.stdout, process.stderr] });
process.stdout.write('PARENT_DONE\\n');
process.exit(0);
`;
    writeFileSync(leakFdScriptPath, leakFdScript, { mode: 0o750 });
    const leakFdHash = sha256Hex(leakFdScript);

    const secretsMap = new Map([['CRM_KEY', Buffer.from('SuperSecretValue999', 'utf8')]]);
    process.env.SECRET_TEST_LEAK = 'SHOULD_NOT_APPEAR';

    const fdRes = await runPinnedAction({
      actionName: 'fd-action',
      action: {
        script: fdScriptPath,
        sha256: fdHash,
        secrets: ['CRM_KEY'],
        inject: 'fd',
        allow_args: ['--dry-run', '--since=\\d{4}-\\d{2}-\\d{2}'], // Intentionally unanchored to verify auto-anchoring.
        timeout_seconds: 10,
        max_output_bytes: 65536,
      },
      args: ['--dry-run', '--since=2026-12-13'],
      secretsMap,
      stagingRoot,
      enforceRootOwnership: false,
    });
    delete process.env.SECRET_TEST_LEAK;

    assert.equal(fdRes.exitCode, 0);
    assert.equal(fdRes.stdout.includes('ENV_LEAK=none'), true);
    assert.equal(fdRes.stdout.includes('ARGS=--dry-run,--since=2026-12-13'), true);
    assert.equal(fdRes.stdout.includes('SuperSecretValue999'), false);
    assert.equal(fdRes.stdout.includes('[REDACTED]'), true);
    assert.equal(fdRes.stderr.includes('SuperSecretValue999'), false);
    assert.equal(fdRes.stderr.includes('[REDACTED]'), true);

    // unanchored pattern "--dry-run" does NOT allow prefix/suffix smuggling.
    await assert.rejects(
      () => runPinnedAction({
        actionName: 'fd-action',
        action: { script: fdScriptPath, sha256: fdHash, secrets: ['CRM_KEY'], inject: 'fd', allow_args: ['--dry-run'] },
        args: ['--dry-run-evil'],
        secretsMap,
        stagingRoot,
        enforceRootOwnership: false,
      }),
      /rejected by allow_args/,
    );

    const stdinRes = await runPinnedAction({
      actionName: 'stdin-action',
      action: {
        script: stdinScriptPath,
        sha256: stdinHash,
        secrets: ['CRM_KEY'],
        inject: 'stdin',
        allow_args: [],
        timeout_seconds: 10,
        max_output_bytes: 65536,
      },
      args: [],
      secretsMap,
      stagingRoot,
      enforceRootOwnership: false,
    });
    assert.equal(stdinRes.stdout.trim(), 'OK:true');

    // grandchild holding stdout finishes promptly instead of hanging for timeout_seconds.
    const started = Date.now();
    const gcRes = await runPinnedAction({
      actionName: 'grandchild',
      action: { script: leakFdScriptPath, sha256: leakFdHash, secrets: [], inject: 'fd', allow_args: [], timeout_seconds: 10 },
      secretsMap,
      stagingRoot,
      enforceRootOwnership: false,
    });
    assert.equal(gcRes.exitCode, 0);
    assert.equal(gcRes.stdout.includes('PARENT_DONE'), true);
    assert.ok(Date.now() - started < 3000);

    // Hash drift rejected.
    writeFileSync(fdScriptPath, fdScript + '\n// tampered\n', { mode: 0o750 });
    await assert.rejects(
      () => runPinnedAction({
        actionName: 'fd-action',
        action: { script: fdScriptPath, sha256: fdHash, secrets: ['CRM_KEY'], inject: 'fd', allow_args: [] },
        args: [],
        secretsMap,
        stagingRoot,
        enforceRootOwnership: false,
      }),
      /sha256 mismatch/,
    );

    // Symlink script rejected.
    const symScript = join(scriptsDir, 'sym.sh');
    symlinkSync(stdinScriptPath, symScript);
    await assert.rejects(
      () => runPinnedAction({
        actionName: 'sym',
        action: { script: symScript, sha256: stdinHash, secrets: [], inject: 'fd', allow_args: [] },
        args: [],
        secretsMap,
        stagingRoot,
        enforceRootOwnership: false,
      }),
    );

    // Linux capability parsers (including CapAmb), ReDoS timeout bound, and blocked-parent check for direct UID drop.
    assert.equal(parseLinuxCapEff('CapEff:\t00000000000000c0\n'), 0xc0n);
    assert.equal(parseLinuxCapAmb('CapAmb:\t00000000000000c0\n'), 0xc0n);
    assert.equal(hasLinuxSetuidCaps('CapEff:\t00000000000000c0\n'), true);
    assert.equal(hasLinuxSetuidCaps('CapEff:\t0000000000000080\n'), false);
    assert.equal(hasLinuxSetuidAmbientCaps('CapEff:\t00000000000000c0\nCapAmb:\t0000000000000000\n'), false);
    assert.equal(hasLinuxSetuidAmbientCaps('CapEff:\t00000000000000c0\nCapAmb:\t00000000000000c0\n'), true);
    assert.equal(hasLinuxCapChown('CapEff:\t00000000000000e3\n'), true);
    assert.equal(hasLinuxCapDacOverride('CapEff:\t00000000000000e3\n'), true);
    assert.equal(hasLinuxCapKill('CapEff:\t00000000000000e3\n'), true);
    assert.equal(hasLinuxCapSetpcap('CapEff:\t0000000000000100\n'), true);
    assert.equal(hasLinuxCapSetpcap('CapEff:\t00000000000000c0\n'), false);
    assert.equal(hasLinuxAmbientCaps('CapAmb:\t00000000000000c0\n'), true);
    assert.equal(hasLinuxAmbientCaps('CapAmb:\t0000000000000000\n'), false);
    assert.throws(
      () => buildSetprivSpawnSpec({ platform: 'linux', dropUid: true, uid: 65534, gid: 65534, setprivPath: null }),
      /setpriv is required/,
    );
    const privDrop = buildSetprivSpawnSpec({
      platform: 'linux',
      dropUid: true,
      uid: 65534,
      gid: 65534,
      setprivPath: '/usr/bin/setpriv',
      hasSetpcap: true,
    });
    assert.equal(privDrop.cmd, '/usr/bin/setpriv');
    assert.equal(privDrop.spawnArgs.includes('--bounding-set'), true);
    assert.equal(privDrop.spawnArgs.includes('--ambient-caps'), true);
    assert.equal(privDrop.spawnArgs.includes('--no-new-privs'), true);
    const privNoDrop = buildSetprivSpawnSpec({
      platform: 'linux',
      dropUid: false,
      setprivPath: '/usr/bin/setpriv',
      hasSetpcap: false,
    });
    assert.equal(privNoDrop.spawnArgs.includes('--bounding-set'), false);
    assert.equal(privNoDrop.spawnArgs.includes('--no-new-privs'), true);

    assert.throws(
      () => validateActionArgs(['a'.repeat(35) + 'c'], ['(a+)+b']),
      /timed out/,
    );

    // : Privileged parent-side runner-UID reaping (Linux /proc & macOS ps/pkill), verification, and poisoning.
    assert.throws(() => resolveRunnerIdentity({ uid: 65534 }), /runner\.gid is required/);
    assert.deepEqual(parseProcStatusUids('Uid:\t65534\t65534\t65534\t65534\n'), [65534, 65534, 65534, 65534]);
    await assert.rejects(() => reapRunnerUidProcesses({ uid: 0, currentUid: 1000 }), /refusing to reap/);
    await assert.rejects(() => reapRunnerUidProcesses({ uid: 1000, currentUid: 1000 }), /refusing to reap/);

    const fakeProc = join(dir, 'fake-proc');
    mkdirSync(join(fakeProc, '1'), { recursive: true });
    writeFileSync(join(fakeProc, '1', 'status'), 'State:\tS (sleeping)\nUid:\t65534\t65534\t65534\t65534\n');
    mkdirSync(join(fakeProc, '42001'), { recursive: true });
    writeFileSync(join(fakeProc, '42001', 'status'), 'State:\tS (sleeping)\nUid:\t0\t65534\t0\t0\n');
    mkdirSync(join(fakeProc, '42002'), { recursive: true });
    writeFileSync(join(fakeProc, '42002', 'status'), 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n');
    assert.deepEqual(findLinuxPidsByUid(65534, { procDir: fakeProc, selfPid: 99999 }), [42001]);

    // N1: Zombie thread-group leader with a live thread in task/<tid>/status is detected, while all-zombie tasks are skipped.
    mkdirSync(join(fakeProc, '42004', 'task', '42004'), { recursive: true });
    mkdirSync(join(fakeProc, '42004', 'task', '42005'), { recursive: true });
    writeFileSync(join(fakeProc, '42004', 'status'), 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n');
    writeFileSync(join(fakeProc, '42004', 'task', '42004', 'status'), 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n');
    writeFileSync(join(fakeProc, '42004', 'task', '42005', 'status'), 'State:\tR (running)\nUid:\t65534\t65534\t65534\t65534\n');
    mkdirSync(join(fakeProc, '42006', 'task', '42006'), { recursive: true });
    writeFileSync(join(fakeProc, '42006', 'status'), 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n');
    writeFileSync(join(fakeProc, '42006', 'task', '42006', 'status'), 'State:\tZ (zombie)\nUid:\t65534\t65534\t65534\t65534\n');
    assert.deepEqual(
      findLinuxPidsByUid(65534, { procDir: fakeProc, selfPid: 99999 }).sort((a, b) => a - b),
      [42001, 42004],
    );

    const seenSignals = [];
    const reapOk = await reapRunnerUidProcesses({
      uid: 65534,
      currentUid: 0,
      platform: 'linux',
      procDir: fakeProc,
      selfPid: 99999,
      retryDelayMs: 0,
      killFn: (pid, sig) => {
        seenSignals.push([pid, sig]);
        if (sig === 'SIGKILL') rmSync(join(fakeProc, String(pid)), { recursive: true, force: true });
      },
    });
    assert.equal(reapOk.ok, true);
    assert.equal(reapOk.killedCount, 2);
    assert.deepEqual(
      seenSignals.sort((a, b) => a[0] - b[0]),
      [[42001, 'SIGSTOP'], [42001, 'SIGKILL'], [42004, 'SIGSTOP'], [42004, 'SIGKILL']],
    );

    mkdirSync(join(fakeProc, '42003'), { recursive: true });
    writeFileSync(join(fakeProc, '42003', 'status'), 'State:\tR (running)\nUid:\t65534\t65534\t65534\t65534\n');
    const reapFail = await reapRunnerUidProcesses({
      uid: 65534,
      currentUid: 0,
      platform: 'linux',
      procDir: fakeProc,
      selfPid: 99999,
      maxAttempts: 2,
      retryDelayMs: 0,
      killFn: () => {},
    });
    assert.equal(reapFail.ok, false);
    assert.deepEqual(reapFail.remainingPids, [42003]);

    const macReap = await reapRunnerUidProcesses({ uid: 65534, currentUid: 0, platform: 'darwin', retryDelayMs: 0, killFn: () => {} });
    assert.equal(macReap.ok, false);
    assert.match(macReap.error, /unsupported platform/);

    // N2: Linux cgroup v2 unit checks + missing cgroup fail-closed + live cgroup v2 setsid kill proof.
    assert.equal(isCgroupUnpopulated('populated 0\nfrozen 0\n'), true);
    assert.equal(isCgroupUnpopulated('populated 1\nfrozen 0\n'), false);
    const cgSpec = wrapLaunchWithCgroup(
      { cmd: '/usr/bin/setpriv', spawnArgs: ['--no-new-privs', '--', '../script'], useSpawnUidGid: false },
      '/sys/fs/cgroup/demo/run-abcd',
      { python3Path: '/usr/bin/python3' },
    );
    assert.equal(cgSpec.cmd, '/usr/bin/python3');
    assert.equal(cgSpec.spawnArgs[3], '/sys/fs/cgroup/demo/run-abcd/cgroup.procs');

    const fakeCg = join(dir, 'fake-cgroup', 'run-' + 'a'.repeat(32));
    mkdirSync(fakeCg, { recursive: true });
    writeFileSync(join(fakeCg, 'cgroup.freeze'), '0\n');
    writeFileSync(join(fakeCg, 'cgroup.kill'), '');
    writeFileSync(join(fakeCg, 'cgroup.events'), 'populated 0\nfrozen 0\n');
    writeFileSync(join(fakeCg, 'cgroup.procs'), '');
    const tdOk = await teardownRunCgroup(fakeCg, {
      retryDelayMs: 0,
      removeDirFn: (p) => rmSync(p, { recursive: true }),
    });
    assert.equal(tdOk.ok, true);

    const fakePopCg = join(dir, 'fake-cgroup', 'run-' + 'b'.repeat(32));
    mkdirSync(fakePopCg, { recursive: true });
    writeFileSync(join(fakePopCg, 'cgroup.kill'), '');
    writeFileSync(join(fakePopCg, 'cgroup.events'), 'populated 1\n');
    writeFileSync(join(fakePopCg, 'cgroup.procs'), '99999\n');
    const tdFail = await teardownRunCgroup(fakePopCg, { maxAttempts: 2, retryDelayMs: 0 });
    assert.equal(tdFail.ok, false);
    const staleFail = await reapStaleRunCgroups(join(dir, 'fake-cgroup'), teardownRunCgroup);
    assert.equal(staleFail.ok, false);

    // Pick a base directory whose ancestors are world-traversable across Linux (/tmp) and macOS (/private/tmp).
    const ancestorsTraversable = (p) => {
      let cur = p;
      while (true) {
        try {
          if ((statSync(cur).mode & 0o001) === 0) return false;
        } catch {
          return false;
        }
        const parent = join(cur, '..');
        if (parent === cur) break;
        cur = parent;
      }
      return true;
    };
    const crossUidBase = ancestorsTraversable('/tmp') ? '/tmp' : (ancestorsTraversable(tmpdir()) ? tmpdir() : null);
    if (crossUidBase) {
      const openRoot = mkdtempSync(join(crossUidBase, 'secrets-t22-open-'));
      chmodSync(openRoot, 0o711);
      const openParent = join(openRoot, 'open-staging');
      mkdirSync(openParent, { mode: 0o711 });
      const reapAlerts = [];
      try {
        // Missing cgroup on Linux fails closed when allowNoCgroup is false.
        await assert.rejects(
          () => runPinnedAction({
            actionName: 'stdin-action',
            action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
            runnerConfig: { uid_user: 'nobody', uid: 65534, gid: 65534 },
            secretsMap,
            stagingRoot: openParent,
            enforceRootOwnership: false,
            setuidCapable: true,
            chownCapable: true,
            killCapable: true,
            dacOverrideCapable: true,
            cgroupRootOverride: null,
            allowNoCgroup: false,
            platformOverride: 'linux',
          }),
          /requires a writable cgroup v2 directory/,
        );

        await assert.rejects(
          () => runPinnedAction({
            actionName: 'stdin-action',
            action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
            runnerConfig: { uid_user: 'nobody', uid: 65534, gid: 65534 },
            secretsMap,
            stagingRoot: openParent,
            enforceRootOwnership: false,
            setuidCapable: true,
            chownCapable: true,
            killCapable: true,
            dacOverrideCapable: true,
            platformOverride: 'linux',
            cgroupRootOverride: null,
            allowNoCgroup: true,
            reapRunnerUid: async () => ({ ok: false, error: 'survivor pid 42003' }),
            onSecurityAlert: (a) => reapAlerts.push(a),
          }),
          /runner uid poisoned/,
        );
        assert.equal(isRunnerUidPoisoned(65534), true);
        assert.equal(reapAlerts.length, 1);
        // macOS (Mode A only): a separate runner user is refused before any reap or poisoning.
        clearPoisonedRunnerUids();
        let darwinReaps = 0;
        await assert.rejects(
          () => runPinnedAction({
            actionName: 'stdin-action',
            action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
            runnerConfig: { uid_user: 'nobody', uid: 65534, gid: 65534 },
            secretsMap,
            stagingRoot: openParent,
            enforceRootOwnership: false,
            setuidCapable: true,
            chownCapable: true,
            killCapable: true,
            dacOverrideCapable: true,
            platformOverride: 'darwin',
            reapRunnerUid: async () => { darwinReaps += 1; return { ok: true }; },
          }),
          /separate runner user is Linux only; macOS runs Mode A/,
        );
        assert.equal(darwinReaps, 0);
        assert.equal(isRunnerUidPoisoned(65534), false);
        poisonRunnerUid(65534);
        await assert.rejects(
          () => runPinnedAction({
            actionName: 'stdin-action',
            action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
            runnerConfig: { uid_user: 'nobody', uid: 65534, gid: 65534 },
            secretsMap,
            stagingRoot: openParent,
            enforceRootOwnership: false,
            setuidCapable: true,
            chownCapable: true,
            killCapable: true,
            dacOverrideCapable: true,
            platformOverride: 'linux',
            cgroupRootOverride: null,
            allowNoCgroup: true,
          }),
          /is poisoned/,
        );
      } finally {
        clearPoisonedRunnerUids();
        rmSync(openRoot, { recursive: true, force: true });
      }
    }

    // LIVE kernel Linux cgroup v2 proof (runs on any Linux host with delegated writable cgroup.kill):
    // spawns a detached setsid() escapee that exits immediately; cgroup teardown must kill it atomically!
    const liveCgRoot = process.platform === 'linux' ? resolveCgroupV2Root() : null;
    if (liveCgRoot) {
      const setsidScriptPath = join(scriptsDir, 'setsid-escape.sh');
      const setsidScript = `#!${process.execPath}
const { spawn } = require('node:child_process');
const child = spawn('sleep', ['30'], { detached: true, stdio: 'ignore' });
child.unref();
process.stdout.write('ESCAPEE_PID=' + child.pid + '\\n');
process.exit(0);
`;
      writeFileSync(setsidScriptPath, setsidScript, { mode: 0o750 });
      const setsidRes = await runPinnedAction({
        actionName: 'setsid-escape',
        action: { script: setsidScriptPath, sha256: sha256Hex(setsidScript), secrets: [], inject: 'fd', allow_args: [] },
        secretsMap,
        stagingRoot,
        enforceRootOwnership: false,
      });
      assert.equal(setsidRes.exitCode, 0);
      const escapeePid = Number.parseInt(/ESCAPEE_PID=(\d+)/.exec(setsidRes.stdout)?.[1] ?? '', 10);
      assert.equal(Number.isInteger(escapeePid) && escapeePid > 1, true);
      assert.throws(() => process.kill(escapeePid, 0), /ESRCH/);
    }

    const blockedParent = join(dir, 'blocked-state');
    mkdirSync(blockedParent, { mode: 0o700 });
    await assert.rejects(
      () => runPinnedAction({
        actionName: 'stdin-action',
        action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
        runnerConfig: { uid_user: 'nobody', uid: 65534, gid: 65534 },
        secretsMap,
        stagingRoot: join(blockedParent, 'staging'),
        enforceRootOwnership: false,
        setuidCapable: true,
        chownCapable: true,
        killCapable: true,
        dacOverrideCapable: true,
            platformOverride: 'linux',
        cgroupRootOverride: null,
        allowNoCgroup: true,
      }),
      /not traversable by runner uid 65534/,
    );

    const cmdlineInspectScript = join(scriptsDir, 'inspect-self.sh');
    const cmdlineBody = `#!${process.execPath}
const fs = require('node:fs');
const homeMode = fs.statSync(process.env.HOME).mode & 0o777;
const parentMode = fs.statSync(require('node:path').dirname(process.env.HOME)).mode & 0o777;
let capLine = '';
if (process.platform === 'linux') {
  const st = fs.readFileSync('/proc/self/status', 'utf8');
  const getField = (name) => (new RegExp('^' + name + ':\\\\s*(\\\\S+)', 'm').exec(st) || [])[1] || '';
  capLine = ' CAPINH=' + getField('CapInh') + ' CAPEFF=' + getField('CapEff') + ' CAPAMB=' + getField('CapAmb') + ' NONEWPRIVS=' + getField('NoNewPrivs');
}
process.stdout.write('HOME_MODE=' + homeMode.toString(8) + ' PARENT_MODE=' + parentMode.toString(8) + capLine + '\\n');
`;
    const cmdlineHash = sha256Hex(cmdlineBody);
    writeFileSync(cmdlineInspectScript, cmdlineBody, { mode: 0o750 });

    // direct runPinnedAction on Linux strips capabilities and sets NoNewPrivs=1 via setpriv.
    const directCapRes = await runPinnedAction({
      actionName: 'inspect-caps',
      action: { script: cmdlineInspectScript, sha256: cmdlineHash, secrets: [], inject: 'fd', allow_args: [] },
      secretsMap,
      stagingRoot,
      enforceRootOwnership: false,
    });
    assert.equal(directCapRes.exitCode, 0);
    assert.equal(directCapRes.stdout.includes('HOME_MODE=700 PARENT_MODE=700'), true);
    if (process.platform === 'linux' && resolveSetprivPath()) {
      assert.equal(
        directCapRes.stdout.includes('CAPINH=0000000000000000 CAPEFF=0000000000000000 CAPAMB=0000000000000000 NONEWPRIVS=1'),
        true,
      );
    }

    // Forbidden runner UID matching angelia_user & dangerous inject:env var rejected.
    await assert.rejects(
      () => runPinnedAction({
        actionName: 'stdin-action',
        action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
        runnerConfig: { uid: 65534, gid: 65534 },
        forbiddenRunnerUids: [65534],
        secretsMap,
        stagingRoot,
        enforceRootOwnership: false,
      }),
      /must never match angelia_user uid/,
    );
    await assert.rejects(
      () => runPinnedAction({
        actionName: 'bad-env',
        action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['LD_PRELOAD'], inject: 'env', allow_args: [] },
        secretsMap: new Map([['LD_PRELOAD', Buffer.from('/tmp/bad.so')]]),
        stagingRoot,
        enforceRootOwnership: false,
      }),
      /forbidden under inject: env/,
    );

    // Non-root without CAP_SETUID fails closed when runner UID differs.
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      await assert.rejects(
        () => runPinnedAction({
          actionName: 'stdin-action',
          action: { script: stdinScriptPath, sha256: stdinHash, secrets: ['CRM_KEY'], inject: 'stdin', allow_args: [] },
          runnerConfig: { uid: 65534, gid: 65534 },
          secretsMap,
          stagingRoot,
          enforceRootOwnership: false,
          setuidCapable: false,
        }),
        /cannot switch to runner uid 65534/,
      );
    }

    // Timeout kills process group cleanly.
    const timeoutRes = await runPinnedAction({
      actionName: 'slow',
      action: { script: slowScriptPath, sha256: slowHash, secrets: [], inject: 'fd', allow_args: [], timeout_seconds: 0.2 },
      secretsMap,
      stagingRoot,
      enforceRootOwnership: false,
    });
    assert.equal(timeoutRes.timedOut, true);
  } finally {
    delete process.env.SECRET_TEST_LEAK;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('env-export enforces group gid, non-workspace guard, target UID ownership, and omits plaintext sha256', async () => {
  const dir = makeTempDir();
  try {
    assert.equal(formatEnvLine('MY_KEY', 'a"b$c`d\ne'), 'MY_KEY="a\\"b\\$c\\`d\\ne"');
    assert.throws(() => formatEnvLine('BAD-KEY', 'x'), /invalid POSIX env key/);

    const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: FAST_KDF });
    await vault.create('pw-123456');
    await vault.set('CRM_KEY', 'crm-secret-abc');
    await vault.set('OTHER_KEY', 'other-val-xyz');

    const wsDir = join(dir, 'workspace');
    mkdirSync(wsDir, { recursive: true });

    const envOut = join(dir, 'worker.env');
    const currentGid = typeof process.getgid === 'function' ? process.getgid() : 1000;
    const currentUid = typeof process.getuid === 'function' ? process.getuid() : 1000;
    const policy = {
      angelia_user: 'angelia',
      transport: { agent_group: 'angelia' },
      env_targets: {
        worker: { path: envOut, keys: ['CRM_KEY'], mode: 0o640, group: 'svcgrp' },
        badgrp: { path: join(dir, 'bad.env'), keys: ['CRM_KEY'], mode: 0o640, group: 'angelia' },
      },
    };

    // Requires workspaceDirs when requireWorkspaceDirs=true.
    assert.throws(
      () => exportEnvTarget({ policy, vault, targetName: 'worker', requireWorkspaceDirs: true, lookupGroupGid: () => currentGid }),
      /workspaceDirs must be configured/,
    );

    // Refuses forbidden agent group.
    assert.throws(
      () => exportEnvTarget({ policy, vault, targetName: 'badgrp', workspaceDirs: [wsDir] }),
      /forbidden/,
    );
    assert.throws(
      () => exportEnvTarget({
        policy,
        vault,
        targetName: 'worker',
        workspaceDirs: [wsDir],
        lookupGroupGid: () => currentGid,
        lookupUserGids: () => new Set([currentGid]),
      }),
      /shared with angelia_user/,
    );

    const res = exportEnvTarget({
      policy,
      vault,
      targetName: 'worker',
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      lookupGroupGid: () => currentGid,
      lookupUserGids: () => new Set([currentGid + 12345]),
    });
    assert.equal(res.keysCount, 1);
    assert.equal(res.sha256, undefined); //  no plaintext hash oracle.
    assert.equal(res.gid, currentGid);
    assert.equal(statSync(envOut).mode & 0o777, 0o640);
    assert.equal(readFileSync(envOut, 'utf8').includes('CRM_KEY="crm-secret-abc"'), true);

    // Fails closed if chown to configured group fails.
    if (currentUid !== 0) {
      assert.throws(
        () => exportEnvTarget({
          policy,
          vault,
          targetName: 'worker',
          workspaceDirs: [wsDir],
          lookupGroupGid: () => 0,
        }),
        /non-root gid/,
      );
    }

    // export-angelia-env refuses unprivileged cross-UID chown instead of writing broker-owned file with false warning.
    const angeliaEnv = join(dir, 'angelia.env');
    writeFileSync(angeliaEnv, '# keep comment\nEXISTING_VAR="keep"\nCRM_KEY="old"\n', { mode: 0o600 });
    if (currentUid !== 0) {
      assert.throws(
        () => exportAngeliaEnv({
          vault,
          destPath: angeliaEnv,
          keys: ['CRM_KEY'],
          workspaceDirs: [wsDir],
          targetUser: 'angelia',
          targetUid: currentUid + 1,
          targetGid: currentGid,
        }),
      );
      assert.equal(readFileSync(angeliaEnv, 'utf8').includes('CRM_KEY="old"'), true);
    }

    const downgraded = exportAngeliaEnv({
      vault,
      destPath: angeliaEnv,
      keys: ['CRM_KEY', 'OTHER_KEY'],
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      targetUser: 'angelia',
      targetUid: currentUid,
      targetGid: currentGid,
    });
    assert.equal(downgraded.warning.includes('SECURITY DOWNGRADE'), true);
    assert.equal(downgraded.warning.includes('/restart'), true);
    const body = readFileSync(angeliaEnv, 'utf8');
    assert.equal(body.includes('# keep comment'), true);
    assert.equal(body.includes('EXISTING_VAR="keep"'), true);
    assert.equal(body.includes('CRM_KEY="crm-secret-abc"'), true);
    assert.equal(body.includes('OTHER_KEY="other-val-xyz"'), true);
    chmodSync(angeliaEnv, 0o600);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('single-VM validateActionArgs scale/ReDoS and hidepid=2 fail-closed cleanup', async () => {
  const dir = makeTempDir('secrets-t22-lows-');
  try {
    // Single-VM regex validation handles max 64 args x 32 patterns quickly and still catches invalid/ReDoS patterns.
    const patterns = Array.from({ length: 32 }, (_, idx) => `^--flag-${idx}=\\d+$`);
    const args = Array.from({ length: 64 }, (_, idx) => `--flag-${idx % 32}=${idx}`);
    const t0 = Date.now();
    const okArgs = validateActionArgs(args, patterns);
    assert.equal(okArgs.length, 64);
    assert.equal(Date.now() - t0 < 1500, true);
    assert.throws(
      () => validateActionArgs([...args.slice(0, 63), '--flag-0=bad'], patterns),
      /rejected by allow_args/,
    );
    assert.throws(
      () => validateActionArgs(['a'.repeat(35) + 'c'], ['(a+)+b']),
      /timed out/,
    );

    // Non-root Linux reaping fails closed when /proc/1/status is hidden (hidepid=2) so PID misses cannot leak survivors.
    const hiddenProc = join(dir, 'hidden-proc');
    mkdirSync(join(hiddenProc, '42001'), { recursive: true });
    writeFileSync(join(hiddenProc, '42001', 'status'), 'State:\tS (sleeping)\nUid:\t65534\t65534\t65534\t65534\n');
    assert.throws(
      () => findLinuxPidsByUid(65534, { procDir: hiddenProc, selfPid: 99999, currentUid: 1000 }),
      /hidepid/,
    );
    const hidepidReap = await reapRunnerUidProcesses({
      uid: 65534,
      currentUid: 1000,
      platform: 'linux',
      procDir: hiddenProc,
      selfPid: 99999,
      retryDelayMs: 0,
      killFn: () => {},
    });
    assert.equal(hidepidReap.ok, false);
    assert.match(hidepidReap.error, /hidepid/);

    // /proc/self/mountinfo hidepid!=0 detection & PID-1 UID fallback
    const hidepidMountProc = join(dir, 'mountinfo-hidepid2');
    mkdirSync(join(hidepidMountProc, '1'), { recursive: true });
    writeFileSync(join(hidepidMountProc, '1', 'status'), 'State:\tS (sleeping)\nUid:\t0\t0\t0\t0\n');
    const mountHide2 = join(dir, 'mountinfo-hide2');
    writeFileSync(mountHide2, '24 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=2\n');
    assert.throws(
      () => findLinuxPidsByUid(65534, { procDir: hidepidMountProc, mountinfoPath: mountHide2, selfPid: 99999, currentUid: 1000 }),
      /hidepid=2/,
    );

    const sharedUidProc = join(dir, 'shared-pid1-proc');
    mkdirSync(join(sharedUidProc, '1'), { recursive: true });
    writeFileSync(join(sharedUidProc, '1', 'status'), 'State:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\n');
    // Missing mountinfo when PID 1 shares caller UID fails closed.
    assert.throws(
      () => findLinuxPidsByUid(65534, { procDir: sharedUidProc, mountinfoPath: join(dir, 'does-not-exist'), selfPid: 99999, currentUid: 1000 }),
      /PID 1 shares caller UID/,
    );
    // Real Linux kernels omit hidepid=0 from /proc/self/mountinfo when hidepid is disabled.
    const mountNoOpt = join(dir, 'mountinfo-no-opt');
    writeFileSync(mountNoOpt, '24 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n');
    assert.deepEqual(
      findLinuxPidsByUid(65534, { procDir: sharedUidProc, mountinfoPath: mountNoOpt, selfPid: 99999, currentUid: 1000 }),
      [],
    );
    const mountHide0 = join(dir, 'mountinfo-hide0');
    writeFileSync(mountHide0, '24 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw,hidepid=0\n');
    assert.deepEqual(
      findLinuxPidsByUid(65534, { procDir: sharedUidProc, mountinfoPath: mountHide0, selfPid: 99999, currentUid: 1000 }),
      [],
    );

    // NAME#field policy, LocalAesVault field extraction, inject=env rejection, and runner scrubbing
    assert.deepEqual(parseSecretRef('API_KEY'), { ref: 'API_KEY', entryName: 'API_KEY', fieldName: null });
    assert.deepEqual(parseSecretRef('LOGIN#UserName'), { ref: 'LOGIN#UserName', entryName: 'LOGIN', fieldName: 'UserName' });
    assert.equal(assertValidSecretRef('LOGIN#TimeOtp-Secret-Base32'), 'LOGIN#TimeOtp-Secret-Base32');
    assert.throws(() => parseSecretRef('LOGIN#bad field'), /invalid field selector/);
    assert.throws(() => parseSecretRef('LOGIN#a#b'), /invalid/);

    assert.equal(profileAllowsSecretRef(['LOGIN'], 'LOGIN#Password'), true);
    assert.equal(profileAllowsSecretRef(['LOGIN'], 'LOGIN#UserName'), false);
    assert.equal(profileAllowsSecretRef(['LOGIN'], 'LOGIN#otp'), false);
    assert.equal(profileAllowsSecretRef(['LOGIN#UserName'], 'LOGIN#UserName'), true);
    assert.equal(profileAllowsSecretRef(['LOGIN#UserName'], 'LOGIN'), false);
    assert.equal(profileAllowsSecretRef(['LOGIN#UserName'], 'LOGIN#Password'), false);

    const aesDir = join(dir, 'aes-fields');
    mkdirSync(aesDir, { recursive: true, mode: 0o700 });
    const aesVault = new LocalAesVault(join(aesDir, 'v.enc'), { kdf: FAST_KDF, forbidGit: false });
    await aesVault.create('aes-pw');
    await aesVault.set('SVC_ITEM', 'svc-secret-pw-1', { notes: 'service-note-token-xyz' });
    const entryInfo = aesVault.getEntryInfo('SVC_ITEM');
    assert.deepEqual(entryInfo.allFieldNames, ['Password', 'Notes']);
    assert.equal(aesVault.getSecretFieldBuffer('SVC_ITEM', 'Password').toString('utf8'), 'svc-secret-pw-1');
    assert.equal(aesVault.getSecretFieldBuffer('SVC_ITEM', 'Notes').toString('utf8'), 'service-note-token-xyz');
    assert.throws(() => aesVault.getSecretFieldBuffer('SVC_ITEM', 'otp'), /not found/);

    const notesScript = join(aesDir, 'notes.mjs');
    const notesBody = `#!${process.execPath}\nimport { readFileSync } from 'node:fs';\nconst d = JSON.parse(readFileSync(3, 'utf8'));\nprocess.stdout.write('NOTE=' + d['SVC_ITEM#Notes'] + '\\n');\n`;
    writeFileSync(notesScript, notesBody, { mode: 0o750 });
    const notesSha = sha256Hex(notesBody);
    assert.throws(
      () =>
        parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${join(aesDir, 'v.enc')}
  unlock: sealed
actions:
  bad-env:
    script: ${notesScript}
    sha256: ${notesSha}
    secrets:
      - SVC_ITEM#Notes
    inject: env
    approval:
      - auto
`),
      /requires inject: "stdin" or "fd"/,
    );
    const notesRun = await runPinnedAction({
      actionName: 'notes-fd',
      action: {
        script: notesScript,
        sha256: notesSha,
        secrets: ['SVC_ITEM#Notes'],
        inject: 'fd',
        allow_args: [],
        approval: ['auto'],
        timeout_seconds: 10,
        max_output_bytes: 16384,
      },
      vault: aesVault,
      stagingRoot: join(aesDir, 'staging'),
      runnerUid: typeof process.getuid === 'function' ? process.getuid() : 0,
      runnerGid: typeof process.getgid === 'function' ? process.getgid() : 0,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      enforceRootOwnership: false,
    });
    assert.equal(notesRun.exitCode, 0);
    assert.equal(notesRun.stdout.includes('service-note-token-xyz'), false);
    assert.equal(notesRun.stdout.includes('[REDACTED]'), true);

    // local-aes rejects #field selectors other than Password and Notes in action secrets & profile allow_secrets.
    for (const badYaml of [
      `
version: 1
vault:
  backend: local-aes
  path: ${join(aesDir, 'v.enc')}
  unlock: sealed
actions:
  bad-otp:
    script: ${notesScript}
    sha256: ${notesSha}
    secrets:
      - SVC_ITEM#otp
    inject: fd
    approval:
      - auto
`,
      `
version: 1
vault:
  backend: local-aes
  path: ${join(aesDir, 'v.enc')}
  unlock: sealed
actions:
  notes-fd:
    script: ${notesScript}
    sha256: ${notesSha}
    secrets:
      - SVC_ITEM#Notes
    inject: fd
    approval:
      - auto
profiles:
  ops:
    allow_secrets:
      - SVC_ITEM#otp
    allow_actions:
      - notes-fd
    chats:
      - whatsapp:chat1
`,
    ]) {
      assert.throws(() => parseAndValidatePolicy(badYaml), /not supported by local-aes backend/);
    }

    // exportAngeliaEnv refuses dangerous env names like NODE_OPTIONS.
    await aesVault.set('NODE_OPTIONS', '--require=/tmp/evil.mjs');
    const safeWs = join(dir, 'ws-export-guard');
    mkdirSync(safeWs, { recursive: true });
    assert.throws(
      () =>
        exportAngeliaEnv({
          vault: aesVault,
          destPath: join(aesDir, 'angelia-dangerous.env'),
          keys: ['NODE_OPTIONS'],
          workspaceDirs: [safeWs],
          requireWorkspaceDirs: true,
          forbidGit: true,
          targetUid: 1000,
          targetGid: 1000,
        }),
      /dangerous env key name/,
    );
    aesVault.lock();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
