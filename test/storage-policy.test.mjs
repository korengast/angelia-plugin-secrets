import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  existsSync,
  chmodSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { getProfilePolicy, listForProfile, loadPolicy, parseAndValidatePolicy, profileForPolicyChat } from '../src/broker/policy.mjs';
import {
  acquireFileLock,
  assertNotInGitOrWorkspace,
  ensurePrivateDir,
  ensureSafeStagingRoot,
  readFileSafe,
  writeFileAtomicSafe,
} from '../src/broker/security/fs-safe.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';

const FAST_KDF = { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 };

function makeTempDir(prefix = 'secrets-t21-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

test('yaml-lite parses policy shape and rejects forbidden constructs', () => {
  const validYaml = `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: /var/lib/angelia-secrets/vault.enc
  unlock: unattended
  keyfile: /var/lib/angelia-secrets/vault.key
  auto_relock_minutes: 0
  sync:
    kind: none
runner:
  uid_user: angelia-secrets-run
transport:
  drop_default: tailscale
  drop_ttl_seconds: 600
  tailnet_2fa_port: 9443
actions:
  sync-crm:
    script: /etc/angelia-secrets/scripts/sync-crm.sh
    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    secrets: [CRM_API_KEY]
    inject: stdin
    allow_args: ["^--dry-run$", "^--since=\\\\d{4}-\\\\d{2}-\\\\d{2}$"]
    approval: [owner-turn, ask-2fa]
    timeout_seconds: 60
env_targets:
  worker:
    path: /var/lib/angelia-secrets/worker.env
    keys: [CRM_API_KEY]
    mode: 0o600
profiles:
  ops:
    allow_secrets: [CRM_API_KEY]
    allow_actions: [sync-crm]
    allow_request: true
    accept_edits_sandboxed: true
`;
  const parsed = parseYamlLite(validYaml);
  assert.equal(parsed.version, 1);
  assert.deepEqual(parsed.owners, ['whatsapp:10000000001']);
  assert.deepEqual(parsed.actions['sync-crm'].allow_args, ['^--dry-run$', '^--since=\\d{4}-\\d{2}-\\d{2}$']);
  assert.equal(parsed.env_targets.worker.mode, 0o600);

  assert.throws(() => parseYamlLite('a: 1\na: 2\n'), /duplicate YAML key/);
  assert.throws(() => parseYamlLite('a: &anc 1\nb: *anc\n'), /unsupported YAML/);
  assert.throws(() => parseYamlLite('a:\n\tb: 1\n'), /tabs are not allowed/);
  assert.throws(() => parseYamlLite('__proto__:\n  polluted: true\n'), /forbidden YAML key/);
  assert.throws(() => parseYamlLite('constructor: bad\n'), /forbidden YAML key/);
  assert.throws(() => parseYamlLite('mode: 0600\n'), /ambiguous leading-zero/);
});

test('policy validates strict schema, runner UID != 0, and profile deny-all default', () => {
  const dir = makeTempDir();
  try {
    const policyYaml = `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
actions:
  ping:
    script: ${dir}/ping.sh
    sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    secrets: [API_KEY]
    approval: ask
profiles:
  ops:
    allow_secrets: [API_KEY]
    allow_actions: [ping]
    allow_request: true
`;
    const policy = parseAndValidatePolicy(policyYaml);
    assert.equal(getProfilePolicy(policy, 'unknown'), null);
    const listedUnknown = listForProfile(policy, 'unknown', ['API_KEY']);
    assert.equal(listedUnknown.allowed, false);
    assert.deepEqual(listedUnknown.secrets, []);
    assert.deepEqual(listedUnknown.actions, []);

    const listedOps = listForProfile(policy, 'ops', ['API_KEY']);
    assert.equal(listedOps.allowed, true);
    assert.deepEqual(listedOps.secrets, [{ name: 'API_KEY', present: true }]);
    assert.equal(listedOps.actions[0].name, 'ping');
    assert.equal(listedOps.actions[0].timeout_seconds, 60);
    assert.equal(listedOps.actions[0].script, undefined);

    // Policy rejects nested quantifiers, forbidden env groups, duplicate profile chats, and workspace targets.
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
actions:
  bad:
    script: ${dir}/ping.sh
    sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    allow_args: ["^(a+)+$"]
`),
      /unsafe nested quantifiers/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
env_targets:
  leak:
    path: ${dir}/leak.env
    keys: [API_KEY]
    group: angelia
`),
      /forbidden/,
    );
    const svcPolicy = parseAndValidatePolicy(`
version: 1
workspace_dirs:
  - ${dir}/ws
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
env_targets:
  svc:
    path: ${dir}/svc.env
    keys: [API_KEY]
    group: svcgrp
profiles:
  ops:
    chats: ["whatsapp:10000000001"]
`);
    assert.equal(svcPolicy.env_targets.svc.mode, 0o640);
    assert.equal(profileForPolicyChat(svcPolicy, 'whatsapp:10000000001'), 'ops');

    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
profiles:
  a:
    chats: ["whatsapp:10000000001"]
  b:
    chats: ["whatsapp:10000000001"]
`),
      /cannot belong to multiple profiles/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
workspace_dirs:
  - ${dir}/ws
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
env_targets:
  bad:
    path: ${dir}/ws/app/.env
    keys: [API_KEY]
`),
      /workspace directory/,
    );

    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
actions:
  badenv:
    script: ${dir}/ping.sh
    sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    secrets: [LD_PRELOAD]
    inject: env
`),
      /not allowed with inject: env/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  tailnet_origin: http://remote.ts.net
`),
      /must use https:/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  rp_id: 127.0.0.1
`),
      /invalid policy\.transport\.rp_id/,
    );

    assert.throws(
      () => parseAndValidatePolicy(`${policyYaml}\nextra_unknown: 1\n`),
      /unknown key "extra_unknown"/,
    );

    // : auto_relock_minutes > 0 is incompatible with unattended unlock.
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: unattended
  auto_relock_minutes: 15
`),
      /auto_relock_minutes requires vault\.unlock: "sealed"/,
    );

    // : invalid or dangerous POSIX env_targets key names rejected at policy load.
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
env_targets:
  badkey:
    path: ${dir}/bad.env
    keys: [BAD-KEY]
`),
      /invalid env_targets key name/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
env_targets:
  badenv:
    path: ${dir}/badenv.env
    keys: [LD_PRELOAD]
`),
      /invalid env_targets key name/,
    );

    // : loadPolicy refuses policy_path inside git/workspace and scripts inside workspace.
    const wsPolicyDir = join(dir, 'ws-pol');
    mkdirSync(wsPolicyDir, { recursive: true });
    const inWsPolicy = join(wsPolicyDir, 'policy.yaml');
    writeFileSync(
      inWsPolicy,
      `
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
`,
      { mode: 0o600 },
    );
    assert.throws(
      () => loadPolicy(inWsPolicy, { enforceOwnership: false, workspaceDirs: [wsPolicyDir], forbidGit: false }),
      /workspace directory/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
workspace_dirs:
  - ${dir}/ws
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
actions:
  inws:
    script: ${dir}/ws/run.sh
    sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
`),
      /workspace directory/,
    );

    // macOS runs Mode A only: the launchd daemon label is refused with a clear reason.
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  daemon_launchd_label: system/com.example.angelia
`),
      /daemon_launchd_label is removed: macOS runs Mode A/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
runner:
  uid: 0
`),
      /non-root positive integer/,
    );
    // : numeric runner.uid without uid_user requires explicit runner.gid.
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
runner:
  uid: 65534
`),
      /runner\.gid is required/,
    );
    // L-5 & loadPolicy checks policyPath against policy's own workspace_dirs after parsing,
    // and forbidGit: false never disables workspace_dirs enforcement on vault/env targets.
    const selfWsDir = join(dir, 'self-ws');
    mkdirSync(selfWsDir, { recursive: true });
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
workspace_dirs:
  - ${selfWsDir}
vault:
  backend: local-aes
  path: ${selfWsDir}/vault.enc
  unlock: sealed
`, { forbidGit: false }),
      /workspace directory/,
    );
    const selfWsPolicy = join(selfWsDir, 'policy.yaml');
    writeFileSync(
      selfWsPolicy,
      `
version: 1
workspace_dirs:
  - ${selfWsDir}
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
`,
      { mode: 0o600 },
    );
    assert.throws(
      () => loadPolicy(selfWsPolicy, { enforceOwnership: false, forbidGit: false }),
      /workspace directory/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
profiles:
  ops:
    allow_actions: [missing-action]
`),
      /unknown action "missing-action"/,
    );

    const pFile = join(dir, 'policy.yaml');
    writeFileSync(pFile, policyYaml, { mode: 0o640 });
    const loaded = loadPolicy(pFile, { enforceOwnership: false });
    assert.equal(loaded.version, 1);

    chmodSync(pFile, 0o644);
    assert.throws(
      () => loadPolicy(pFile, { enforceOwnership: true, allowedOwnerUids: [process.getuid()] }),
      /world-accessible/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('an empty value never turns a protection off', () => {
  const load = (vault, more = '') => parseAndValidatePolicy(`version: 1\nvault:\n  backend: kdbx\n  path: /srv/v/vault.kdbx\n  unlock: sealed\n${vault}${more}`, { enforceOwnership: false });
  assert.equal(load('').vault.read_only, false);
  assert.equal(load('  read_only: true\n').vault.read_only, true);
  assert.throws(() => load('  read_only:\n'), /read_only must be boolean: true or false/);
  assert.throws(() => load('  require_2fa_for_new_set:\n'), /require_2fa_for_new_set must be boolean: true or false/);
  assert.equal(load('', 'approval_levels:\n  money: every\n').approval_levels.default.text, 'window:8h');
  for (const key of ['default', 'money']) assert.throws(() => load('', `approval_levels:\n  ${key}:\n`), new RegExp(`approval_levels\\.${key}`));
});

test('fs-safe blocks symlinks, FIFOs, git repos, workspaces, and handles file locks', async () => {
  const dir = makeTempDir();
  try {
    const privateDir = join(dir, 'private');
    ensurePrivateDir(privateDir, 0o700);
    const target = join(privateDir, 'data.txt');
    writeFileAtomicSafe(target, 'hello', { mode: 0o600 });
    assert.equal(readFileSafe(target).bytes.toString('utf8'), 'hello');
    assert.equal(statSync(target).mode & 0o777, 0o600);

    const linkPath = join(privateDir, 'link.txt');
    symlinkSync(target, linkPath);
    assert.throws(() => readFileSafe(linkPath));
    assert.throws(() => writeFileAtomicSafe(linkPath, 'evil'), /symbolic link/);

    const fifoPath = join(privateDir, 'pipe.fifo');
    execFileSync('mkfifo', [fifoPath]);
    assert.throws(() => readFileSafe(fifoPath), /non-regular file/);

    const repoDir = join(dir, 'repo');
    mkdirSync(join(repoDir, '.git'), { recursive: true });
    assert.throws(() => assertNotInGitOrWorkspace(join(repoDir, 'vault.enc')), /git repository/);
    assert.throws(() => writeFileAtomicSafe(join(repoDir, 'secret.env'), 'X=1'), /git repository/);
    // : forbidGit: false skips .git walk while still enforcing workspaceDirs.
    assert.doesNotThrow(() => assertNotInGitOrWorkspace(join(repoDir, 'vault.enc'), [], { forbidGit: false }));

    const wsDir = join(dir, 'workspace');
    mkdirSync(wsDir, { recursive: true });
    assert.throws(() => assertNotInGitOrWorkspace(join(wsDir, 'sub', 'x.env'), [wsDir]), /workspace directory/);
    assert.throws(
      () => assertNotInGitOrWorkspace(join(wsDir, 'sub', 'x.env'), [wsDir], { forbidGit: false }),
      /workspace directory/,
    );

    const lockPath = join(privateDir, 'vault.lock');
    const lock1 = await acquireFileLock(lockPath, { timeoutMs: 200 });
    await assert.rejects(() => acquireFileLock(lockPath, { timeoutMs: 120, pollMs: 20 }), /timed out/);
    lock1.release();

    // Dead PID stale lock is automatically recovered.
    writeFileSync(lockPath, JSON.stringify({ pid: 999999, createdAt: Date.now() }), { mode: 0o600 });
    const lock2 = await acquireFileLock(lockPath, { timeoutMs: 300 });
    lock2.release();

    // ensureSafeStagingRoot rejects symlinks and group/world-writable staging paths.
    const safeStaging = join(privateDir, 'staging');
    ensureSafeStagingRoot(safeStaging, { mode: 0o711 });
    assert.equal(statSync(safeStaging).mode & 0o777, 0o711);
    ensureSafeStagingRoot(safeStaging, { mode: 0o711 });
    assert.equal(statSync(safeStaging).mode & 0o777, 0o711);
    const symStaging = join(privateDir, 'staging-sym');
    symlinkSync(safeStaging, symStaging);
    assert.throws(() => ensureSafeStagingRoot(symStaging), /symbolic link/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('audit log writes metadata-only sanitized 0600 NDJSON, rotates at 4 MiB, tails >4 MiB, and refuses symlinks', () => {
  const dir = makeTempDir();
  try {
    const auditPath = join(dir, 'audit.jsonl');
    const audit = new AuditLogger(auditPath, { now: () => 1_700_000_000_000 });
    audit.record({
      op: 'action-run',
      caller: 'agent',
      profile: 'ops',
      target: 'sync-crm',
      verdict: 'ok',
      exitCode: 0,
      detail: 'line1\nline2\x00cleaned',
    });
    assert.equal(statSync(auditPath).mode & 0o777, 0o600);
    const rows = audit.tail(10);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].op, 'action-run');
    assert.equal(rows[0].detail, 'line1 line2 cleaned');

    const symAudit = join(dir, 'audit-link.jsonl');
    symlinkSync(auditPath, symAudit);
    assert.throws(() => new AuditLogger(symAudit).record({ op: 'x', caller: 'y', verdict: 'ok' }), /plain regular file/);

    // tail reads from file end cleanly even past 4 MiB, and record rotates >= 4 MiB.
    const bigAuditPath = join(dir, 'big-audit.jsonl');
    const padLine = JSON.stringify({ op: 'pad', caller: 'agent', verdict: 'ok', detail: 'x'.repeat(180) }) + '\n';
    const bigCount = Math.ceil((4 * 1024 * 1024 + 8192) / padLine.length);
    writeFileSync(bigAuditPath, padLine.repeat(bigCount) + JSON.stringify({ op: 'last', caller: 'agent', verdict: 'ok' }) + '\n', { mode: 0o600 });
    const bigLogger = new AuditLogger(bigAuditPath);
    const tailed = bigLogger.tail(2);
    assert.equal(tailed.length, 2);
    assert.equal(tailed[1].op, 'last');
    bigLogger.record({ op: 'after-rotate', caller: 'agent', verdict: 'ok' });
    assert.equal(statSync(`${bigAuditPath}.0001`).size > 4 * 1024 * 1024, true);
    assert.deepEqual(bigLogger.tail(5).map((r) => r.op), ['after-rotate']);

    // multi-generation rotation keeps .0001/.0002 archives and fails closed at maxArchives.
    const multiAuditPath = join(dir, 'multi-audit.jsonl');
    const multiLogger = new AuditLogger(multiAuditPath, {
      now: () => 1_700_000_000_000,
      maxBytes: 120,
      maxArchives: 2,
    });
    for (let i = 0; i < 3; i++) {
      multiLogger.record({
        op: 'action-run',
        caller: 'agent',
        target: `step-${i}`,
        verdict: 'ok',
        detail: 'd'.repeat(100),
      });
    }
    assert.equal(statSync(`${multiAuditPath}.0001`).size > 0, true);
    assert.equal(statSync(`${multiAuditPath}.0002`).size > 0, true);
    assert.throws(
      () => multiLogger.record({ op: 'action-run', caller: 'agent', target: 'step-3', verdict: 'ok', detail: 'd'.repeat(100) }),
      /archive limit \(2\) reached/,
    );

    // : nonCritical audit writes never consume reserved critical archive slots, warn at 75%, and pruneArchives clears archives.
    const warnings = [];
    const reservedAuditPath = join(dir, 'reserved-audit.jsonl');
    const reservedLogger = new AuditLogger(reservedAuditPath, {
      now: () => 1_700_000_000_000,
      maxBytes: 180,
      maxArchives: 4,
      reserveArchivesForCritical: 2,
      onArchiveWarning: (w) => warnings.push(w),
    });
    for (let i = 0; i < 12; i++) {
      reservedLogger.record(
        { op: 'agent-list', caller: 'agent', target: `noise-${i}`, verdict: 'denied', detail: 'n'.repeat(110) },
        { nonCritical: true },
      );
    }
    assert.equal(reservedLogger.getArchiveStatus().archiveCount <= 2, true);
    for (let i = 0; i < 2; i++) {
      reservedLogger.record({
        op: 'action-start',
        caller: 'agent',
        target: `crit-${i}`,
        verdict: 'starting',
        detail: 'c'.repeat(110),
      });
    }
    assert.equal(warnings.length, 1);
    assert.equal(warnings[0].archiveCount, 3);
    assert.equal(reservedLogger.getArchiveStatus().archiveCount, 4);
    assert.throws(
      () => reservedLogger.record({
        op: 'action-start',
        caller: 'agent',
        target: 'crit-overflow',
        verdict: 'starting',
        detail: 'c'.repeat(110),
      }),
      /archive limit \(4\) reached/,
    );
    const pruneOne = reservedLogger.pruneArchives({ keep: 1 });
    assert.equal(pruneOne.pruned, 3);
    assert.equal(pruneOne.remaining, 1);
    assert.equal(reservedLogger.getArchiveStatus().archiveCount, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('LocalAesVault encrypts with Argon2id+AES-GCM, zeroes on lock, and detects tampering', async () => {
  const dir = makeTempDir();
  try {
    const vaultPath = join(dir, 'vault.enc');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('correct horse battery staple');
    await vault.set('API_KEY', 'super-secret-value-12345', { notes: 'crm key' });

    const listed = vault.list();
    assert.equal(listed.length, 1);
    assert.equal(listed[0].name, 'API_KEY');
    assert.equal(listed[0].value, undefined);

    const diskText = readFileSync(vaultPath, 'utf8');
    assert.equal(diskText.includes('super-secret-value-12345'), false);
    const env1 = JSON.parse(diskText);

    const buf = vault.getSecretBuffer('API_KEY');
    assert.equal(buf.toString('utf8'), 'super-secret-value-12345');
    buf.fill(0);

    await vault.save();
    const env2 = JSON.parse(readFileSync(vaultPath, 'utf8'));
    assert.notEqual(env1.iv, env2.iv);

    vault.lock();
    assert.equal(vault.isUnlocked(), false);
    assert.throws(() => vault.list(), /locked/);

    const vault2 = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await assert.rejects(() => vault2.open('wrong-passphrase'));
    await vault2.open('correct horse battery staple');
    assert.equal(vault2.getSecretBuffer('API_KEY').toString('utf8'), 'super-secret-value-12345');
    await vault2.delete('API_KEY');
    assert.equal(vault2.has('API_KEY'), false);

    // Tamper AAD / vaultId header.
    const tampered = JSON.parse(readFileSync(vaultPath, 'utf8'));
    tampered.vaultId = '00000000-0000-0000-0000-000000000000';
    writeFileSync(vaultPath, JSON.stringify(tampered), { mode: 0o600 });
    const vault3 = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await assert.rejects(() => vault3.open('correct horse battery staple'));

    // : vault rejects group-readable and hard-linked vault files.
    chmodSync(vaultPath, 0o640);
    await assert.rejects(() => new LocalAesVault(vaultPath, { kdf: FAST_KDF }).open('correct horse battery staple'), /group-accessible/);
    chmodSync(vaultPath, 0o600);
    const hardlinkVault = join(dir, 'vault-hardlink.enc');
    linkSync(vaultPath, hardlinkVault);
    await assert.rejects(() => new LocalAesVault(vaultPath, { kdf: FAST_KDF }).open('correct horse battery staple'), /hard links/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('UnlockManager supports unattended keyfile, sealed relock timer, and one-shot locked notification', async () => {
  const dir = makeTempDir();
  try {
    const vault = new LocalAesVault(join(dir, 'unattended.enc'), { kdf: FAST_KDF });
    const keyfilePath = join(dir, 'vault.key');
    const um = new UnlockManager({ vault, mode: 'unattended', keyfilePath });
    const initRes = await um.initOrStart();
    assert.equal(initRes.unlocked, true);
    assert.equal(statSync(keyfilePath).mode & 0o777, 0o600);
    await vault.set('TOKEN', 'abcdef-123456');
    um.lock();

    // : keyfile refuses group-readable mode or nlink > 1.
    chmodSync(keyfilePath, 0o640);
    await assert.rejects(
      () => new UnlockManager({ vault: new LocalAesVault(join(dir, 'unattended.enc'), { kdf: FAST_KDF }), mode: 'unattended', keyfilePath }).initOrStart({ createIfMissing: false }),
      /group-accessible/,
    );
    chmodSync(keyfilePath, 0o600);
    linkSync(keyfilePath, join(dir, 'vault-hardlink.key'));
    await assert.rejects(
      () => new UnlockManager({ vault: new LocalAesVault(join(dir, 'unattended.enc'), { kdf: FAST_KDF }), mode: 'unattended', keyfilePath }).initOrStart({ createIfMissing: false }),
      /hard links/,
    );
    rmSync(join(dir, 'vault-hardlink.key'), { force: true });

    const vaultReopen = new LocalAesVault(join(dir, 'unattended.enc'), { kdf: FAST_KDF });
    const um2 = new UnlockManager({ vault: vaultReopen, mode: 'unattended', keyfilePath });
    await um2.initOrStart({ createIfMissing: false });
    assert.equal(vaultReopen.getSecretBuffer('TOKEN').toString('utf8'), 'abcdef-123456');
    um2.lock();

    let scheduledCb = null;
    const sealedVault = new LocalAesVault(join(dir, 'sealed.enc'), { kdf: FAST_KDF });
    const sealedUm = new UnlockManager({
      vault: sealedVault,
      mode: 'sealed',
      autoRelockMinutes: 5,
      setTimeoutFn: (fn) => {
        scheduledCb = fn;
        return { unref() {} };
      },
      clearTimeoutFn: () => {
        scheduledCb = null;
      },
    });
    const sInit = await sealedUm.initOrStart();
    assert.equal(sInit.unlocked, false);
    assert.equal(sealedUm.shouldNotifyLocked(), true);
    assert.equal(sealedUm.shouldNotifyLocked(), false);

    // A wrong path or a disk that is not there is an error with the path, never a new empty vault.
    await assert.rejects(sealedUm.unlock('sealed-passphrase'), (err) => err.vaultMissing === true && err.message.includes(join(dir, 'sealed.enc')));
    assert.equal(existsSync(join(dir, 'sealed.enc')), false);
    assert.deepEqual(await sealedUm.unlock('sealed-passphrase', { create: true }), { unlocked: true, mode: 'sealed', created: true });
    await assert.rejects(sealedUm.unlock('other', { create: true }), /already a vault/);
    assert.equal(sealedVault.isUnlocked(), true);
    assert.ok(scheduledCb);
    scheduledCb();
    assert.equal(sealedVault.isUnlocked(), false);
    assert.equal(sealedUm.shouldNotifyLocked(), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
