import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { requireBrokerPython3, wrapCloseInheritedFds } from '../security/python-path.mjs';
import { hasLinuxSetpcapAmbientCap } from './script-runner.mjs';
import {
  assertAbsoluteSafePath,
  assertNotInGitOrWorkspace,
  readFileSafe,
  resolveGroupGid,
  resolveUserGroupIds,
  resolveUserIds,
  writeFileAtomicSafe,
} from '../security/fs-safe.mjs';
import { DANGEROUS_ENV_NAME_RE } from '../policy.mjs';
import { zeroBuffer } from '../storage/vault.mjs';

// Hardening: when the broker is privileged (root or CAP_* on Linux) and the env file
// belongs to the angelia user, every file access happens in a child that runs AS the angelia
// user. A swapped ancestor directory then reaches only what that user could reach anyway:
// no root-readable file is merged in, and no file is created where the user cannot write.
export const AS_USER_FILE_PY = [
  'import os, sys',
  'op, dst = sys.argv[1], sys.argv[2]',
  'd, base = os.path.dirname(dst), os.path.basename(dst)',
  'dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)',
  'if op == "read":',
  '    try:',
  '        fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)',
  '    except FileNotFoundError:',
  '        sys.exit(3)',
  '    st = os.fstat(fd)',
  '    import stat as S',
  '    if not S.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or st.st_mode & 0o077:',
  '        sys.exit("unsafe existing env file (must be a single-link 0600 regular file owned by the target user)")',
  '    if st.st_size > 1048576:',
  '        sys.exit("existing env file is larger than 1 MiB")',
  '    out = b""',
  '    while True:',
  '        b = os.read(fd, 65536)',
  '        if not b:',
  '            break',
  '        out += b',
  '    sys.stdout.buffer.write(out)',
  'elif op == "write":',
  '    data = sys.stdin.buffer.read()',
  '    tmp = ".tmp-" + base + "-" + os.urandom(8).hex()',
  '    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)',
  '    try:',
  '        v = memoryview(data)',
  '        while v:',
  '            v = v[os.write(fd, v):]',
  '        os.fchmod(fd, 0o600)',
  '        os.fsync(fd)',
  '    finally:',
  '        os.close(fd)',
  '    os.rename(tmp, base, src_dir_fd=dfd, dst_dir_fd=dfd)',
  'else:',
  '    sys.exit("bad op")',
].join('\n');

// On Linux a uid change between two non-zero uids keeps ambient capabilities, so the child is
// started through setpriv, which drops every capability and sets no_new_privs.
/** @param {any} uid @param {any} gid @param {any} pyArgs @param {Record<string, any>} [opts3] */
export function buildAsUserLaunch(uid, gid, pyArgs, { platform = process.platform, existsFn = existsSync, canDropBounding } = {}) {
  const py = requireBrokerPython3();
  if (platform !== 'linux') {
    // Only a privileged broker writes another user's env file; that is Linux Mode C only.
    throw new Error('writing an env file as another user is Linux only; macOS runs Mode A (same user)');
  }
  const setpriv = ['/usr/bin/setpriv', '/bin/setpriv'].find((c) => existsFn(c));
  if (!setpriv) throw new Error('setpriv is required on Linux to drop capabilities for the env file child');
  // The listening sockets (systemd fds 3/4) must never reach a child with the angelia UID:
  // the root shim closes them before setpriv drops privileges.
  const inner = {
    cmd: setpriv,
    args: ['--reuid', String(uid), '--regid', String(gid), '--clear-groups', '--inh-caps', '-all',
      '--ambient-caps', '-all',
      ...((canDropBounding ?? hasLinuxSetpcapAmbientCap()) ? ['--bounding-set', '-all'] : []),
      '--no-new-privs', '--', py, ...pyArgs],
  };
  const w = wrapCloseInheritedFds(inner.cmd, inner.args, { platform, keepMax: 2, force: platform === 'linux' });
  return { cmd: w.cmd, args: w.args, spawnIds: {} };
}

function asUserFileOp(op, destPath, uid, gid, input = null) {
  const launch = buildAsUserLaunch(uid, gid, ['-I', '-c', AS_USER_FILE_PY, op, destPath]);
  const r = spawnSync(launch.cmd, launch.args, {
    ...launch.spawnIds,
    env: { PATH: '/usr/bin:/bin' },
    input: input ?? undefined,
    stdio: ['pipe', 'pipe', 'pipe'],
    maxBuffer: 2 * 1024 * 1024,
    // SIGKILL: a child stopped with SIGSTOP (same UID as the angelia user) ignores SIGTERM
    // until it is continued, which would keep the broker's event loop blocked.
    timeout: 5_000,
    killSignal: 'SIGKILL',
  });
  if (r.error) throw new Error(`env file ${op} as uid ${uid} failed: ${r.error.message}`);
  if (op === 'read' && r.status === 3) return null;
  if (r.status !== 0) {
    throw new Error(`env file ${op} as uid ${uid} failed: ${String(r.stderr ?? '').trim().slice(0, 300)}`);
  }
  return r.stdout;
}

const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const FORBIDDEN_GROUPS = new Set(['angelia', 'root', 'wheel']);

export function formatEnvLine(key, value) {
  if (typeof key !== 'string' || !POSIX_ENV_KEY_RE.test(key)) {
    throw new Error(`invalid POSIX env key name: ${String(key)}`);
  }
  const str = Buffer.isBuffer(value) ? value.toString('utf8') : String(value);
  if (str.includes('\0')) {
    throw new Error(`env value for ${key} contains NUL byte`);
  }
  const escaped = str
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\$/g, '\\$')
    .replace(/`/g, '\\`')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n');
  return `${key}="${escaped}"`;
}

export function exportEnvTarget({
  policy,
  vault,
  targetName,
  workspaceDirs = [],
  requireWorkspaceDirs = false,
  forbidGit = true,
  lookupGroupGid = resolveGroupGid,
  lookupUserGids = resolveUserGroupIds,
}) {
  if (!vault?.isUnlocked()) {
    throw new Error('vault is locked');
  }
  if (!policy?.env_targets || !Object.hasOwn(policy.env_targets, targetName)) {
    throw new Error(`unknown env_target: ${String(targetName)}`);
  }
  if (requireWorkspaceDirs && (!Array.isArray(workspaceDirs) || workspaceDirs.length === 0)) {
    throw new Error('workspaceDirs must be configured to enforce non-workspace env target guard');
  }
  const target = policy.env_targets[targetName];
  if (forbidGit) {
    assertNotInGitOrWorkspace(target.path, workspaceDirs);
  }

  let gid;
  if (target.group) {
    const lowered = target.group.toLowerCase();
    const agentGroup = (policy.transport?.agent_group ?? 'angelia').toLowerCase();
    const angeliaUser = policy.angelia_user ?? 'angelia';
    if (FORBIDDEN_GROUPS.has(lowered) || lowered === agentGroup || lowered === angeliaUser.toLowerCase()) {
      throw new Error(`env_target group "${target.group}" is forbidden`);
    }
    gid = lookupGroupGid(target.group);
    if (!Number.isInteger(gid) || gid <= 0) {
      throw new Error(`resolved invalid non-root gid (${gid}) for env_target group "${target.group}"`);
    }
    const angeliaGids = lookupUserGids(angeliaUser);
    if (angeliaGids && angeliaGids.has(gid)) {
      throw new Error(`env_target group "${target.group}" (gid ${gid}) is shared with angelia_user "${angeliaUser}"`);
    }
  }

  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const mode = target.mode ?? (target.group ? 0o640 : 0o600);
  const secretBuffers = [];
  let outputBuf = null;
  try {
    const lines = ['# Managed by angelia-secrets-broker. Do not edit manually.'];
    for (const key of target.keys) {
      if (!vault.has(key)) {
        throw new Error(`missing required secret "${key}" for env_target "${targetName}"`);
      }
      const buf = vault.getSecretBuffer(key);
      secretBuffers.push(buf);
      lines.push(formatEnvLine(key, buf));
    }
    outputBuf = Buffer.from(lines.join('\n') + '\n', 'utf8');
    writeFileAtomicSafe(target.path, outputBuf, {
      mode,
      ...(gid !== undefined ? { gid } : {}),
      allowedParentOwnerUids: [currentUid, 0],
      forbidGit,
      workspaceDirs,
    });
    return {
      target: targetName,
      path: target.path,
      keysCount: target.keys.length,
      mode,
      ...(target.group ? { group: target.group, gid } : {}),
    };
  } finally {
    zeroBuffer(outputBuf);
    for (const buf of secretBuffers) zeroBuffer(buf);
  }
}

export function exportAngeliaEnv({
  vault,
  destPath,
  keys,
  workspaceDirs = [],
  requireWorkspaceDirs = false,
  forbidGit = true,
  targetUser = 'angelia',
  targetUid,
  targetGid,
  lookupUserIds = resolveUserIds,
}) {
  if (!vault?.isUnlocked()) {
    throw new Error('vault is locked');
  }
  assertAbsoluteSafePath(destPath, 'destPath');
  if (requireWorkspaceDirs && (!Array.isArray(workspaceDirs) || workspaceDirs.length === 0)) {
    throw new Error('workspaceDirs must be configured to enforce non-workspace guard');
  }
  if (forbidGit) {
    assertNotInGitOrWorkspace(destPath, workspaceDirs);
  }
  if (!Array.isArray(keys) || keys.length === 0) {
    throw new Error('keys list must not be empty');
  }

  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const currentGid = typeof process.getgid === 'function' ? process.getgid() : 0;
  let uid = targetUid;
  let gid = targetGid;
  if (uid === undefined || gid === undefined) {
    const resolved = lookupUserIds(targetUser);
    if (uid === undefined) uid = resolved.uid;
    if (gid === undefined) gid = resolved.gid;
  }
  if (!Number.isInteger(uid) || uid <= 0) {
    throw new Error(`refusing to export angelia env for invalid or root uid (${String(uid)})`);
  }
  if (!Number.isInteger(gid) || gid <= 0) {
    throw new Error(`refusing to export angelia env for invalid or root gid (${String(gid)})`);
  }

  const uniqueKeys = [];
  const seen = new Set();
  for (const k of keys) {
    if (!POSIX_ENV_KEY_RE.test(String(k))) {
      throw new Error(`invalid POSIX env key name: ${String(k)}`);
    }
    if (DANGEROUS_ENV_NAME_RE.test(String(k))) {
      throw new Error(`dangerous env key name "${String(k)}" is not allowed in export-angelia-env`);
    }
    if (!seen.has(k)) {
      seen.add(k);
      uniqueKeys.push(k);
    }
  }

  const secretBuffers = [];
  let outputBuf = null;
  try {
    const updates = new Map();
    for (const key of uniqueKeys) {
      if (!vault.has(key)) {
        throw new Error(`missing secret "${key}" in vault`);
      }
      const buf = vault.getSecretBuffer(key);
      secretBuffers.push(buf);
      updates.set(key, formatEnvLine(key, buf));
    }

    const existingLines = [];
    const asTarget = uid !== currentUid;
    if (asTarget) {
      const bytes = asUserFileOp('read', destPath, uid, gid);
      if (bytes) {
        const text = bytes.toString('utf8');
        zeroBuffer(bytes);
        for (const line of text.split(/\r?\n/)) existingLines.push(line);
        if (existingLines.length > 0 && existingLines[existingLines.length - 1] === '') existingLines.pop();
      }
    } else if (existsSync(destPath)) {
      const { bytes } = readFileSafe(destPath, {
        maxBytes: 1024 * 1024,
        allowedOwnerUids: [uid, currentUid],
        requireSingleLink: true,
        rejectGroupAccess: true,
        rejectWorldAccess: true,
      });
      const text = bytes.toString('utf8');
      zeroBuffer(bytes);
      for (const line of text.split(/\r?\n/)) {
        existingLines.push(line);
      }
      if (existingLines.length > 0 && existingLines[existingLines.length - 1] === '') {
        existingLines.pop();
      }
    }

    const replaced = new Set();
    const outLines = [];
    for (const line of existingLines) {
      const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=/.exec(line);
      if (m && updates.has(m[1])) {
        if (!replaced.has(m[1])) {
          outLines.push(updates.get(m[1]));
          replaced.add(m[1]);
        }
      } else {
        outLines.push(line);
      }
    }
    for (const key of uniqueKeys) {
      if (!replaced.has(key)) {
        outLines.push(updates.get(key));
      }
    }

    outputBuf = Buffer.from(outLines.join('\n') + '\n', 'utf8');
    if (asTarget) {
      asUserFileOp('write', destPath, uid, gid, outputBuf);
    } else {
      writeFileAtomicSafe(destPath, outputBuf, {
        mode: 0o600,
        ...(gid !== currentGid ? { gid } : {}),
        forbidGit,
        workspaceDirs,
      });
    }

    return {
      path: destPath,
      keysCount: uniqueKeys.length,
      uid,
      gid,
      warning:
        `SECURITY DOWNGRADE: exported keys are now owned by ${targetUser} (uid ${uid}, mode 0600) and readable by the angelia user. Run /restart in Angelia so adapters and live panes pick up updated env values.`,
    };
  } finally {
    zeroBuffer(outputBuf);
    for (const buf of secretBuffers) zeroBuffer(buf);
  }
}
