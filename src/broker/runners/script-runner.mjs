import { actionSearchPath, brokerPython3Path } from '../security/python-path.mjs';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import * as fsp from 'node:fs/promises';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  accessSync,
  chmodSync,
  chownSync,
  closeSync,
  constants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmdirSync,
  rmSync,
  statSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  assertAbsoluteSafePath,
  ensureSafeStagingRoot,
  isInsidePath,
  readFileSafe,
  verifyParentDirSafe,
} from '../security/fs-safe.mjs';
import { DANGEROUS_ENV_NAME_RE, parseSecretRef } from '../policy.mjs';
import { zeroBuffer } from '../storage/vault.mjs';
import { RollingScrubber } from './scrub.mjs';
import vm from 'node:vm';
import { logMetadataOnly } from '../security/fs-safe.mjs';

const { O_CREAT, O_EXCL, O_NOFOLLOW, O_WRONLY } = constants;
const REGEX_EVAL_TIMEOUT_MS = 50;

function parseLinuxCapField(fieldName, statusText) {
  if (typeof statusText !== 'string') return 0n;
  const m = new RegExp(`^${fieldName}:\\s*([0-9a-fA-F]+)\\s*$`, 'm').exec(statusText);
  if (!m) return 0n;
  return BigInt(`0x${m[1]}`);
}

export function parseLinuxCapEff(statusText) {
  return parseLinuxCapField('CapEff', statusText);
}

export function parseLinuxCapAmb(statusText) {
  return parseLinuxCapField('CapAmb', statusText);
}

function readProcSelfStatus() {
  if (process.platform !== 'linux') return null;
  try {
    return readFileSync('/proc/self/status', 'utf8');
  } catch {
    return null;
  }
}

function hasLinuxCapBits(bitMask, statusText = null) {
  const text = statusText === null ? readProcSelfStatus() : statusText;
  if (text === null) return false;
  return (parseLinuxCapEff(text) & bitMask) === bitMask;
}

export function hasLinuxSetuidCaps(statusText = null) {
  const CAP_SETGID = 1n << 6n;
  const CAP_SETUID = 1n << 7n;
  return hasLinuxCapBits(CAP_SETGID | CAP_SETUID, statusText);
}

export function hasLinuxSetuidAmbientCaps(statusText = null) {
  const text = statusText === null ? readProcSelfStatus() : statusText;
  if (text === null) return false;
  const mask = (1n << 6n) | (1n << 7n);
  return (parseLinuxCapEff(text) & mask) === mask && (parseLinuxCapAmb(text) & mask) === mask;
}

export function hasLinuxSetpcapAmbientCap() {
  if (process.platform !== 'linux') return false;
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const text = readProcSelfStatus();
  if (text === null) return false;
  const mask = 1n << 8n;
  if (currentUid === 0) return (parseLinuxCapEff(text) & mask) === mask;
  return (parseLinuxCapEff(text) & mask) === mask && (parseLinuxCapAmb(text) & mask) === mask;
}

export function hasLinuxCapChown(statusText = null) {
  return hasLinuxCapBits(1n << 0n, statusText);
}

export function hasLinuxCapDacOverride(statusText = null) {
  return hasLinuxCapBits(1n << 1n, statusText);
}

export function hasLinuxCapKill(statusText = null) {
  return hasLinuxCapBits(1n << 5n, statusText);
}

export function hasLinuxCapSetpcap(statusText = null) {
  return hasLinuxCapBits(1n << 8n, statusText);
}

export function hasLinuxAmbientCaps(statusText = null) {
  const text = statusText === null ? readProcSelfStatus() : statusText;
  if (text === null) return false;
  return parseLinuxCapAmb(text) !== 0n;
}

export function resolveSetprivPath(existsFn = existsSync) {
  for (const candidate of ['/usr/bin/setpriv', '/bin/setpriv']) {
    if (existsFn(candidate)) return candidate;
  }
  return null;
}

export function resolvePython3Path(existsFn = existsSync) {
  return brokerPython3Path({ existsFn });
}

export function resolveCgroupV2Root(
  runnerConfig = {},
  { platform = process.platform, selfCgroupPath = '/proc/self/cgroup', cgroupMount = '/sys/fs/cgroup' } = {},
) {
  if (platform !== 'linux') return null;
  const mountResolved = resolve(cgroupMount);

  if (runnerConfig?.cgroup_dir !== undefined) {
    const raw = assertAbsoluteSafePath(runnerConfig.cgroup_dir, 'policy.runner.cgroup_dir');
    const cand = resolve(raw);
    if (!isInsidePath(cand, mountResolved)) {
      throw new Error(`policy.runner.cgroup_dir (${cand}) must be inside ${mountResolved}`);
    }
    try {
      const realCand = realpathSync(cand);
      const realMount = realpathSync(mountResolved);
      if (!isInsidePath(realCand, realMount)) {
        throw new Error(`policy.runner.cgroup_dir resolves outside ${mountResolved}`);
      }
      if (!existsSync(join(realCand, 'cgroup.procs')) || !existsSync(join(realCand, 'cgroup.kill'))) {
        throw new Error('cgroup.procs or cgroup.kill missing');
      }
      accessSync(realCand, constants.W_OK);
      return realCand;
    } catch (err) {
      throw new Error(
        `configured policy.runner.cgroup_dir "${cand}" is not a writable cgroup v2 directory with cgroup.kill: ${err?.message || String(err)}`,
      );
    }
  }

  let cgroupText;
  try {
    cgroupText = readFileSync(selfCgroupPath, 'utf8');
  } catch {
    return null;
  }
  const m = /^0::(.*)$/m.exec(cgroupText);
  if (!m) return null;
  const rel = m[1].trim().replace(/^\/+/, '');
  const cand = rel ? join(mountResolved, rel) : mountResolved;
  if (!isInsidePath(resolve(cand), mountResolved)) return null;
  try {
    if (!existsSync(join(cand, 'cgroup.procs')) || !existsSync(join(cand, 'cgroup.kill'))) {
      return null;
    }
    accessSync(cand, constants.W_OK);
    return cand;
  } catch {
    return null;
  }
}

export function isCgroupUnpopulated(eventsText) {
  return /^populated\s+0\s*$/m.test(String(eventsText ?? ''));
}

export async function teardownRunCgroup(
  cgroupDir,
  { maxAttempts = 40, retryDelayMs = 25, removeDirFn = rmdirSync } = {},
) {
  try {
    const st = lstatSync(cgroupDir);
    if (st.isSymbolicLink()) {
      return { ok: false, error: `run cgroup path must not be a symbolic link: ${cgroupDir}` };
    }
    if (!st.isDirectory()) {
      return { ok: false, error: `run cgroup path is not a directory: ${cgroupDir}` };
    }
  } catch (err) {
    if (err?.code === 'ENOENT') return { ok: true, attempts: 0 };
    return { ok: false, error: `cannot inspect run cgroup ${cgroupDir}: ${err?.message || String(err)}` };
  }

  const freezePath = join(cgroupDir, 'cgroup.freeze');
  const killPath = join(cgroupDir, 'cgroup.kill');
  const eventsPath = join(cgroupDir, 'cgroup.events');
  const procsPath = join(cgroupDir, 'cgroup.procs');
  const hasFreeze = existsSync(freezePath);

  if (hasFreeze) {
    try { writeFileSync(freezePath, '1\n', 'utf8'); } catch { /* ignore if unfreezable */ }
  }
  try {
    writeFileSync(killPath, '1\n', 'utf8');
  } catch (err) {
    if (err?.code === 'ENOENT') return { ok: true, attempts: 0 };
    return { ok: false, error: `cgroup.kill failed for ${cgroupDir}: ${err?.message || String(err)}` };
  }
  if (hasFreeze) {
    try { writeFileSync(freezePath, '0\n', 'utf8'); } catch { /* ignore */ }
  }

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    let eventsText = '';
    let procsText = '';
    try {
      eventsText = readFileSync(eventsPath, 'utf8');
      procsText = readFileSync(procsPath, 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT') {
        try {
          lstatSync(cgroupDir);
        } catch (lstatErr) {
          if (lstatErr?.code === 'ENOENT') return { ok: true, attempts: attempt + 1 };
        }
      }
      return { ok: false, error: `cannot verify cgroup ${cgroupDir} state: ${err?.message || String(err)}` };
    }

    if (isCgroupUnpopulated(eventsText) && procsText.trim() === '') {
      try {
        removeDirFn(cgroupDir);
        return { ok: true, attempts: attempt + 1 };
      } catch (err) {
        if (err?.code === 'ENOENT') return { ok: true, attempts: attempt + 1 };
        if (err?.code !== 'EBUSY') {
          return { ok: false, error: `rmdir failed for ${cgroupDir}: ${err?.message || String(err)}` };
        }
      }
    }

    try {
      writeFileSync(killPath, '1\n', 'utf8');
    } catch (err) {
      if (err?.code !== 'ENOENT') {
        return { ok: false, error: `cgroup.kill retry failed for ${cgroupDir}: ${err?.message || String(err)}` };
      }
    }

    if (retryDelayMs > 0) {
      await new Promise((r) => setTimeout(r, retryDelayMs));
    }
  }

  return {
    ok: false,
    error: `cgroup ${cgroupDir} remained populated or EBUSY after ${maxAttempts} attempts`,
  };
}

export async function reapStaleRunCgroups(cgroupRoot, teardownFn = teardownRunCgroup) {
  let entries;
  try {
    entries = readdirSync(cgroupRoot);
  } catch (err) {
    return { ok: false, reapedCount: 0, error: `cannot list cgroup root ${cgroupRoot}: ${err?.message || String(err)}` };
  }
  let reapedCount = 0;
  for (const name of entries) {
    if (!/^run-[0-9a-f]{32}$/.test(name)) continue;
    const res = await teardownFn(join(cgroupRoot, name));
    if (!res?.ok) {
      return {
        ok: false,
        reapedCount,
        error: res?.error || `failed to tear down stale cgroup ${name}`,
      };
    }
    reapedCount += 1;
  }
  return { ok: true, reapedCount };
}

export const CGROUP_EXEC_PYTHON =
  "import os, sys; f = open(sys.argv[1], 'w'); f.write(f'{os.getpid()}\\n'); f.close(); os.execv(sys.argv[2], sys.argv[2:])";

export function wrapLaunchWithCgroup(launch, runCgroupDir, { python3Path = resolvePython3Path() } = {}) {
  if (!python3Path) {
    throw new Error('python3 is required on Linux to place action processes into their per-run cgroup');
  }
  return {
    cmd: python3Path,
    spawnArgs: ['-I', '-c', CGROUP_EXEC_PYTHON, join(runCgroupDir, 'cgroup.procs'), launch.cmd, ...launch.spawnArgs],
    useSpawnUidGid: false,
  };
}

// Hardening: systemd (LISTEN_FDS) hands the broker its agent/admin listening sockets as fds 3/4
// without FD_CLOEXEC, and libuv on Linux does not close extra fds in the child. Without this
// shim an action script would inherit the admin socket. Closes every fd above keepMax, then execs.
export const CLOSE_FDS_EXEC_PYTHON =
  "import os, sys; k = int(sys.argv[1]); os.closerange(k + 1, max(k + 2, os.sysconf('SC_OPEN_MAX'))); os.execv(sys.argv[2], sys.argv[2:])";

export function wrapLaunchCloseInheritedFds(launch, keepMax, { python3Path = resolvePython3Path() } = {}) {
  if (!Number.isInteger(keepMax) || keepMax < 2 || keepMax > 4) {
    throw new Error(`invalid keepMax for inherited fd cleanup: ${String(keepMax)}`);
  }
  if (!python3Path) {
    throw new Error('python3 is required on Linux to close inherited broker fds before running an action');
  }
  return {
    cmd: python3Path,
    spawnArgs: ['-I', '-c', CLOSE_FDS_EXEC_PYTHON, String(keepMax), launch.cmd, ...launch.spawnArgs],
    useSpawnUidGid: launch.useSpawnUidGid,
  };
}

export function buildSetprivSpawnSpec({
  execTarget = '../script',
  args = [],
  dropUid = false,
  uid,
  gid,
  platform = process.platform,
  setprivPath = platform === 'linux' ? resolveSetprivPath() : null,
  hasSetpcap = platform === 'linux' ? hasLinuxSetpcapAmbientCap() : false,
  ambientCaps = platform === 'linux' ? hasLinuxAmbientCaps() : false,
}) {
  if (platform !== 'linux') {
    return { cmd: execTarget, spawnArgs: [...args], useSpawnUidGid: dropUid };
  }
  if (!setprivPath) {
    if (dropUid || ambientCaps) {
      throw new Error('setpriv is required on Linux to clear capabilities and lock no_new_privs');
    }
    return { cmd: execTarget, spawnArgs: [...args], useSpawnUidGid: false };
  }
  const prefix = [];
  if (dropUid) {
    prefix.push('--reuid', String(uid), '--regid', String(gid), '--clear-groups');
  }
  prefix.push('--inh-caps', '-all', '--ambient-caps', '-all');
  if (dropUid && hasSetpcap) {
    prefix.push('--bounding-set', '-all');
  }
  prefix.push('--no-new-privs', '--', execTarget, ...args);
  return { cmd: setprivPath, spawnArgs: prefix, useSpawnUidGid: false };
}

function resolveIdCommand(flag, username) {
  const out = execFileSync('id', [flag, username], {
    env: { PATH: '/usr/bin:/bin' },
    encoding: 'utf8',
    timeout: 5000,
  });
  const n = Number.parseInt(out.trim(), 10);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`resolved invalid numeric id (${out.trim()}) for user ${username}`);
  }
  return n;
}

const execFileAsync = promisify(execFile);

async function resolveIdCommandAsync(flag, username) {
  const { stdout } = await execFileAsync('id', [flag, username], {
    env: { PATH: '/usr/bin:/bin' },
    encoding: 'utf8',
    timeout: 5000,
  });
  const n = Number.parseInt(stdout.trim(), 10);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`resolved invalid numeric id (${stdout.trim()}) for user ${username}`);
  }
  return n;
}

/**
 * Async twin of resolveRunnerIdentity: the `id` lookups do not block the
 * event loop (Mode A shares it with the Angelia daemon). lookupFn may be sync
 * or async.
 */
export async function resolveRunnerIdentityAsync(runnerConfig = {}, lookupFn = resolveIdCommandAsync) {
  let uid = runnerConfig.uid;
  let gid = runnerConfig.gid;
  if (runnerConfig.uid_user) {
    if (runnerConfig.uid_user === 'root') {
      throw new Error('runner user must never be root');
    }
    if (uid === undefined) uid = await lookupFn('-u', runnerConfig.uid_user);
    if (gid === undefined) gid = await lookupFn('-g', runnerConfig.uid_user);
  } else if (uid !== undefined && gid === undefined) {
    throw new Error('runner.gid is required when runner.uid is specified without uid_user');
  }
  if (uid === 0 || gid === 0) {
    throw new Error('runner uid/gid must never be 0 (root)');
  }
  return { uid, gid };
}

export function resolveRunnerIdentity(runnerConfig = {}, lookupFn = resolveIdCommand) {
  let uid = runnerConfig.uid;
  let gid = runnerConfig.gid;
  if (runnerConfig.uid_user) {
    if (runnerConfig.uid_user === 'root') {
      throw new Error('runner user must never be root');
    }
    if (uid === undefined) uid = lookupFn('-u', runnerConfig.uid_user);
    if (gid === undefined) gid = lookupFn('-g', runnerConfig.uid_user);
  } else if (uid !== undefined && gid === undefined) {
    throw new Error('runner.gid is required when runner.uid is specified without uid_user');
  }
  if (uid === 0 || gid === 0) {
    throw new Error('runner uid/gid must never be 0 (root)');
  }
  return { uid, gid };
}

export function validateActionArgs(args, allowArgsPatterns = []) {
  if (!Array.isArray(args)) {
    throw new Error('action args must be an array');
  }
  if (args.length > 64) {
    throw new Error('too many action arguments (max 64)');
  }
  for (const pat of allowArgsPatterns) {
    new RegExp(`^(?:${pat})$`);
  }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (typeof arg !== 'string') {
      throw new Error(`action argument at index ${i} must be a string`);
    }
    if (Buffer.byteLength(arg, 'utf8') > 4096) {
      throw new Error(`action argument at index ${i} exceeds 4096 bytes`);
    }
    if (arg.includes('\0')) {
      throw new Error(`action argument at index ${i} contains NUL byte`);
    }
    if (allowArgsPatterns.length === 0) {
      throw new Error(`action forbids arguments (allow_args is empty), got arg at index ${i}`);
    }
  }
  if (args.length === 0) {
    return [];
  }
  const totalTimeoutMs = Math.min(200, Math.max(REGEX_EVAL_TIMEOUT_MS, args.length * 10));
  const sandbox = Object.create(null);
  sandbox.patternsJson = JSON.stringify(allowArgsPatterns);
  sandbox.argsJson = JSON.stringify(args);
  let failedIndex = -1;
  try {
    const ctx = vm.createContext(sandbox);
    failedIndex = vm.runInContext(
      `(() => {
        const patterns = JSON.parse(patternsJson);
        const inputs = JSON.parse(argsJson);
        const regexes = new Array(patterns.length);
        for (let j = 0; j < patterns.length; j++) {
          regexes[j] = new RegExp("^(?:" + patterns[j] + ")$");
        }
        for (let i = 0; i < inputs.length; i++) {
          const val = inputs[i];
          let matched = false;
          for (let j = 0; j < regexes.length; j++) {
            if (regexes[j].test(val)) {
              matched = true;
              break;
            }
          }
          if (!matched) return i;
        }
        return -1;
      })()`,
      ctx,
      { timeout: totalTimeoutMs },
    );
  } catch {
    throw new Error('action argument pattern evaluation timed out or failed');
  }
  if (failedIndex >= 0) {
    throw new Error(`action argument "${args[failedIndex]}" rejected by allow_args policy`);
  }
  return [...args];
}

function assertAncestorsTraversableForRunner(stagingRoot, runnerUid, runnerGid) {
  let dir = stagingRoot;
  while (true) {
    let st;
    try {
      st = statSync(dir);
    } catch {
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
      continue;
    }
    if (st.uid !== runnerUid) {
      const worldExec = (st.mode & 0o001) !== 0;
      const groupExec = runnerGid !== undefined && st.gid === runnerGid && (st.mode & 0o010) !== 0;
      if (!worldExec && !groupExec) {
        throw new Error(
          `staging directory ancestor "${dir}" (mode ${(st.mode & 0o777).toString(8)}) is not traversable by runner uid ${runnerUid}; move stagingDir outside 0700 stateDir`,
        );
      }
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
}

function appendCapped(current, addition, maxBytes) {
  if (!addition.length) return current;
  const curBytes = Buffer.byteLength(current.text, 'utf8');
  if (curBytes >= maxBytes) {
    current.truncated = true;
    return current;
  }
  const addBytes = Buffer.byteLength(addition, 'utf8');
  if (curBytes + addBytes <= maxBytes) {
    current.text += addition;
    return current;
  }
  const remaining = maxBytes - curBytes;
  const sliced = Buffer.from(addition, 'utf8').subarray(0, remaining).toString('utf8');
  current.text += sliced;
  current.truncated = true;
  return current;
}

function verifyPinnedExecutable(spec, { enforceRootOwnership, scriptOwnerUids, label }) {
  verifyParentDirSafe(dirname(spec.path), {
    allowedOwnerUids: enforceRootOwnership ? scriptOwnerUids : undefined,
    rejectGroupOrWorldWritable: true,
  });
  const { bytes } = readFileSafe(spec.path, {
    maxBytes: 2 * 1024 * 1024,
    allowedOwnerUids: enforceRootOwnership ? scriptOwnerUids : undefined,
    rejectGroupWrite: true,
    rejectWorldAccess: enforceRootOwnership,
  });
  const actualHash = createHash('sha256').update(bytes).digest();
  const expectedHash = Buffer.from(spec.sha256, 'hex');
  if (actualHash.length !== expectedHash.length || !timingSafeEqual(actualHash, expectedHash)) {
    const err = new Error(`pinned ${label} sha256 mismatch: ${spec.path}`);
    err.code = 'PIN_MISMATCH';
    throw err;
  }
  return bytes;
}

// The runner never executes a path: a same-user agent could swap a staged file between the
// hash check and the interpreter's open. The verified bytes go to this bootstrap on an
// inherited fd; it checks the sha256 again, then hands them to the shebang interpreter on a
// fresh pipe (/dev/fd/N), or, for node, as `-e` source (node does not run ESM from a pipe).
// No name in the run dir is read after the broker verified the bytes.
export const PINNED_BOOTSTRAP_PY = [
  'import hashlib, os, sys',
  'want, fd, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3]',
  "i = sys.argv.index('--', 4)",
  'interp, args = sys.argv[4:i], sys.argv[i + 1:]',
  'chunks = []',
  'while True:',
  '    b = os.read(fd, 65536)',
  '    if not b:',
  '        break',
  '    chunks.append(b)',
  "data = b''.join(chunks)",
  'if hashlib.sha256(data).hexdigest() != want:',
  "    sys.stderr.write('pinned script bytes changed in transit\\n')",
  '    os._exit(126)',
  'os.close(fd)',
  "if mode in ('node', 'node-esm'):",
  "    src = data.decode('utf-8')",
  "    src = '//' + src[2:] if src.startswith('#!') else src  # node -e may wrap the source; keep line numbers",
  "    kind = ['--input-type=module'] if mode == 'node-esm' else ['--input-type=commonjs']",
  "    os.execv(interp[0], interp + kind + ['-e', src, '--', '[pinned]'] + args)",
  'r, w = os.pipe()',
  'pid = os.fork()',
  'if pid == 0:',
  '    os.close(r)',
  "    nul = os.open('/dev/null', os.O_RDWR)",
  '    for k in (0, 1, 2):',
  '        os.dup2(nul, k)',
  '    try:',
  '        v = memoryview(data)',
  '        while v:',
  '            v = v[os.write(w, v):]',
  '    except OSError:',
  '        pass',
  '    os._exit(0)',
  'os.close(w)',
  'if r != fd:',
  '    os.dup2(r, fd)',
  '    os.close(r)',
  'os.set_inheritable(fd, True)',
  "os.execv(interp[0], interp + ['/dev/fd/%d' % fd] + args)",
].join('\n');

const SHEBANG_PATH_RE = /^\/[A-Za-z0-9/_.,+@=-]+$/;

/** Interpreter of a pinned script, from its (hashed) first line. */
export function parsePinnedShebang(bytes) {
  const nl = bytes.indexOf(0x0a);
  const first = bytes.subarray(0, nl === -1 ? Math.min(bytes.length, 512) : Math.min(nl, 512)).toString('utf8');
  if (!first.startsWith('#!')) {
    throw new Error('pinned script must start with a #! line naming an absolute interpreter');
  }
  const tokens = first.slice(2).trim().split(/[ \t]+/).filter(Boolean);
  if (tokens.length < 1 || tokens.length > 3 || !SHEBANG_PATH_RE.test(tokens[0]) || tokens[0].split('/').includes('..')) {
    throw new Error('pinned script #! line must name an absolute interpreter with at most two arguments');
  }
  for (const t of tokens.slice(1)) {
    if (t === '--' || !/^[A-Za-z0-9_.,+@=:/-]{1,64}$/.test(t)) throw new Error('unsupported argument in pinned script #! line');
  }
  const last = tokens[tokens.length - 1];
  const base = last.slice(last.lastIndexOf('/') + 1);
  const node = /^node[0-9.]*$/.test(base);
  if (node && bytes.includes(0)) throw new Error('pinned node script must not contain NUL bytes');
  if (!node) return { interp: tokens, mode: 'pipe' };
  // node -e needs the module type said; ESM when the source has a top-level import/export.
  const esm = /^[ \t]*(?:import[ \t{*'"]|export[ \t{*])/m.test(bytes.toString('utf8'));
  return { interp: tokens, mode: esm ? 'node-esm' : 'node' };
}

const runnerUidQueues = new Map();
const poisonedRunnerUids = new Set();

export function isRunnerUidPoisoned(uid) {
  return poisonedRunnerUids.has(uid);
}

export function poisonRunnerUid(uid) {
  poisonedRunnerUids.add(uid);
}

export function clearPoisonedRunnerUids() {
  poisonedRunnerUids.clear();
}

// One lock per runner UID, shared by actions and notice scripts: the per-action reap kills
// every process of that UID, so nothing else may run as it at the same time.
export async function withRunnerUidLock(runnerUid, fn) {
  const prev = runnerUidQueues.get(runnerUid) ?? Promise.resolve();
  let release;
  const gate = new Promise((r) => {
    release = r;
  });
  const next = prev.then(() => gate, () => gate);
  runnerUidQueues.set(runnerUid, next);
  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (runnerUidQueues.get(runnerUid) === next) {
      runnerUidQueues.delete(runnerUid);
    }
  }
}

export function parseProcStatusUids(statusText) {
  if (typeof statusText !== 'string') return null;
  const m = /^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/m.exec(statusText);
  if (!m) return null;
  return [
    Number.parseInt(m[1], 10),
    Number.parseInt(m[2], 10),
    Number.parseInt(m[3], 10),
    Number.parseInt(m[4], 10),
  ];
}

function readTaskUidsAlive(taskDir, leaderUids, leaderAlive, targetUid) {
  let taskEntries;
  try {
    taskEntries = readdirSync(taskDir);
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      return leaderAlive && Boolean(leaderUids?.includes(targetUid));
    }
    throw err;
  }

  let sawAnyTaskStatus = false;
  for (const tid of taskEntries) {
    if (!/^\d+$/.test(tid)) continue;
    let taskStatus;
    try {
      taskStatus = readFileSync(join(taskDir, tid, 'status'), 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ESRCH' || err?.code === 'ENOTDIR') {
        continue;
      }
      throw err;
    }
    sawAnyTaskStatus = true;
    const taskAlive = !/^State:\s+[ZX]\b/m.test(taskStatus);
    if (!taskAlive) continue;
    const taskUids = parseProcStatusUids(taskStatus);
    if ((taskUids && taskUids.includes(targetUid)) || (leaderUids && leaderUids.includes(targetUid))) {
      return true;
    }
  }
  if (!sawAnyTaskStatus) {
    return leaderAlive && Boolean(leaderUids?.includes(targetUid));
  }
  return false;
}

export function findLinuxPidsByUid(
  targetUid,
  {
    procDir = '/proc',
    mountinfoPath = procDir === '/proc' ? '/proc/self/mountinfo' : join(procDir, 'self', 'mountinfo'),
    selfPid = process.pid,
    currentUid = typeof process.getuid === 'function' ? process.getuid() : 0,
    checkHidepid = true,
  } = {},
) {
  if (!Number.isInteger(targetUid) || targetUid <= 0) {
    throw new Error(`invalid runner uid for /proc scan: ${String(targetUid)}`);
  }
  if (checkHidepid && currentUid !== 0) {
    let mountConfirmedHidepidZero = false;
    if (mountinfoPath && existsSync(mountinfoPath)) {
      const mountLines = readFileSync(mountinfoPath, 'utf8').split(/\r?\n/);
      for (const line of mountLines) {
        if (!line) continue;
        const sepIdx = line.indexOf(' - ');
        if (sepIdx === -1) continue;
        const left = line.slice(0, sepIdx).trim().split(/\s+/);
        const right = line.slice(sepIdx + 3).trim().split(/\s+/);
        if (left[4] !== '/proc' || right[0] !== 'proc') continue;
        const optsList = `${left[5] || ''},${right[2] || ''}`.split(',').filter(Boolean);
        let sawHidepid = false;
        for (const opt of optsList) {
          if (/^hidepid=(?:0|off)$/i.test(opt)) {
            sawHidepid = true;
            mountConfirmedHidepidZero = true;
          } else if (/^hidepid=/i.test(opt)) {
            throw new Error(
              `cannot verify runner UID cleanup under /proc ${opt}; enable cgroup v2 Delegate=yes or policy.runner.cgroup_dir`,
            );
          }
        }
        // Linux kernels omit hidepid=0 from /proc/self/mountinfo when hidepid is disabled.
        if (!sawHidepid) {
          mountConfirmedHidepidZero = true;
        }
      }
    }
    let pid1Status;
    try {
      pid1Status = readFileSync(join(procDir, '1', 'status'), 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'EACCES' || err?.code === 'EPERM') {
        throw new Error(
          'cannot verify runner UID cleanup under /proc hidepid; enable cgroup v2 Delegate=yes or policy.runner.cgroup_dir',
        );
      }
      throw err;
    }
    const pid1Uids = parseProcStatusUids(pid1Status);
    if (!mountConfirmedHidepidZero && pid1Uids && pid1Uids.includes(currentUid)) {
      throw new Error(
        'cannot verify runner UID cleanup under /proc hidepid (PID 1 shares caller UID without mountinfo confirmation of hidepid=0); enable cgroup v2 Delegate=yes or policy.runner.cgroup_dir',
      );
    }
  }
  const matches = [];
  for (const entry of readdirSync(procDir)) {
    if (!/^\d+$/.test(entry)) continue;
    const pid = Number.parseInt(entry, 10);
    if (!Number.isInteger(pid) || pid <= 1 || pid === selfPid) continue;
    let statusText;
    try {
      statusText = readFileSync(join(procDir, entry, 'status'), 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ESRCH' || err?.code === 'ENOTDIR') {
        continue;
      }
      throw err;
    }
    const leaderUids = parseProcStatusUids(statusText);
    const leaderAlive = !/^State:\s+[ZX]\b/m.test(statusText);
    if (readTaskUidsAlive(join(procDir, entry, 'task'), leaderUids, leaderAlive, targetUid)) {
      matches.push(pid);
    }
  }
  return matches;
}

async function pathExists(p) {
  try {
    await fsp.access(p);
    return true;
  } catch {
    return false;
  }
}

async function readTaskUidsAliveAsync(taskDir, leaderUids, leaderAlive, targetUid) {
  let taskEntries;
  try {
    taskEntries = await fsp.readdir(taskDir);
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'ENOTDIR') {
      return leaderAlive && Boolean(leaderUids?.includes(targetUid));
    }
    throw err;
  }

  let sawAnyTaskStatus = false;
  for (const tid of taskEntries) {
    if (!/^\d+$/.test(tid)) continue;
    let taskStatus;
    try {
      taskStatus = await fsp.readFile(join(taskDir, tid, 'status'), 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ESRCH' || err?.code === 'ENOTDIR') {
        continue;
      }
      throw err;
    }
    sawAnyTaskStatus = true;
    const taskAlive = !/^State:\s+[ZX]\b/m.test(taskStatus);
    if (!taskAlive) continue;
    const taskUids = parseProcStatusUids(taskStatus);
    if ((taskUids && taskUids.includes(targetUid)) || (leaderUids && leaderUids.includes(targetUid))) {
      return true;
    }
  }
  if (!sawAnyTaskStatus) {
    return leaderAlive && Boolean(leaderUids?.includes(targetUid));
  }
  return false;
}

/**
 * Async twin of findLinuxPidsByUid: the /proc reads do not block the event
 * loop (the reaper scans up to 20 times per run). Known limit: the scan is one
 * readdir and then one awaited read per PID, so a runner process that keeps
 * forking has a wider window (tens of ms, not microseconds) to be missed in one
 * scan. The reaper needs 3 clean scans in a row; a cgroup (Delegate=yes or
 * policy.runner.cgroup_dir) has no such window and stays the preferred path.
 */
export async function findLinuxPidsByUidAsync(
  targetUid,
  {
    procDir = '/proc',
    mountinfoPath = procDir === '/proc' ? '/proc/self/mountinfo' : join(procDir, 'self', 'mountinfo'),
    selfPid = process.pid,
    currentUid = typeof process.getuid === 'function' ? process.getuid() : 0,
    checkHidepid = true,
  } = {},
) {
  if (!Number.isInteger(targetUid) || targetUid <= 0) {
    throw new Error(`invalid runner uid for /proc scan: ${String(targetUid)}`);
  }
  if (checkHidepid && currentUid !== 0) {
    let mountConfirmedHidepidZero = false;
    if (mountinfoPath && (await pathExists(mountinfoPath))) {
      const mountLines = (await fsp.readFile(mountinfoPath, 'utf8')).split(/\r?\n/);
      for (const line of mountLines) {
        if (!line) continue;
        const sepIdx = line.indexOf(' - ');
        if (sepIdx === -1) continue;
        const left = line.slice(0, sepIdx).trim().split(/\s+/);
        const right = line.slice(sepIdx + 3).trim().split(/\s+/);
        if (left[4] !== '/proc' || right[0] !== 'proc') continue;
        const optsList = `${left[5] || ''},${right[2] || ''}`.split(',').filter(Boolean);
        let sawHidepid = false;
        for (const opt of optsList) {
          if (/^hidepid=(?:0|off)$/i.test(opt)) {
            sawHidepid = true;
            mountConfirmedHidepidZero = true;
          } else if (/^hidepid=/i.test(opt)) {
            throw new Error(
              `cannot verify runner UID cleanup under /proc ${opt}; enable cgroup v2 Delegate=yes or policy.runner.cgroup_dir`,
            );
          }
        }
        // Linux kernels omit hidepid=0 from /proc/self/mountinfo when hidepid is disabled.
        if (!sawHidepid) {
          mountConfirmedHidepidZero = true;
        }
      }
    }
    let pid1Status;
    try {
      pid1Status = await fsp.readFile(join(procDir, '1', 'status'), 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'EACCES' || err?.code === 'EPERM') {
        throw new Error(
          'cannot verify runner UID cleanup under /proc hidepid; enable cgroup v2 Delegate=yes or policy.runner.cgroup_dir',
        );
      }
      throw err;
    }
    const pid1Uids = parseProcStatusUids(pid1Status);
    if (!mountConfirmedHidepidZero && pid1Uids && pid1Uids.includes(currentUid)) {
      throw new Error(
        'cannot verify runner UID cleanup under /proc hidepid (PID 1 shares caller UID without mountinfo confirmation of hidepid=0); enable cgroup v2 Delegate=yes or policy.runner.cgroup_dir',
      );
    }
  }
  const matches = [];
  for (const entry of await fsp.readdir(procDir)) {
    if (!/^\d+$/.test(entry)) continue;
    const pid = Number.parseInt(entry, 10);
    if (!Number.isInteger(pid) || pid <= 1 || pid === selfPid) continue;
    let statusText;
    try {
      statusText = await fsp.readFile(join(procDir, entry, 'status'), 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT' || err?.code === 'ESRCH' || err?.code === 'ENOTDIR') {
        continue;
      }
      throw err;
    }
    const leaderUids = parseProcStatusUids(statusText);
    const leaderAlive = !/^State:\s+[ZX]\b/m.test(statusText);
    if (await readTaskUidsAliveAsync(join(procDir, entry, 'task'), leaderUids, leaderAlive, targetUid)) {
      matches.push(pid);
    }
  }
  return matches;
}

/** @param {Record<string, any>} [opts0] */
export async function reapRunnerUidProcesses({
  uid,
  currentUid = typeof process.getuid === 'function' ? process.getuid() : 0,
  platform = process.platform,
  procDir = '/proc',
  mountinfoPath,
  selfPid = process.pid,
  killFn = (pid, sig) => process.kill(pid, sig),
  maxAttempts = 20,
  retryDelayMs = 25,
  consecutiveCleanRequired = 3,
} = {}) {
  if (!Number.isInteger(uid) || uid <= 0 || uid === currentUid) {
    throw new Error(`refusing to reap invalid or current runner uid: ${String(uid)}`);
  }
  if (platform !== 'linux') {
    return {
      ok: false,
      remainingPids: [],
      killedCount: 0,
      error: `unsupported platform for runner uid reaping: ${platform}`,
    };
  }

  const scanPids = () => {
    return findLinuxPidsByUidAsync(uid, { procDir, ...(mountinfoPath ? { mountinfoPath } : {}), selfPid, currentUid });
  };

  let killedCount = 0;
  let lastPids = [];
  let consecutiveClean = 0;
  const targetClean = Math.max(1, Math.min(consecutiveCleanRequired, maxAttempts));

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      lastPids = await scanPids();
    } catch (err) {
      return {
        ok: false,
        remainingPids: [],
        killedCount,
        error: `cannot verify runner uid ${uid} process list: ${err?.message || String(err)}`,
      };
    }

    if (lastPids.length === 0) {
      consecutiveClean += 1;
      if (consecutiveClean >= targetClean) {
        return { ok: true, killedCount, remainingPids: [], attempts: attempt + 1 };
      }
      if (retryDelayMs > 0) {
        await new Promise((r) => setTimeout(r, retryDelayMs));
      }
      continue;
    }

    consecutiveClean = 0;

    // Freeze all discovered runner processes before sending SIGKILL so fork-loops cannot race ahead.
    for (const pid of lastPids) {
      try {
        killFn(pid, 'SIGSTOP');
      } catch (err) {
        if (err?.code !== 'ESRCH') {
          return {
            ok: false,
            remainingPids: lastPids,
            killedCount,
            error: `failed to SIGSTOP runner pid ${pid}: ${err?.message || String(err)}`,
          };
        }
      }
    }

    for (const pid of lastPids) {
      try {
        killFn(pid, 'SIGKILL');
        killedCount += 1;
      } catch (err) {
        if (err?.code !== 'ESRCH') {
          return {
            ok: false,
            remainingPids: lastPids,
            killedCount,
            error: `failed to SIGKILL runner pid ${pid}: ${err?.message || String(err)}`,
          };
        }
      }
    }

    if (retryDelayMs > 0) {
      await new Promise((r) => setTimeout(r, retryDelayMs));
    }
  }

  try {
    lastPids = await scanPids();
  } catch (err) {
    return {
      ok: false,
      remainingPids: [],
      killedCount,
      error: `final runner uid ${uid} scan failed: ${err?.message || String(err)}`,
    };
  }
  if (lastPids.length === 0 && consecutiveClean >= targetClean - 1) {
    return { ok: true, killedCount, remainingPids: [], attempts: maxAttempts };
  }
  return {
    ok: false,
    remainingPids: lastPids,
    killedCount,
    error: `${lastPids.length} runner uid ${uid} process(es) survived SIGKILL: ${lastPids.slice(0, 10).join(', ')}`,
  };
}

export const RUNNER_USER_LINUX_ONLY = 'a separate runner user is Linux only; macOS runs Mode A (actions run as the daemon user)';

/** @param {Record<string, any>} opts0 */
export async function runPinnedAction({
  actionName,
  action,
  args = [],
  vault,
  secretsMap,
  runnerConfig = {},
  stagingRoot,
  allowedOwnerUids,
  forbiddenRunnerUids = [],
  enforceRootOwnership = true,
  enforceDistinctRunnerUid = false,
  allowSameUidFallback = false,
  lookupUserId,
  setuidCapable,
  chownCapable,
  killCapable,
  dacOverrideCapable,
  reapRunnerUid = reapRunnerUidProcesses,
  allowNoCgroup = false,
  cgroupRootOverride,
  teardownCgroup = teardownRunCgroup,
  python3Path,
  platformOverride,
  onSecurityAlert = null,
}) {
  if (!action || typeof action !== 'object') {
    throw new Error(`unknown action: ${String(actionName)}`);
  }
  assertAbsoluteSafePath(stagingRoot, 'stagingRoot');

  if (action.inject === 'env') {
    for (const secretName of action.secrets ?? []) {
      if (DANGEROUS_ENV_NAME_RE.test(secretName)) {
        throw new Error(`secret "${secretName}" is forbidden under inject: env`);
      }
    }
  }

  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const scriptOwnerUids = allowedOwnerUids ?? (enforceRootOwnership ? [0] : [currentUid]);

  const scriptBytes = verifyPinnedExecutable(
    { path: action.script, sha256: action.sha256 },
    { enforceRootOwnership, scriptOwnerUids, label: `action "${actionName}" script` },
  );

  const cleanArgs = validateActionArgs(args, action.allow_args);
  const shebang = parsePinnedShebang(scriptBytes);
  const bootPython = python3Path ?? resolvePython3Path();
  if (!bootPython) {
    throw new Error('python3 is required to start pinned actions (set ANGELIA_SECRETS_PYTHON3)');
  }
  // A `#!/usr/bin/python3` script runs on the broker's pinned interpreter (ANGELIA_SECRETS_PYTHON3
  // when set), not on the macOS Xcode shim that follows xcode-select.
  if (shebang.interp[0] === '/usr/bin/python3') shebang.interp[0] = bootPython;
  // fd 3 carries the secrets under inject: fd, so the script bytes go on the next one.
  const scriptFdNum = action.inject === 'fd' ? 4 : 3;
  const bootArgs = ['-I', '-c', PINNED_BOOTSTRAP_PY, action.sha256, String(scriptFdNum), shebang.mode, ...shebang.interp, '--', ...cleanArgs];

  const { uid: runnerUid, gid: runnerGid } = await resolveRunnerIdentityAsync(runnerConfig, lookupUserId);
  if (enforceDistinctRunnerUid) {
    if (runnerUid === undefined || runnerUid === currentUid) {
      throw new Error('distinct unprivileged runner UID is required in broker mode');
    }
  }
  if (runnerUid !== undefined && Array.isArray(forbiddenRunnerUids) && forbiddenRunnerUids.includes(runnerUid)) {
    throw new Error(`runner uid ${runnerUid} must never match angelia_user uid`);
  }

  const activePlatform = platformOverride ?? process.platform;
  const shouldDropUid = runnerUid !== undefined && runnerUid !== currentUid;
  const canSetuidDirect =
    currentUid === 0 ||
    (setuidCapable ?? (activePlatform === 'linux' ? hasLinuxSetuidAmbientCaps() : hasLinuxSetuidCaps()));
  const canChown = currentUid === 0 || (chownCapable ?? hasLinuxCapChown());
  const canKill = currentUid === 0 || (killCapable ?? hasLinuxCapKill());
  const canDacOverride = currentUid === 0 || (dacOverrideCapable ?? hasLinuxCapDacOverride());
  const canDirectDrop = canSetuidDirect && canChown && canKill && canDacOverride;

  if (shouldDropUid && !canDirectDrop && !allowSameUidFallback) {
    throw new Error(
      `cannot switch to runner uid ${runnerUid} when running as non-root uid ${currentUid} (requires root or CAP_SETUID+CAP_SETGID+CAP_CHOWN+CAP_KILL+CAP_DAC_OVERRIDE)`,
    );
  }

  const dropUidDirect = shouldDropUid && canDirectDrop;
  if (dropUidDirect && activePlatform !== 'linux') {
    throw new Error(RUNNER_USER_LINUX_ONLY);
  }
  const cgroupRoot = activePlatform === 'linux'
    ? (cgroupRootOverride !== undefined ? cgroupRootOverride : resolveCgroupV2Root(runnerConfig))
    : null;
  if (activePlatform === 'linux' && dropUidDirect && !cgroupRoot && !allowNoCgroup) {
    throw new Error(
      'Linux 3rd-UID runner isolation requires a writable cgroup v2 directory with cgroup.kill (set Delegate=yes in systemd or policy.runner.cgroup_dir, or pass --allow-no-cgroup for non-production tests)',
    );
  }

  const executeRun = async () => {
    const secretBuffers = new Map();
    const scrubberInputs = [];
    let payloadBuf = null;
    let dirCreated = false;
    let runCgroup = null;
    let reapError = null;
    let runResult;
    let runErr = null;

    const runNonce = randomBytes(16).toString('hex');
    const runDir = join(stagingRoot, `run-${runNonce}`);
    const runTmpDir = join(runDir, 'tmp');
    const stagedScript = join(runDir, 'script');

    try {
      if (dropUidDirect && poisonedRunnerUids.has(runnerUid)) {
        throw new Error(
          `runner uid ${runnerUid} is poisoned after failed process cleanup; refusing to execute until broker restart`,
        );
      }

      for (const secretRef of action.secrets ?? []) {
        let buf;
        if (secretsMap && secretsMap.has(secretRef)) {
          const raw = secretsMap.get(secretRef);
          buf = Buffer.isBuffer(raw) ? Buffer.from(raw) : Buffer.from(String(raw), 'utf8');
        } else if (vault) {
          const { entryName, fieldName } = parseSecretRef(secretRef);
          if (fieldName !== null) {
            if (typeof vault.getSecretFieldBuffer !== 'function') {
              throw new Error(`vault backend does not support field selector: ${secretRef}`);
            }
            buf = vault.getSecretFieldBuffer(entryName, fieldName);
          } else {
            buf = vault.getSecretBuffer(entryName);
          }
        } else {
          throw new Error(`no vault/secrets source available for secret: ${secretRef}`);
        }
        secretBuffers.set(secretRef, buf);
        scrubberInputs.push(buf);
      }

      ensureSafeStagingRoot(stagingRoot, {
        allowedOwnerUids: [currentUid, 0],
        mode: dropUidDirect ? 0o711 : 0o700,
      });
      if (dropUidDirect) {
        assertAncestorsTraversableForRunner(stagingRoot, runnerUid, runnerGid);
        if (activePlatform === 'linux' && cgroupRoot) {
          const stale = await reapStaleRunCgroups(cgroupRoot, teardownCgroup);
          if (!stale?.ok) {
            poisonedRunnerUids.add(runnerUid);
            try {
              await onSecurityAlert?.({
                type: 'runner-reap-failed',
                text: `SECURITY ALERT: Stale cgroup cleanup failed for runner UID ${runnerUid} (${stale?.error || 'unknown'}). Runner UID is poisoned until broker restart.`,
              });
            } catch (err) {
              // Ignore alert delivery failure.
              logMetadataOnly('script-runner', 'notice-failed', err);
            }
            throw new Error(
              `pre-run cgroup cleanup failed for runner uid ${runnerUid}: ${stale?.error || 'unknown error'}; runner uid poisoned`,
            );
          }
        } else {
          const preReap = await reapRunnerUid({ uid: runnerUid, currentUid, platform: activePlatform });
          if (!preReap?.ok) {
            poisonedRunnerUids.add(runnerUid);
            try {
              await onSecurityAlert?.({
                type: 'runner-reap-failed',
                text: `SECURITY ALERT: Pre-run cleanup failed for runner UID ${runnerUid} (${preReap?.error || 'unknown'}). Runner UID is poisoned until broker restart.`,
              });
            } catch (err) {
              // Ignore alert delivery failure.
              logMetadataOnly('script-runner', 'notice-failed', err);
            }
            throw new Error(
              `pre-run reap failed for runner uid ${runnerUid}: ${preReap?.error || 'unknown error'}; runner uid poisoned`,
            );
          }
        }
      }

      if (activePlatform === 'linux' && cgroupRoot) {
        const candCg = join(cgroupRoot, `run-${runNonce}`);
        if (dropUidDirect) {
          mkdirSync(candCg, { recursive: false, mode: 0o700 });
          if (!existsSync(join(candCg, 'cgroup.procs')) || !existsSync(join(candCg, 'cgroup.kill'))) {
            try { rmdirSync(candCg); } catch { /* ignore */ }
            throw new Error(`created cgroup ${candCg} lacks cgroup.procs or cgroup.kill`);
          }
          runCgroup = candCg;
        } else {
          try {
            mkdirSync(candCg, { recursive: false, mode: 0o700 });
            if (existsSync(join(candCg, 'cgroup.procs')) && existsSync(join(candCg, 'cgroup.kill'))) {
              runCgroup = candCg;
            } else {
              try { rmdirSync(candCg); } catch { /* ignore */ }
            }
          } catch {
            runCgroup = null;
          }
        }
      }

      mkdirSync(runDir, { recursive: false, mode: dropUidDirect ? 0o750 : 0o700 });
      dirCreated = true;
      mkdirSync(runTmpDir, { recursive: false, mode: 0o700 });

      const scriptFd = openSync(stagedScript, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o500);
      try {
        let off = 0;
        while (off < scriptBytes.length) {
          off += writeSync(scriptFd, scriptBytes, off, scriptBytes.length - off);
        }
      } finally {
        closeSync(scriptFd);
      }

      if (dropUidDirect) {
        const targetGid = runnerGid ?? runnerUid;
        chownSync(runDir, currentUid, targetGid);
        chmodSync(runDir, 0o750);
        chownSync(stagedScript, currentUid, targetGid);
        chmodSync(stagedScript, 0o550);
        // chmod first: after chown to the runner UID the broker is no longer the owner,
        // and a non-root broker (CAP_CHOWN without CAP_FOWNER) gets EPERM on chmod.
        chmodSync(runTmpDir, 0o700);
        chownSync(runTmpDir, runnerUid, targetGid);
      } else {
        chmodSync(runDir, 0o700);
        chmodSync(stagedScript, 0o500);
        chmodSync(runTmpDir, 0o700);
      }

      let launch = buildSetprivSpawnSpec({
        execTarget: bootPython,
        args: bootArgs,
        dropUid: dropUidDirect,
        uid: runnerUid,
        gid: runnerGid ?? runnerUid,
        platform: activePlatform,
      });
      if (activePlatform === 'linux' && runCgroup) {
        launch = wrapLaunchWithCgroup(launch, runCgroup, { python3Path });
      }
      if (activePlatform === 'linux') {
        launch = wrapLaunchCloseInheritedFds(launch, scriptFdNum, { python3Path });
      }

      const env = {
        PATH: actionSearchPath(activePlatform),
        HOME: runTmpDir,
        TMPDIR: runTmpDir,
        LANG: 'C.UTF-8',
      };

      const secretObj = Object.create(null);
      for (const [k, buf] of secretBuffers.entries()) {
        const valStr = buf.toString('utf8');
        Object.defineProperty(secretObj, k, {
          value: valStr,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        if (action.inject === 'env') {
          env[k] = valStr;
        }
      }

      if (action.inject === 'fd') {
        env.ANGELIA_SECRETS_FD = '3';
      }

      if (action.inject === 'stdin' || action.inject === 'fd') {
        payloadBuf = Buffer.from(JSON.stringify(secretObj) + '\n', 'utf8');
      }

      /** @type {import('node:child_process').StdioPipe[] | any[]} */
      const stdio = [action.inject === 'stdin' ? 'pipe' : 'ignore', 'pipe', 'pipe', 'pipe'];
      if (action.inject === 'fd') stdio.push('pipe');

      const startedAt = Date.now();
      const timeoutMs = (action.timeout_seconds ?? 60) * 1000;
      const maxOutputBytes = action.max_output_bytes ?? 65536;

      runResult = await new Promise((resolveRun, rejectRun) => {
        /** @type {any} */
        const child = spawn(launch.cmd, launch.spawnArgs, {
          cwd: runTmpDir,
          env,
          stdio,
          detached: true,
          ...(launch.useSpawnUidGid ? { uid: runnerUid, gid: runnerGid ?? runnerUid } : {}),
        });

        const stdoutScrubber = new RollingScrubber(scrubberInputs);
        const stderrScrubber = new RollingScrubber(scrubberInputs);
        const stdoutState = { text: '', truncated: false };
        const stderrState = { text: '', truncated: false };
        let timedOut = false;
        let settled = false;
        let killTimer = null;
        let postExitTimer = null;
        let settleDeadlineTimer = null;
        let exitCodeSeen = null;
        let exitSignalSeen = null;

        const killGroup = (sig) => {
          if (!child.pid) return;
          try {
            process.kill(-child.pid, sig);
          } catch {
            try { child.kill(sig); } catch { /* ignore */ }
          }
        };

        const finish = (code, signal) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (killTimer) clearTimeout(killTimer);
          if (postExitTimer) clearTimeout(postExitTimer);
          if (settleDeadlineTimer) clearTimeout(settleDeadlineTimer);
          appendCapped(stdoutState, stdoutScrubber.end(), maxOutputBytes);
          appendCapped(stderrState, stderrScrubber.end(), maxOutputBytes);
          const stdout = stdoutState.truncated ? `${stdoutState.text}\n[output truncated]` : stdoutState.text;
          const stderr = stderrState.truncated ? `${stderrState.text}\n[output truncated]` : stderrState.text;
          resolveRun({
            exitCode: code,
            signal: signal ?? null,
            timedOut,
            stdout,
            stderr,
            durationMs: Date.now() - startedAt,
          });
        };

        const timer = setTimeout(() => {
          timedOut = true;
          killGroup('SIGTERM');
          killTimer = setTimeout(() => {
            killGroup('SIGKILL');
            child.stdout?.destroy();
            child.stderr?.destroy();
          }, 1000);
          killTimer.unref?.();
          // Guarantee promise settlement even if cross-UID kill returns EPERM.
          settleDeadlineTimer = setTimeout(() => {
            child.stdout?.destroy();
            child.stderr?.destroy();
            finish(exitCodeSeen, exitSignalSeen ?? 'SIGKILL');
          }, 2000);
          settleDeadlineTimer.unref?.();
        }, timeoutMs);
        timer.unref?.();

        child.stdout?.on('data', (chunk) => {
          appendCapped(stdoutState, stdoutScrubber.push(chunk), maxOutputBytes);
        });
        child.stderr?.on('data', (chunk) => {
          appendCapped(stderrState, stderrScrubber.push(chunk), maxOutputBytes);
        });

        const scriptStream = child.stdio[scriptFdNum];
        if (scriptStream) {
          scriptStream.on('error', () => {
            // The bootstrap exits before reading only on a failure it reports itself.
          });
          scriptStream.end(scriptBytes);
        }

        if (payloadBuf) {
          const pipeStream = action.inject === 'stdin' ? child.stdin : child.stdio[3];
          if (pipeStream) {
            pipeStream.on('error', () => {
              // Child may exit before reading stdin/fd 3 (EPIPE).
            });
            pipeStream.end(payloadBuf, () => {
              zeroBuffer(payloadBuf);
            });
          } else {
            zeroBuffer(payloadBuf);
          }
        }

        child.on('exit', (code, signal) => {
          exitCodeSeen = code;
          exitSignalSeen = signal;
          // Reap any lingering grandchildren in the process group on exit.
          killGroup('SIGTERM');
          postExitTimer = setTimeout(() => {
            killGroup('SIGKILL');
            child.stdout?.destroy();
            child.stderr?.destroy();
            finish(exitCodeSeen, exitSignalSeen);
          }, 400);
          postExitTimer.unref?.();
        });

        child.on('error', (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (killTimer) clearTimeout(killTimer);
          if (postExitTimer) clearTimeout(postExitTimer);
          if (settleDeadlineTimer) clearTimeout(settleDeadlineTimer);
          rejectRun(err);
        });

        child.on('close', (code, signal) => {
          finish(code, signal);
        });
      });
    } catch (err) {
      runErr = err;
    } finally {
      zeroBuffer(payloadBuf);
      for (const buf of secretBuffers.values()) {
        zeroBuffer(buf);
      }
      secretBuffers.clear();
      let allowRmDir = true;
      if (runCgroup) {
        let cgRes;
        try {
          cgRes = await teardownCgroup(runCgroup);
        } catch (err) {
          cgRes = { ok: false, error: err?.message || String(err) };
        }
        if (!cgRes?.ok) {
          if (dropUidDirect) poisonedRunnerUids.add(runnerUid);
          allowRmDir = false;
          if (dropUidDirect) {
            try {
              await onSecurityAlert?.({
                type: 'runner-reap-failed',
                text: `SECURITY ALERT: Failed to verify cgroup teardown for runner UID ${runnerUid} (${cgRes?.error || 'unknown'}). Runner UID is poisoned until broker restart.`,
              });
            } catch (err) {
              // Ignore alert delivery failure.
              logMetadataOnly('script-runner', 'notice-failed', err);
            }
          }
          reapError = new Error(
            dropUidDirect
              ? `post-run cgroup teardown failed for runner uid ${runnerUid}: ${cgRes?.error || 'unknown error'}; runner uid poisoned`
              : `post-run cgroup teardown failed: ${cgRes?.error || 'unknown error'}`,
          );
        }
      } else if (dropUidDirect && dirCreated) {
        let reapRes;
        try {
          reapRes = await reapRunnerUid({ uid: runnerUid, currentUid, platform: activePlatform });
        } catch (err) {
          reapRes = { ok: false, error: err?.message || String(err) };
        }
        if (!reapRes?.ok) {
          poisonedRunnerUids.add(runnerUid);
          allowRmDir = false;
          try {
            await onSecurityAlert?.({
              type: 'runner-reap-failed',
              text: `SECURITY ALERT: Failed to verify runner UID ${runnerUid} cleanup (${reapRes?.error || 'unknown'}). Runner UID is poisoned until broker restart.`,
            });
          } catch (err) {
            // Ignore alert delivery failure.
            logMetadataOnly('script-runner', 'notice-failed', err);
          }
          reapError = new Error(
            `post-run reap failed for runner uid ${runnerUid}: ${reapRes?.error || 'unknown error'}; runner uid poisoned`,
          );
        }
      }
      if (dirCreated && allowRmDir) {
        try {
          rmSync(runDir, { recursive: true, force: true });
        } catch {
          // Never hide secret scrubbing errors or turn completed runs into 500 on cleanup failure.
        }
      }
    }
    if (runErr) {
      if (reapError) {
        throw new Error(`${runErr.message}; ${reapError.message}`);
      }
      throw runErr;
    }
    if (reapError) {
      throw reapError;
    }
    return runResult;
  };

  if (dropUidDirect) {
    return withRunnerUidLock(runnerUid, executeRun);
  }
  return executeRun();
}
