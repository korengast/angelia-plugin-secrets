import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  closeSync,
  constants,
  fchmodSync,
  fchownSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import * as fsp from 'node:fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

const { O_CREAT, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_WRONLY } = constants;

export const FS_FLAGS = Object.freeze({
  O_CREAT,
  O_EXCL,
  O_NOFOLLOW,
  O_NONBLOCK,
  O_RDONLY,
  O_WRONLY,
});

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function assertSafeObjectKey(key, label = 'key') {
  if (typeof key !== 'string' || !key.length || FORBIDDEN_KEYS.has(key)) {
    throw new Error(`forbidden ${label}: ${String(key)}`);
  }
}

export function assertAbsoluteSafePath(p, label = 'path') {
  if (typeof p !== 'string' || !p.length) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (p.includes('\0') || p.includes('\r') || p.includes('\n')) {
    throw new Error(`${label} contains forbidden control characters`);
  }
  if (!isAbsolute(p)) {
    throw new Error(`${label} must be an absolute path: ${p}`);
  }
  return p;
}

export function isInsidePath(candidate, root) {
  const rel = relative(root, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function resolveWithExistingAncestor(targetPath) {
  const normalized = resolve(targetPath);
  const tail = [];
  let cur = normalized;
  while (true) {
    try {
      const real = realpathSync(cur);
      return tail.length ? join(real, ...tail.reverse()) : real;
    } catch {
      const parent = dirname(cur);
      if (parent === cur) return normalized;
      tail.push(basename(cur));
      cur = parent;
    }
  }
}

export function assertNotInGitOrWorkspace(targetPath, workspaceDirs = [], { forbidGit = true } = {}) {
  assertAbsoluteSafePath(targetPath, 'targetPath');
  const candidates = new Set([resolve(targetPath), resolveWithExistingAncestor(targetPath)]);

  if (forbidGit) {
    for (const cand of candidates) {
      const parts = cand.split(sep).filter(Boolean);
      if (parts.includes('.git')) {
        throw new Error(`refusing path inside .git directory: ${targetPath}`);
      }
      let dir = cand;
      while (true) {
        const parent = dirname(dir);
        try {
          lstatSync(join(dir, '.git'));
          throw new Error(`refusing path inside git repository: ${targetPath}`);
        } catch (err) {
          if (err && err.code !== 'ENOENT' && err.code !== 'ENOTDIR' && err.code !== 'EACCES') {
            throw err;
          }
        }
        if (parent === dir) break;
        dir = parent;
      }
    }
  }

  for (const ws of workspaceDirs) {
    if (!ws || typeof ws !== 'string') continue;
    const wsResolved = resolveWithExistingAncestor(ws);
    for (const cand of candidates) {
      if (isInsidePath(cand, wsResolved) || isInsidePath(cand, resolve(ws))) {
        throw new Error(`refusing path inside workspace directory: ${targetPath}`);
      }
    }
  }
}

export function verifyParentDirSafe(dirPath, opts = {}) {
  assertAbsoluteSafePath(dirPath, 'parentDir');
  const st = lstatSync(dirPath);
  if (st.isSymbolicLink()) {
    throw new Error(`parent directory must not be a symbolic link: ${dirPath}`);
  }
  if (!st.isDirectory()) {
    throw new Error(`parent path is not a directory: ${dirPath}`);
  }
  if (Array.isArray(opts.allowedOwnerUids) && opts.allowedOwnerUids.length > 0) {
    if (!opts.allowedOwnerUids.includes(st.uid)) {
      throw new Error(`parent directory ${dirPath} has disallowed owner uid ${st.uid}`);
    }
  }
  if (opts.rejectGroupOrWorldWritable !== false && (st.mode & 0o022) !== 0) {
    throw new Error(`parent directory ${dirPath} must not be group- or world-writable`);
  }
  return st;
}

export function ensurePrivateDir(dirPath, mode = 0o700) {
  assertAbsoluteSafePath(dirPath, 'dirPath');
  let st;
  try {
    st = lstatSync(dirPath);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
    mkdirSync(dirPath, { recursive: false, mode });
    chmodSync(dirPath, mode);
    st = lstatSync(dirPath);
  }
  if (st.isSymbolicLink()) {
    throw new Error(`directory must not be a symbolic link: ${dirPath}`);
  }
  if (!st.isDirectory()) {
    throw new Error(`path is not a directory: ${dirPath}`);
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`directory ${dirPath} owner uid ${st.uid} does not match process uid`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(`directory ${dirPath} permissions are too open (${(st.mode & 0o777).toString(8)})`);
  }
  return st;
}

/** @param {any} dirPath @param {Record<string, any>} [opts1] */
export function ensureSafeStagingRoot(dirPath, { allowedOwnerUids, mode = 0o700 } = {}) {
  assertAbsoluteSafePath(dirPath, 'stagingRoot');
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const ownerUids = Array.isArray(allowedOwnerUids) && allowedOwnerUids.length > 0 ? allowedOwnerUids : [currentUid, 0];

  let st;
  try {
    st = lstatSync(dirPath);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
    mkdirSync(dirPath, { recursive: true, mode });
    st = lstatSync(dirPath);
  }

  verifyParentDirSafe(dirname(dirPath), {
    allowedOwnerUids: ownerUids,
    rejectGroupOrWorldWritable: true,
  });

  if (st.isSymbolicLink()) {
    throw new Error(`staging root must not be a symbolic link: ${dirPath}`);
  }
  if (!st.isDirectory()) {
    throw new Error(`staging root is not a directory: ${dirPath}`);
  }
  if (!ownerUids.includes(st.uid)) {
    throw new Error(`staging root ${dirPath} has disallowed owner uid ${st.uid}`);
  }
  if ((st.mode & 0o022) !== 0) {
    throw new Error(`staging root ${dirPath} must not be group- or world-writable`);
  }
  if ((st.mode & 0o777) !== mode) {
    chmodSync(dirPath, mode);
  }
  return lstatSync(dirPath);
}

export function readFileSafe(filePath, opts = {}) {
  assertAbsoluteSafePath(filePath, 'filePath');
  const maxBytes = opts.maxBytes ?? 1024 * 1024;
  const fd = openSync(filePath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`refusing non-regular file: ${filePath}`);
    }
    if (opts.requireSingleLink && st.nlink !== 1) {
      throw new Error(`refusing file with multiple hard links (nlink=${st.nlink}): ${filePath}`);
    }
    if (Array.isArray(opts.allowedOwnerUids) && opts.allowedOwnerUids.length > 0) {
      if (!opts.allowedOwnerUids.includes(st.uid)) {
        throw new Error(`file ${filePath} has disallowed owner uid ${st.uid}`);
      }
    }
    if (opts.rejectGroupWrite && (st.mode & 0o020) !== 0) {
      throw new Error(`file ${filePath} must not be group-writable`);
    }
    if (opts.rejectGroupAccess && (st.mode & 0o070) !== 0) {
      throw new Error(`file ${filePath} must not be group-accessible`);
    }
    if (opts.rejectWorldAccess && (st.mode & 0o007) !== 0) {
      throw new Error(`file ${filePath} must not be world-accessible`);
    }

    const chunks = [];
    let total = 0;
    const scratch = Buffer.allocUnsafe(65536);
    while (true) {
      const n = readSync(fd, scratch, 0, scratch.length, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) {
        throw new Error(`file ${filePath} exceeds maximum size of ${maxBytes} bytes`);
      }
      chunks.push(Buffer.from(scratch.subarray(0, n)));
    }
    scratch.fill(0);
    return { bytes: Buffer.concat(chunks, total), stat: st };
  } finally {
    closeSync(fd);
  }
}

export function writeFileAtomicSafe(filePath, data, opts = {}) {
  assertAbsoluteSafePath(filePath, 'filePath');
  if (filePath.split('/').includes('..')) {
    throw new Error(`refusing path with .. segment: ${filePath}`);
  }
  if (opts.forbidGit !== false) {
    assertNotInGitOrWorkspace(filePath, opts.workspaceDirs ?? []);
  }

  const mode = opts.mode ?? 0o600;
  const dir = dirname(filePath);
  const pStat1 = verifyParentDirSafe(dir, {
    allowedOwnerUids: opts.allowedParentOwnerUids,
    rejectGroupOrWorldWritable: opts.rejectGroupOrWorldWritable ?? true,
  });

  try {
    const existing = lstatSync(filePath);
    if (existing.isSymbolicLink()) {
      throw new Error(`refusing to overwrite symbolic link: ${filePath}`);
    }
    if (!existing.isFile()) {
      throw new Error(`refusing to overwrite non-regular file: ${filePath}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const tmpPath = join(dir, `.tmp-${basename(filePath)}-${randomBytes(8).toString('hex')}`);
  let fd = -1;
  let tmpCreated = false;
  try {
    fd = openSync(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    tmpCreated = true;
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSync(fd, buf, offset, buf.length - offset);
      if (written <= 0) throw new Error(`short write on ${tmpPath}`);
      offset += written;
    }
    if (opts.uid !== undefined || opts.gid !== undefined) {
      fchownSync(fd, opts.uid ?? -1, opts.gid ?? -1);
    }
    fchmodSync(fd, mode);
    fsyncSync(fd);
    closeSync(fd);
    fd = -1;

    const pStat2 = lstatSync(dir);
    if (pStat2.isSymbolicLink() || pStat2.dev !== pStat1.dev || pStat2.ino !== pStat1.ino) {
      throw new Error(`parent directory changed during atomic write: ${dir}`);
    }
    try {
      const existing2 = lstatSync(filePath);
      if (existing2.isSymbolicLink() || !existing2.isFile()) {
        throw new Error(`target became unsafe during atomic write: ${filePath}`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }

    if (opts.exclusive) {
      // link(2) fails with EEXIST when the target exists, so two writers
      // can never replace each other's file. The tmp name goes at once, so
      // the target never stays with two links (readers require one).
      linkSync(tmpPath, filePath);
      unlinkSync(tmpPath);
      tmpCreated = false;
    } else {
      renameSync(tmpPath, filePath);
      tmpCreated = false;
    }

    try {
      const dirFd = openSync(dir, O_RDONLY | O_NOFOLLOW);
      try {
        fsyncSync(dirFd);
      } finally {
        closeSync(dirFd);
      }
    } catch {
      // Directory fsync is unsupported on some filesystems.
    }
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
    if (tmpCreated) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Async twin of writeFileAtomicSafe with the same checks. The data write and
 * the fsync calls run off the event loop (fsync costs about 100 ms on macOS),
 * so a broker inside the Angelia daemon (Mode A) does not block other chats.
 */
export async function writeFileAtomicSafeAsync(filePath, data, opts = {}) {
  assertAbsoluteSafePath(filePath, 'filePath');
  if (filePath.split('/').includes('..')) {
    throw new Error(`refusing path with .. segment: ${filePath}`);
  }
  if (opts.forbidGit !== false) {
    assertNotInGitOrWorkspace(filePath, opts.workspaceDirs ?? []);
  }

  const mode = opts.mode ?? 0o600;
  const dir = dirname(filePath);
  const pStat1 = verifyParentDirSafe(dir, {
    allowedOwnerUids: opts.allowedParentOwnerUids,
    rejectGroupOrWorldWritable: opts.rejectGroupOrWorldWritable ?? true,
  });

  try {
    const existing = lstatSync(filePath);
    if (existing.isSymbolicLink()) {
      throw new Error(`refusing to overwrite symbolic link: ${filePath}`);
    }
    if (!existing.isFile()) {
      throw new Error(`refusing to overwrite non-regular file: ${filePath}`);
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), 'utf8');
  const tmpPath = join(dir, `.tmp-${basename(filePath)}-${randomBytes(8).toString('hex')}`);
  let fh = null;
  let tmpCreated = false;
  try {
    fh = await fsp.open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    tmpCreated = true;
    let offset = 0;
    while (offset < buf.length) {
      const { bytesWritten } = await fh.write(buf, offset, buf.length - offset);
      if (bytesWritten <= 0) throw new Error(`short write on ${tmpPath}`);
      offset += bytesWritten;
    }
    if (opts.uid !== undefined || opts.gid !== undefined) {
      await fh.chown(opts.uid ?? -1, opts.gid ?? -1);
    }
    await fh.chmod(mode);
    await fh.sync();
    await fh.close();
    fh = null;

    const pStat2 = lstatSync(dir);
    if (pStat2.isSymbolicLink() || pStat2.dev !== pStat1.dev || pStat2.ino !== pStat1.ino) {
      throw new Error(`parent directory changed during atomic write: ${dir}`);
    }
    try {
      const existing2 = lstatSync(filePath);
      if (existing2.isSymbolicLink() || !existing2.isFile()) {
        throw new Error(`target became unsafe during atomic write: ${filePath}`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }

    if (opts.exclusive) {
      // link(2) fails with EEXIST when the target exists, so two writers
      // can never replace each other's file. The tmp name goes at once, so
      // the target never stays with two links (readers require one).
      linkSync(tmpPath, filePath);
      unlinkSync(tmpPath);
      tmpCreated = false;
    } else {
      renameSync(tmpPath, filePath);
      tmpCreated = false;
    }

    try {
      const dirFh = await fsp.open(dir, O_RDONLY | O_NOFOLLOW);
      try {
        await dirFh.sync();
      } finally {
        await dirFh.close();
      }
    } catch {
      // Directory fsync is unsupported on some filesystems.
    }
  } finally {
    if (fh) {
      try {
        await fh.close();
      } catch {
        // ignore
      }
    }
    if (tmpCreated) {
      try {
        await fsp.unlink(tmpPath);
      } catch {
        // ignore
      }
    }
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

/** What is at `lockPath` now: `id` is another one for each lock that was ever there. Throws ENOENT when there is none. */
function readLock(lockPath) {
  const st = lstatSync(lockPath);
  if (st.isSymbolicLink()) throw new Error(`lock path must not be a symbolic link: ${lockPath}`);
  const { bytes } = readFileSafe(lockPath, { maxBytes: 4096 });
  let parsed = null;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    // Not written yet, or damaged: only its age counts.
  }
  return { st, parsed, id: lockId(st, bytes) };
}

// With its random text a lock is itself, and its time does not count: a network disk can change that later. A lock that is
// not written yet, or is of an older version, has only its time to tell it from the next one at the same place.
const lockId = (st, bytes) => createHash('sha256').update(`${st.dev}:${st.ino}:${/"nonce":"[0-9a-f]{16}"\}\n$/.test(bytes.toString('latin1')) ? '' : st.mtimeMs}:`).update(bytes).digest('hex').slice(0, 16);

function isLockStale({ st, parsed }, staleMs) {
  const nowMs = Date.now();
  const rawCreatedAt = typeof parsed?.createdAt === 'number' && Number.isFinite(parsed.createdAt) ? parsed.createdAt : st.mtimeMs;
  if (rawCreatedAt > nowMs + 5_000 || st.mtimeMs > nowMs + 5_000) return true;
  if (nowMs - Math.min(rawCreatedAt, st.mtimeMs, nowMs) > staleMs) return true;
  return Boolean(parsed) && Number.isInteger(parsed.pid) && !isPidAlive(parsed.pid);
}

/** Creates the lock file `path`; throws EEXIST when there is one. Returns its id. */
function writeLock(path) {
  const fd = openSync(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
  try {
    const meta = Buffer.from(JSON.stringify({ pid: process.pid, createdAt: Date.now(), nonce: randomBytes(8).toString('hex') }) + '\n', 'utf8');
    writeSync(fd, meta, 0, meta.length);
    fsyncSync(fd);
    return lockId(fstatSync(fd), meta);
  } finally {
    closeSync(fd);
  }
}

const claimPath = (lockPath, id, n) => `${lockPath}.${id}.${n}`;
/** For the tests: the claim on the lock that is there now. */
export const claimPathOf = (lockPath, n) => claimPath(lockPath, readLock(lockPath).id, n);

/**
 * Removes the lock `id`, and no other. A check of the path and an unlink of the path are two steps, so only one process
 * may do them for one lock: the one that made the claim file, whose name holds the id. A claim of a dead process is
 * followed by the next number, never removed first.
 * @returns {boolean} false: another process is at it
 */
function removeLock(lockPath, id, staleMs) {
  for (let n = 0; n < 100; n++) {
    try {
      writeLock(claimPath(lockPath, id, n));
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        // Longer than for the lock: the claim is held for a moment only, and its owner can wake up late.
        if (isLockStale(readLock(claimPath(lockPath, id, n)), staleMs * 10)) continue;
      } catch (readErr) {
        if (readErr?.code !== 'ENOENT') throw readErr;
      }
      return false;
    }
    try {
      if (readLock(lockPath).id === id) unlinkSync(lockPath);
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    } finally {
      for (let k = 0; k <= n; k++) rmSync(claimPath(lockPath, id, k), { force: true });
    }
    return true;
  }
  return false;
}

export async function acquireFileLock(lockPath, opts = {}) {
  assertAbsoluteSafePath(lockPath, 'lockPath');
  const timeoutMs = opts.timeoutMs ?? 5000;
  const staleMs = opts.staleMs ?? 60_000;
  const pollMs = opts.pollMs ?? 25;
  verifyParentDirSafe(dirname(lockPath), { rejectGroupOrWorldWritable: true });

  const deadline = Date.now() + timeoutMs;
  while (true) {
    try {
      const id = writeLock(lockPath);
      let released = false;
      return {
        release() {
          if (released) return;
          released = true;
          try {
            // false: it was too old, and another process is taking it away.
            removeLock(lockPath, id, staleMs);
          } catch (err) {
            // No claim can be made (a full disk): the lock must still go, or the vault waits for its age.
            try {
              if (readLock(lockPath).id === id) unlinkSync(lockPath);
            } catch (readErr) {
              if (readErr?.code !== 'ENOENT') throw err;
            }
          }
        },
      };
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;

      // Check whether existing lock is stale or owned by a dead PID.
      let removedStale = false;
      try {
        const found = readLock(lockPath);
        if (isLockStale(found, staleMs)) removedStale = removeLock(lockPath, found.id, staleMs);
      } catch (readErr) {
        if (readErr?.code === 'ENOENT') removedStale = true;
        else if (readErr instanceof Error && readErr.message.includes('symbolic link')) throw readErr;
      }

      if (removedStale) continue;
      if (Date.now() >= deadline) {
        throw new Error(`timed out acquiring file lock: ${lockPath}`);
      }
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }
}

const UNIX_IDENT_RE = /^[a-z_][a-z0-9_-]{0,31}[$]?$/;

export function resolveUserGroupIds(username) {
  if (typeof username !== 'string' || !UNIX_IDENT_RE.test(username)) {
    throw new Error(`invalid unix username: ${String(username)}`);
  }
  const out = execFileSync('id', ['-G', username], {
    env: { PATH: '/usr/bin:/bin' },
    encoding: 'utf8',
    timeout: 3000,
  });
  const gids = new Set();
  for (const tok of String(out).trim().split(/\s+/)) {
    if (!tok) continue;
    const gid = Number.parseInt(tok, 10);
    if (Number.isInteger(gid) && gid >= 0) {
      gids.add(gid);
    }
  }
  if (gids.size === 0) {
    throw new Error(`could not resolve group ids for user "${username}"`);
  }
  return gids;
}

export function resolveGroupGid(groupName) {
  if (typeof groupName !== 'string' || !UNIX_IDENT_RE.test(groupName)) {
    throw new Error(`invalid unix group name: ${String(groupName)}`);
  }
  try {
    const etcGroup = readFileSync('/etc/group', 'utf8');
    for (const line of etcGroup.split('\n')) {
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(':');
      if (parts[0] === groupName && parts.length >= 3) {
        const gid = Number.parseInt(parts[2], 10);
        if (Number.isInteger(gid) && gid >= 0) return gid;
      }
    }
  } catch {
    // Fall back to OS lookup below.
  }
  try {
    const out = execFileSync('getent', ['group', groupName], {
      env: { PATH: '/usr/bin:/bin' },
      encoding: 'utf8',
      timeout: 5000,
    });
    const gid = Number.parseInt(out.trim().split(':')[2] ?? '', 10);
    if (Number.isInteger(gid) && gid >= 0) return gid;
  } catch {
    // Fall back on non-getent platforms (e.g. macOS).
  }
  if (process.platform === 'darwin') {
    const out = execFileSync('dscl', ['.', '-read', `/Groups/${groupName}`, 'PrimaryGroupID'], {
      env: { PATH: '/usr/bin:/bin' },
      encoding: 'utf8',
      timeout: 5000,
    });
    const m = /PrimaryGroupID:\s*(\d+)/.exec(out);
    if (m) {
      const gid = Number.parseInt(m[1], 10);
      if (Number.isInteger(gid) && gid >= 0) return gid;
    }
  }
  throw new Error(`could not resolve unix group gid for "${groupName}"`);
}

export function resolveUserIds(username) {
  if (typeof username !== 'string' || !UNIX_IDENT_RE.test(username)) {
    throw new Error(`invalid unix username: ${String(username)}`);
  }
  try {
    const etcPasswd = readFileSync('/etc/passwd', 'utf8');
    for (const line of etcPasswd.split('\n')) {
      if (!line || line.startsWith('#')) continue;
      const parts = line.split(':');
      if (parts[0] === username && parts.length >= 4) {
        const uid = Number.parseInt(parts[2], 10);
        const gid = Number.parseInt(parts[3], 10);
        if (Number.isInteger(uid) && uid >= 0 && Number.isInteger(gid) && gid >= 0) {
          return { uid, gid };
        }
      }
    }
  } catch {
    // Fall back to `id` command.
  }
  const uidOut = execFileSync('id', ['-u', username], {
    env: { PATH: '/usr/bin:/bin' },
    encoding: 'utf8',
    timeout: 5000,
  });
  const gidOut = execFileSync('id', ['-g', username], {
    env: { PATH: '/usr/bin:/bin' },
    encoding: 'utf8',
    timeout: 5000,
  });
  const uid = Number.parseInt(String(uidOut).trim(), 10);
  const gid = Number.parseInt(String(gidOut).trim(), 10);
  if (!Number.isInteger(uid) || uid < 0 || !Number.isInteger(gid) || gid < 0) {
    throw new Error(`could not resolve uid/gid for user "${username}"`);
  }
  return { uid, gid };
}

/**
 * One stderr line for a failure that is handled but must not vanish (an
 * audit write, a notice, a cleanup). It carries the place, the event and the
 * error code or class only, never a message (a message can hold a value).
 */
export function logMetadataOnly(where, event, err) {
  const code = typeof err?.code === 'string' && /^[A-Z0-9_]{1,32}$/.test(err.code) ? err.code : null;
  const kind = err?.constructor?.name && /^[A-Za-z]{1,40}$/.test(err.constructor.name) ? err.constructor.name : 'Error';
  try {
    process.stderr.write(`angelia-secrets: ${where} ${event} (${code ?? kind})\n`);
  } catch {
    // stderr is closed: nothing else can be done.
  }
}
