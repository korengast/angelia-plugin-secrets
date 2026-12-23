import { logMetadataOnly } from './fs-safe.mjs';
import { randomBytes } from 'node:crypto';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { basename, dirname, join } from 'node:path';
import {
  assertAbsoluteSafePath,
  verifyParentDirSafe,
} from './fs-safe.mjs';

const { O_APPEND, O_CREAT, O_EXCL, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, O_WRONLY } = constants;
const MAX_AUDIT_BYTES = 4 * 1024 * 1024;
const MAX_AUDIT_ARCHIVES = 16;
const MAX_REQUEST_TEXT = 4000;
const TAIL_READ_BYTES = 256 * 1024;

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function sanitizeText(val, maxLen = 200) {
  if (val === undefined || val === null) return undefined;
  let out = '';
  const str = String(val);
  for (let i = 0; i < str.length && out.length < maxLen; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) out += str[i];
    else out += ' ';
  }
  return out.trim();
}

export class AuditLogger {
  #logPath;
  #seqPath;
  #now;
  #maxBytes;
  #maxArchives;
  #reserveArchivesForCritical;
  #warnThresholdRatio;
  #onArchiveWarning;
  #archiveWarned = false;

  constructor(
    logPath,
    {
      now = () => Date.now(),
      maxBytes = MAX_AUDIT_BYTES,
      maxArchives = MAX_AUDIT_ARCHIVES,
      reserveArchivesForCritical = 2,
      warnThresholdRatio = 0.75,
      onArchiveWarning = null,
    } = {},
  ) {
    assertAbsoluteSafePath(logPath, 'auditLogPath');
    this.#logPath = logPath;
    this.#seqPath = `${logPath}.seq`;
    this.#now = now;
    this.#maxBytes = maxBytes;
    this.#maxArchives = maxArchives;
    this.#reserveArchivesForCritical = maxArchives >= 2
      ? Math.max(0, Math.min(reserveArchivesForCritical, maxArchives - 1))
      : 0;
    this.#warnThresholdRatio = warnThresholdRatio;
    this.#onArchiveWarning = onArchiveWarning;
  }

  get path() {
    return this.#logPath;
  }

  #scanArchives() {
    const dir = dirname(this.#logPath);
    const base = basename(this.#logPath);
    const archiveRe = new RegExp(`^${escapeRegExp(base)}\\.(\\d{4,})$`);
    const found = [];
    for (const entry of readdirSync(dir)) {
      const m = archiveRe.exec(entry);
      if (m) {
        found.push({ name: entry, seq: Number.parseInt(m[1], 10) });
      }
    }
    found.sort((a, b) => a.seq - b.seq);
    const maxSeq = found.length ? found[found.length - 1].seq : 0;
    return { count: found.length, maxSeq, names: found.map((f) => f.name) };
  }

  getArchiveStatus() {
    let archiveCount = 0;
    try {
      archiveCount = this.#scanArchives().count;
    } catch {
      archiveCount = 0;
    }
    let currentBytes = 0;
    try {
      const st = lstatSync(this.#logPath);
      if (!st.isSymbolicLink() && st.isFile()) {
        currentBytes = st.size;
      }
    } catch {
      currentBytes = 0;
    }
    return {
      archiveCount,
      maxArchives: this.#maxArchives,
      reservedForCritical: this.#reserveArchivesForCritical,
      currentBytes,
      maxBytes: this.#maxBytes,
    };
  }

  #readStoredMaxSeq() {
    let st;
    try {
      st = lstatSync(this.#seqPath);
    } catch (err) {
      if (err?.code === 'ENOENT') return 0;
      throw err;
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(`audit sequence file must be a regular non-symlink file: ${this.#seqPath}`);
    }
    if ((st.mode & 0o077) !== 0) {
      throw new Error(`audit sequence file permissions too permissive: ${(st.mode & 0o777).toString(8)}`);
    }
    const fd = openSync(this.#seqPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    try {
      const fdStat = fstatSync(fd);
      if (!fdStat.isFile()) {
        throw new Error(`audit sequence file is not regular: ${this.#seqPath}`);
      }
      const buf = Buffer.allocUnsafe(64);
      const n = readSync(fd, buf, 0, buf.length, 0);
      const raw = buf.toString('utf8', 0, n).trim();
      if (!raw) return 0;
      if (!/^\d+$/.test(raw)) {
        throw new Error(`corrupted audit sequence value in ${this.#seqPath}`);
      }
      const parsed = Number.parseInt(raw, 10);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        throw new Error(`out-of-range audit sequence value in ${this.#seqPath}`);
      }
      return parsed;
    } finally {
      closeSync(fd);
    }
  }

  #writeStoredMaxSeq(seq) {
    const tmpPath = `${this.#seqPath}.tmp.${process.pid}.${randomBytes(6).toString('hex')}`;
    const payload = Buffer.from(`${seq}\n`, 'utf8');
    const fd = openSync(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
    try {
      let off = 0;
      while (off < payload.length) {
        off += writeSync(fd, payload, off, payload.length - off);
      }
    } catch (err) {
      closeSync(fd);
      try { unlinkSync(tmpPath); } catch { /* ignore */ }
      throw err;
    }
    closeSync(fd);
    renameSync(tmpPath, this.#seqPath);
  }

  pruneArchives({ keep = 4 } = {}) {
    if (!Number.isInteger(keep) || keep < 0) {
      throw new Error(`keep must be a non-negative integer (got ${String(keep)})`);
    }
    verifyParentDirSafe(dirname(this.#logPath), { rejectGroupOrWorldWritable: true });
    const dir = dirname(this.#logPath);
    const { names } = this.#scanArchives();
    const toRemove = keep === 0 ? names : names.slice(0, Math.max(0, names.length - keep));
    let removed = 0;
    for (const name of toRemove) {
      const p = join(dir, name);
      const st = lstatSync(p);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new Error(`refusing to prune non-regular audit archive: ${p}`);
      }
      unlinkSync(p);
      removed += 1;
    }
    const remaining = names.length - removed;
    if (remaining < Math.ceil(this.#maxArchives * this.#warnThresholdRatio)) {
      this.#archiveWarned = false;
    }
    return { pruned: removed, remaining, maxArchives: this.#maxArchives };
  }

  #rotateCurrentLog() {
    const dir = dirname(this.#logPath);
    const base = basename(this.#logPath);
    const { count, maxSeq } = this.#scanArchives();
    const storedSeq = this.#readStoredMaxSeq();
    const effectiveMaxSeq = Math.max(maxSeq, storedSeq);
    if (count >= this.#maxArchives) {
      throw new Error(
        `audit log archive limit (${this.#maxArchives}) reached; refuse action until archives are pruned or archived off-host`,
      );
    }
    const nextSeq = effectiveMaxSeq + 1;
    const nextName = `${base}.${String(nextSeq).padStart(4, '0')}`;
    const nextPath = join(dir, nextName);
    let alreadyExists = true;
    try {
      lstatSync(nextPath);
    } catch (err) {
      if (err?.code === 'ENOENT') alreadyExists = false;
      else throw err;
    }
    if (alreadyExists) {
      throw new Error(`audit archive path already exists: ${nextPath}`);
    }
    this.#writeStoredMaxSeq(nextSeq);
    renameSync(this.#logPath, nextPath);
    const newCount = count + 1;
    if (
      !this.#archiveWarned &&
      typeof this.#onArchiveWarning === 'function' &&
      newCount >= Math.ceil(this.#maxArchives * this.#warnThresholdRatio)
    ) {
      this.#archiveWarned = true;
      try {
        this.#onArchiveWarning({ archiveCount: newCount, maxArchives: this.#maxArchives });
      } catch (err) {
        // Best-effort archive warning should not fail audit rotation.
        logMetadataOnly('audit', 'archive-warning-failed', err);
      }
    }
  }

  record(entry, { nonCritical = false, noRotate = false } = {}) {
    verifyParentDirSafe(dirname(this.#logPath), { rejectGroupOrWorldWritable: true });
    let currentSize = 0;
    let rotateNeeded = false;
    try {
      const existing = lstatSync(this.#logPath);
      if (existing.isSymbolicLink() || !existing.isFile()) {
        throw new Error(`audit log must be a plain regular file: ${this.#logPath}`);
      }
      currentSize = existing.size;
      if (!noRotate && currentSize >= this.#maxBytes) {
        rotateNeeded = true;
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err;
    }
    if (nonCritical) {
      const nonCriticalLimit = Math.max(0, this.#maxArchives - this.#reserveArchivesForCritical);
      if (rotateNeeded || (this.#reserveArchivesForCritical > 0 && currentSize >= Math.floor(this.#maxBytes / 2))) {
        const { count } = this.#scanArchives();
        if (count >= this.#maxArchives) return null;
        if (this.#reserveArchivesForCritical > 0 && count >= nonCriticalLimit) return null;
        if (rotateNeeded && count + 1 > nonCriticalLimit) return null;
      }
    }
    if (rotateNeeded) {
      this.#rotateCurrentLog();
    }

    const row = {
      ts: new Date(this.#now()).toISOString(),
      op: sanitizeText(entry.op, 64) || 'unknown',
      caller: sanitizeText(entry.caller, 64) || 'unknown',
      ...(entry.profile !== undefined ? { profile: sanitizeText(entry.profile, 64) } : {}),
      ...(entry.target !== undefined ? { target: sanitizeText(entry.target, 128) } : {}),
      ...(entry.approval !== undefined ? { approval: sanitizeText(entry.approval, 64) } : {}),
      verdict: sanitizeText(entry.verdict, 64) || 'unknown',
      ...(Number.isInteger(entry.exitCode) ? { exitCode: entry.exitCode } : {}),
      ...(entry.detail !== undefined ? { detail: sanitizeText(entry.detail, 200) } : {}),
      // What an approval message leaves out (approvals.mjs); the caller masks it.
      ...(entry.request !== undefined ? { request: sanitizeText(entry.request, MAX_REQUEST_TEXT) } : {}),
    };

    const line = Buffer.from(JSON.stringify(row) + '\n', 'utf8');
    const fd = openSync(this.#logPath, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW, 0o600);
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) throw new Error(`audit log is not a regular file: ${this.#logPath}`);
      if ((st.mode & 0o077) !== 0) {
        throw new Error(`audit log permissions too permissive: ${(st.mode & 0o777).toString(8)}`);
      }
      let offset = 0;
      while (offset < line.length) {
        offset += writeSync(fd, line, offset, line.length - offset);
      }
    } finally {
      closeSync(fd);
    }
    return row;
  }

  tail(limit = 50) {
    const cap = Math.max(1, Math.min(Number(limit) || 50, 500));
    let fd;
    try {
      fd = openSync(this.#logPath, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    } catch (err) {
      if (err?.code === 'ENOENT') return [];
      throw err;
    }
    let text = '';
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) {
        throw new Error(`refusing non-regular file: ${this.#logPath}`);
      }
      if ((st.mode & 0o007) !== 0) {
        throw new Error(`file ${this.#logPath} must not be world-accessible`);
      }
      if (st.size === 0) return [];
      const toRead = Math.min(st.size, TAIL_READ_BYTES);
      const startPos = Math.max(0, st.size - toRead);
      const buf = Buffer.allocUnsafe(toRead);
      let total = 0;
      while (total < toRead) {
        const n = readSync(fd, buf, total, toRead - total, startPos + total);
        if (n === 0) break;
        total += n;
      }
      text = buf.toString('utf8', 0, total);
      buf.fill(0);
      if (startPos > 0) {
        const firstNl = text.indexOf('\n');
        text = firstNl >= 0 ? text.slice(firstNl + 1) : '';
      }
    } finally {
      closeSync(fd);
    }
    const lines = text.split('\n').filter(Boolean);
    const slice = lines.slice(-cap);
    const out = [];
    for (const line of slice) {
      try {
        out.push(JSON.parse(line));
      } catch {
        // Ignore truncated last line if crashed mid-write.
      }
    }
    return out;
  }
}
