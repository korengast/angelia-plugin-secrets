// What the setup changed, written down before each change, so an error, Ctrl-C or a power cut can be undone.
// One folder per run: journal.json and the copies of the files as they were.

import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync, chownSync, closeSync, cpSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync,
  rmSync, rmdirSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, join } from 'node:path';

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/**
 * Whole or not at all, flushed. A link is replaced, never followed.
 * @param {string} path @param {string | Buffer} bytes @param {{ mode?: number, uid?: number, gid?: number }} [opts]
 */
export function writeFileWhole(path, bytes, { mode = 0o600, uid, gid } = {}) {
  const tmp = join(dirname(path), `.setup-${randomBytes(6).toString('hex')}.tmp`);
  const fd = openSync(tmp, 'wx', 0o600);
  try {
    writeFileSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    if (uid !== undefined && process.getuid?.() === 0) chownSync(tmp, uid, gid ?? uid);
    chmodSync(tmp, mode);
    renameSync(tmp, path);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

/**
 * When the process `pid` started, as a text that no later process with the same number has. null: it cannot be read.
 * @param {number} pid @param {string} [platform]
 */
export function startOf(pid, platform = process.platform) {
  try {
    if (platform === 'linux') {
      // The name of the program is in brackets and can hold anything; the start time is field 22.
      const ticks = readFileSync(`/proc/${pid}/stat`, 'utf8').split(')').pop()?.trim().split(' ')[19];
      return ticks ? `${readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()} ${ticks}` : null;
    }
    return execFileSync('/bin/ps', ['-o', 'lstart=', '-p', String(pid)], { env: { LC_ALL: 'C', TZ: 'UTC' }, encoding: 'utf8', timeout: 5000 }).trim() || null;
  } catch {
    return null;
  }
}

const statOf = (path) => lstatSync(path, { throwIfNoEntry: false });

export class Journal {
  constructor(dir, data) {
    this.dir = dir;
    this.data = data;
  }

  /** @param {string} root @param {{ now: Date, what: string }} opts */
  static start(root, { now, what }) {
    const made = [];
    for (let p = root; !existsSync(p); p = dirname(p)) made.unshift(p);
    mkdirSync(root, { recursive: true, mode: 0o700 });
    const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
    let dir = join(root, stamp);
    for (let n = 2; existsSync(dir); n++) dir = join(root, `${stamp}-${n}`);
    mkdirSync(dir, { mode: 0o700 });
    const j = new Journal(dir, { version: 1, what, state: 'running', pid: process.pid, started: startOf(process.pid), ops: made.map((path) => ({ op: 'dir', path })) });
    j.save();
    return j;
  }

  /** Oldest first. A folder without a readable journal is left alone. */
  static list(root) {
    let names;
    try {
      names = readdirSync(root).sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
    } catch {
      return [];
    }
    const out = [];
    for (const name of names) {
      try {
        const data = JSON.parse(readFileSync(join(root, name, 'journal.json'), 'utf8'));
        if (data?.version === 1 && Array.isArray(data.ops)) out.push(new Journal(join(root, name), data));
      } catch { /* not a journal */ }
    }
    return out;
  }

  save() {
    writeFileWhole(join(this.dir, 'journal.json'), `${JSON.stringify(this.data, null, 1)}\n`);
  }

  /** Before the change that it names. The returned object can get more fields later: call save() then. */
  add(op) {
    this.data.ops.push(op);
    this.save();
    return op;
  }

  finish() {
    this.data.state = 'done';
    this.save();
  }

  /** A folder, with all parents that are missing. */
  makeDir(path, mode = 0o700) {
    const missing = [];
    for (let p = path; !existsSync(p); p = dirname(p)) missing.unshift(p);
    for (const p of missing) {
      this.add({ op: 'dir', path: p });
      mkdirSync(p, { mode });
      chmodSync(p, mode);
    }
  }

  /**
   * Writes a file; the one that was there comes back on an undo.
   * @param {string} path @param {string | Buffer} content @param {{ mode?: number, uid?: number, gid?: number }} [opts]
   */
  writeFile(path, content, opts = {}) {
    const bytes = Buffer.from(/** @type {any} */ (content));
    const st = statOf(path);
    if (st && !st.isFile()) throw new Error(`${path} is not a plain file; move it away first`);
    /** @type {any} */
    const op = { op: 'file', path, after: sha256(bytes), before: null };
    if (st) {
      const old = readFileSync(path);
      const backup = `${this.data.ops.length}.bak`;
      writeFileWhole(join(this.dir, backup), old);
      op.before = { backup, sha256: sha256(old), mode: st.mode & 0o777, uid: st.uid, gid: st.gid };
    }
    this.add(op);
    // The owner's mode and account stay, unless the caller names others.
    writeFileWhole(path, bytes, { mode: opts.mode ?? op.before?.mode ?? 0o600, uid: opts.uid ?? op.before?.uid, gid: opts.gid ?? op.before?.gid });
  }

  /** Before something else (an installer) writes the file `path`: it comes back, or goes, on an undo. */
  keepFile(path) {
    const st = statOf(path);
    /** @type {any} */
    const op = { op: 'keep', path, before: null };
    if (st?.isFile()) {
      const backup = `${this.data.ops.length}.bak`;
      writeFileWhole(join(this.dir, backup), readFileSync(path));
      op.before = { backup, mode: st.mode & 0o777, uid: st.uid, gid: st.gid };
    } else if (st) {
      throw new Error(`${path} is not a plain file; move it away first`);
    }
    this.add(op);
  }

  /** Before something else replaces or removes the folder `path`. */
  keepTree(path) {
    const op = { op: 'tree', path, backup: null, ready: true };
    if (existsSync(path)) {
      op.backup = `${this.data.ops.length}.tree`;
      op.ready = false;
      this.add(op);
      cpSync(path, join(this.dir, op.backup), { recursive: true, verbatimSymlinks: true, preserveTimestamps: true });
      op.ready = true;
      this.save();
      return;
    }
    this.add(op);
  }
}

/** The changes that every system has. Each can run twice (a power cut). A text it returns is told to the owner. */
const COMMON = {
  dir({ path }) {
    try {
      rmdirSync(path);
    } catch { /* not empty, or gone */ }
  },
  file(op, { dir, journal, aside }) {
    const st = statOf(op.path);
    const now = st?.isFile() ? sha256(readFileSync(op.path)) : null;
    if (op.before && now === op.before.sha256) return undefined;
    if (!op.before && now === null) return op.kept && existsSync(op.kept) ? aside[op.path]?.(op.kept) : undefined;
    // null: the setup stopped before it wrote, and there was a file: it is as it was, or gone.
    if (now !== op.after && now !== null && aside[op.path]) {
      // A next setup makes this file itself, so it cannot stay; the owner's changes in it are not lost.
      for (let n = 1; !op.kept || existsSync(op.kept); n++) op.kept = `${op.path}.kept-${basename(dir)}${n > 1 ? `-${n}` : ''}`;
      journal.save();
      renameSync(op.path, op.kept);
      return aside[op.path](op.kept);
    }
    if (now !== op.after && now !== null) return `${op.path} was changed after the setup, so it stays as it is now`;
    if (!op.before) {
      rmSync(op.path, { force: true });
      return undefined;
    }
    writeFileWhole(op.path, readFileSync(join(dir, op.before.backup)), op.before);
    return undefined;
  },
  keep(op, { dir }) {
    if (op.before) writeFileWhole(op.path, readFileSync(join(dir, op.before.backup)), op.before);
    else rmSync(op.path, { force: true });
  },
  tree(op, { dir }) {
    if (!op.ready) return; // the copy was not complete, so nothing was changed yet
    if (!op.backup) {
      rmSync(op.path, { recursive: true, force: true });
      return;
    }
    const copy = join(dir, op.backup);
    if (!existsSync(copy)) return; // put back by an earlier try
    rmSync(op.path, { recursive: true, force: true });
    // Moved in one step where that works; a copy is made when the two are on different disks.
    try {
      renameSync(copy, op.path);
    } catch {
      cpSync(copy, op.path, { recursive: true, verbatimSymlinks: true, preserveTimestamps: true });
      rmSync(copy, { recursive: true, force: true });
    }
  },
};

/**
 * Undoes a run, the last change first. Then `settle` runs once (for example: accept the old table), the folder
 * of the run goes, and `after` runs (what must see the disk without it). A change that went back is not touched again
 * by a later try. A text that `settle` returns is told to the owner too. `aside`: files that go to another name when they were changed after the setup, each with what to tell the owner.
 * @param {Journal} journal
 * @param {{ handlers?: Record<string, (op: any, ctx: any) => any>, aside?: Record<string, (kept: string) => string>,
 *   settle?: (journal: Journal) => Promise<any>, after?: (journal: Journal) => Promise<any> }} [opts]
 * @returns {Promise<string[]>} what did not go back, one line each
 */
export async function undo(journal, { handlers = {}, aside = {}, settle, after } = {}) {
  const notes = [];
  journal.data.state = 'undoing';
  journal.data.pid = process.pid;
  journal.data.started = startOf(process.pid);
  journal.save();
  const all = { ...COMMON, ...handlers };
  let failed = false;
  for (const op of [...journal.data.ops].reverse()) {
    try {
      if (!op.undone) {
        op.note = await all[op.op]?.(op, { dir: journal.dir, journal, aside }) ?? undefined;
        op.undone = true;
        journal.save();
      }
      if (op.note) notes.push(op.note);
    } catch (err) {
      failed = true;
      notes.push(`${op.path ?? op.op}: ${err?.message ?? err}`);
    }
  }
  try {
    const note = await settle?.(journal);
    if (note) notes.push(note);
  } catch (err) {
    failed = true;
    notes.push(String(err?.message ?? err));
  }
  if (failed) {
    notes.push(`The copies of the earlier files are in ${journal.dir}. Run the setup with --undo to try again.`);
    return notes;
  }
  rmSync(journal.dir, { recursive: true, force: true });
  try {
    rmdirSync(dirname(journal.dir));
  } catch { /* other runs are in it */ }
  // Folders that this run made around its own journal are empty only now.
  for (const op of [...journal.data.ops].reverse()) if (op.op === 'dir') COMMON.dir(op);
  try {
    await after?.(journal);
  } catch (err) {
    notes.push(String(err?.message ?? err));
  }
  return notes;
}
