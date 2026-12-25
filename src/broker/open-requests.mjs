// The requests that wait for the owner or run now, on disk, so that a broker which starts again (also after a crash)
// can say which ones it lost, and how often each profile was asked in its own chat in the last day. For these two only:
// nothing is approved, run or asked again from this file. It holds no argument, no code and no secret.

import { existsSync } from 'node:fs';
import { assertAbsoluteSafePath, assertNotInGitOrWorkspace, readFileSafe, writeFileAtomicSafe } from './security/fs-safe.mjs';

const MAX_RECORDS = 256;
/** After a longer stop nobody waits for the line any more. */
const KEEP_MS = 48 * 3_600_000;

/** `here`: it was asked in the chat of the agent itself, so that chat may read about it. */
/** @typedef {{ id: string, profile: string, chatKey: string, action: string, createdAt: number, started: boolean, here: boolean }} OpenRequest */

/** Owner-only file (0600) in the broker's state folder. Without a path it lives in memory only. */
export class OpenRequestStore {
  #path;
  #opts;
  #now;
  /** @type {Map<string, OpenRequest>} */
  #open = new Map();
  /** @type {Record<string, number[]>} */
  #asked = {};

  constructor(path = null, { workspaceDirs = [], forbidGit = true, now = () => Date.now() } = {}) {
    if (path !== null) {
      assertAbsoluteSafePath(path, 'openRequestStorePath');
      assertNotInGitOrWorkspace(path, workspaceDirs, { forbidGit });
    }
    this.#path = path;
    this.#opts = { mode: 0o600, forbidGit, workspaceDirs };
    this.#now = now;
  }

  /** What an earlier broker left. Returns null, or why the file cannot be read (the next change replaces it). */
  load() {
    this.#open.clear();
    this.#asked = {};
    if (this.#path === null || !existsSync(this.#path)) return null;
    try {
      const { bytes } = readFileSafe(this.#path, {
        maxBytes: 1024 * 1024,
        allowedOwnerUids: typeof process.getuid === 'function' ? [process.getuid()] : undefined,
        requireSingleLink: true,
        rejectGroupAccess: true,
        rejectWorldAccess: true,
      });
      const doc = JSON.parse(bytes.toString('utf8'));
      if (doc?.version !== 1 || !Array.isArray(doc.requests)) throw new Error('unknown form');
      for (const r of doc.requests) {
        if (!/^[0-9a-f]{32}$/.test(r?.id) || ['profile', 'chatKey', 'action'].some((k) => typeof r[k] !== 'string') || !Number.isFinite(r.createdAt)) throw new Error('damaged record');
        if (this.#now() - r.createdAt > KEEP_MS) continue;
        this.#open.set(r.id, { id: r.id, profile: r.profile, chatKey: r.chatKey, action: r.action, createdAt: r.createdAt, started: r.started === true, here: r.here === true });
      }
      const asked = doc.asked ?? {};
      if (typeof asked !== 'object' || Array.isArray(asked) || Object.values(asked).some((x) => !Array.isArray(x) || !x.every(Number.isFinite))) throw new Error('damaged count');
      this.#asked = asked;
      return null;
    } catch (err) {
      this.#open.clear();
      return err instanceof SyntaxError ? 'not JSON' : err?.message || 'read failed';
    }
  }

  list() {
    return [...this.#open.values()].map((r) => ({ ...r }));
  }

  /** Profile -> the times it was asked in its own chat. */
  asked() {
    return this.#asked;
  }

  /** The four below throw when the file cannot be written; the change then holds in memory. `asked`: the new times. */
  add({ id, profile, chatKey, action, createdAt, here }, asked = this.#asked) {
    this.#asked = asked;
    this.#open.set(id, { id, profile, chatKey: chatKey ?? '', action, createdAt, started: false, here });
    while (this.#open.size > MAX_RECORDS) this.#open.delete(this.#open.keys().next().value);
    this.#save();
  }

  start(id) {
    const r = this.#open.get(id);
    if (!r) throw new Error('there is no record of this request');
    if (r.started) return;
    r.started = true;
    this.#save();
  }

  notHere(id, asked = this.#asked) {
    this.#asked = asked;
    const r = this.#open.get(id);
    if (!r?.here) return;
    r.here = false;
    this.#save();
  }

  remove(ids) {
    if (ids.filter((id) => this.#open.delete(id)).length > 0) this.#save();
  }

  #save() {
    if (this.#path === null) return;
    writeFileAtomicSafe(this.#path, `${JSON.stringify({ version: 1, requests: [...this.#open.values()], asked: this.#asked }, null, 1)}\n`, this.#opts);
  }
}
