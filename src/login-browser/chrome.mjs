// One clean Chrome for one login: a new profile in a private folder, driven over
// --remote-debugging-pipe (two file descriptors that only this process holds; never a port).
// The password goes to the page over that pipe, so it is never in argv, in the environment or in
// a file that this code writes.
import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensurePrivateDir, logMetadataOnly } from '../broker/security/fs-safe.mjs';
import { isTooCostlyJson } from './json-limit.mjs';
import { LoginError } from './request.mjs';

const PROFILE_PREFIX = 'login-';
const MAX_MESSAGE_BYTES = 128 * 1024 * 1024;

export const CHROME_FLAGS = Object.freeze([
  '--headless=new',
  '--remote-debugging-pipe',
  '--no-first-run',
  '--no-default-browser-check',
  '--password-store=basic',
  '--disable-extensions',
  '--disable-component-extensions-with-background-pages',
  '--disable-default-apps',
  '--disable-component-update',
  '--disable-background-networking',
  '--disable-sync',
  '--disable-domain-reliability',
  '--no-pings',
  '--disable-breakpad',
  '--disable-crash-reporter',
  '--disable-gpu',
  '--disable-save-password-bubble',
  // BackForwardCache would keep the filled login page alive behind the "back" button.
  '--disable-features=BackForwardCache,Translate,MediaRouter,OptimizationHints',
  '--lang=en-US',
  '--window-size=1280,900',
]);

// The password manager and its leak check (which asks Google about typed passwords) stay off.
const PREFERENCES = {
  credentials_enable_service: false,
  credentials_enable_autosignin: false,
  profile: { password_manager_enabled: false, password_manager_leak_detection: false },
  autofill: { profile_enabled: false, credit_card_enabled: false },
  search: { suggest_enabled: false },
  translate: { enabled: false },
  // A PDF is a download, not a page of Chrome's own viewer (an extension).
  plugins: { always_open_pdf_externally: true },
};

/** Splits a byte stream into NUL-ended JSON messages. Over `maxBytes`, or with too many parts: onTooLarge gets the first bytes. */
export class NulFrames {
  #parts = [];
  #size = 0;
  #skipping = false;
  constructor(maxBytes, onMessage, onTooLarge) {
    this.maxBytes = maxBytes;
    this.onMessage = onMessage;
    this.onTooLarge = onTooLarge;
  }
  /** @param {Buffer} chunk */
  feed(chunk) {
    let rest = chunk;
    for (let i = rest.indexOf(0); i >= 0; i = rest.indexOf(0)) {
      this.#add(rest.subarray(0, i));
      rest = rest.subarray(i + 1);
      const one = this.#skipping ? null : Buffer.concat(this.#parts);
      this.#parts = [];
      this.#size = 0;
      this.#skipping = false;
      if (one === null) continue;
      if (isTooCostlyJson(one)) this.onTooLarge(one.subarray(0, 200).toString('latin1'));
      else this.onMessage(one.toString('utf8'));
    }
    if (rest.length) this.#add(rest);
  }
  #add(bytes) {
    if (this.#skipping) return;
    this.#parts.push(bytes);
    this.#size += bytes.length;
    if (this.#size <= this.maxBytes) return;
    const start = Buffer.concat(this.#parts.slice(0, 2)).subarray(0, 200).toString('latin1');
    this.#skipping = true;
    this.#parts = [];
    this.onTooLarge(start);
  }
}

/** CDP over two streams: NUL-ended JSON. Errors carry a fixed code, never the browser's text. */
export class CdpPipe {
  #input;
  #output;
  #frames;
  #nextId = 0;
  #waiting = new Map();
  #listeners = new Set();
  closed = false;
  /** Clear each command's bytes after they are written: one of them has the password. */
  wipe = false;

  constructor(input, output) {
    this.#input = input;
    this.#output = output;
    this.#frames = new NulFrames(MAX_MESSAGE_BYTES, (raw) => this.#message(raw), (start) => this.#tooLarge(start));
    input.on('error', () => this.close());
    output.on('error', () => this.close());
    output.on('close', () => this.close());
    output.on('data', (d) => this.#frames.feed(d));
  }

  #message(raw) {
    let m;
    try { m = JSON.parse(raw); } catch { this.close(); return; }
    if (m.id === undefined) {
      for (const f of this.#listeners) f(m);
      return;
    }
    const done = this.#waiting.get(m.id);
    this.#waiting.delete(m.id);
    done?.(m);
  }

  /** The answer to a command: only that command fails. An event: it is lost. */
  #tooLarge(start) {
    const id = Number(/^\{"id":(\d+)[,}]/.exec(start)?.[1]);
    const done = this.#waiting.get(id);
    this.#waiting.delete(id);
    done?.({ error: { code: -32000, message: 'the answer is too large' } });
  }

  set maxMessageBytes(n) { this.#frames.maxBytes = n; }

  /**
   * One command without a time limit. `done` gets { result } or { error }, in the order of the browser's
   * messages (a promise would let a later event pass its answer), or { closed: true }. Returns the
   * function that forgets it.
   * @param {(m: any) => void} done
   */
  request(method, params, sessionId, done) {
    if (this.closed) { done({ closed: true }); return () => {}; }
    const id = ++this.#nextId;
    const line = Buffer.from(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`);
    this.#waiting.set(id, done);
    this.#input.write(line, () => { if (this.wipe) line.fill(0); });
    return () => this.#waiting.delete(id);
  }

  /** @returns {Promise<any>} */
  send(method, params = {}, sessionId = undefined, timeoutMs = 15_000) {
    return new Promise((resolve, reject) => {
      let timer = null;
      const forget = this.request(method, params, sessionId, (m) => {
        clearTimeout(timer);
        if (m.closed) reject(new LoginError('browser_closed'));
        else if (m.error) reject(new CdpError());
        else resolve(m.result);
      });
      if (this.closed) return;
      timer = setTimeout(() => {
        forget();
        reject(new LoginError('timeout'));
      }, timeoutMs);
    });
  }

  /** Listen to every event. Returns the function that stops it. */
  on(listener) {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  /** Stop and start reading what the browser says, for a client that is slower than the browser. */
  pause() { this.#output.pause(); }
  resume() { this.#output.resume(); }
  /** Does the browser read slower than we write? Then `ready` runs when it has caught up. */
  waitToWrite(ready) {
    if (this.closed || !this.#input.writableNeedDrain) return false;
    this.#input.once('drain', ready);
    return true;
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.#output.resume(); // so that its end is seen
    const waiting = [...this.#waiting.values()];
    this.#waiting.clear();
    for (const done of waiting) done({ closed: true });
    this.#listeners.clear();
  }
}

/** The browser refused one command (for example: the page moved on). Callers decide what it means. */
export class CdpError extends Error {
  constructor() {
    super('cdp command refused');
    this.name = 'CdpError';
  }
}

const liveProfiles = new Set();

/**
 * Removes the profiles that no running browser uses: after a crash, or when an earlier removal failed.
 * Returns how many are still there.
 */
export function sweepProfiles(workDir) {
  ensurePrivateDir(workDir);
  let left = 0;
  for (const name of readdirSync(workDir)) {
    const dir = join(workDir, name);
    if (!name.startsWith(PROFILE_PREFIX) || liveProfiles.has(dir)) continue;
    try {
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
    } catch (err) {
      left++;
      logMetadataOnly('login-browser', 'old-profile-not-removed', err);
    }
  }
  return left;
}

/** Starts Chrome with a new profile. `close()` kills it and removes the profile; it never throws. */
export async function launchChrome({ bin, workDir, extraFlags = [], startTimeoutMs = 30_000 }) {
  ensurePrivateDir(workDir);
  const dir = mkdtempSync(join(workDir, PROFILE_PREFIX));
  liveProfiles.add(dir);
  chmodSync(dir, 0o700);
  let child = null;
  let cdp = null;
  let exited = Promise.resolve();
  let closing = null;
  const close = () => (closing ??= (async () => {
    cdp?.close();
    if (child?.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already gone */ }
      await Promise.race([exited, new Promise((r) => setTimeout(r, 5000).unref())]);
    }
    liveProfiles.delete(dir); // if the removal fails, the next login has to see this profile
    // Chrome's helper processes end a moment after the browser; they may still write.
    for (let i = 0; i < 20; i++) {
      try {
        rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    logMetadataOnly('login-browser', 'profile-not-removed', new Error());
  })());

  try {
    const sub = (name) => {
      const p = join(dir, name);
      mkdirSync(p, { mode: 0o700 });
      return p;
    };
    const home = sub('home');
    const tmp = sub('tmp');
    const profile = sub('profile');
    mkdirSync(join(profile, 'Default'), { mode: 0o700 });
    writeFileSync(join(profile, 'Default', 'Preferences'), JSON.stringify(PREFERENCES), { mode: 0o600 });
    child = spawn(bin, [`--user-data-dir=${profile}`, ...CHROME_FLAGS, ...extraFlags, 'about:blank'], {
      cwd: dir,
      detached: true, // its own process group, so close() reaches every helper in it
      env: {
        HOME: home, TMPDIR: tmp, PATH: '/usr/bin:/bin', LANG: 'C.UTF-8',
        XDG_CONFIG_HOME: home, XDG_CACHE_HOME: home, XDG_RUNTIME_DIR: tmp, DBUS_SESSION_BUS_ADDRESS: 'disabled:',
      },
      // Chrome's own log can hold page text (console messages, URLs): it goes nowhere.
      stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'],
    });
    exited = new Promise((r) => {
      child.once('exit', r);
      child.once('error', r);
    });
    cdp = new CdpPipe(child.stdio[3], child.stdio[4]);
    cdp.wipe = true;
    void exited.then(() => cdp.close());
    await cdp.send('Browser.getVersion', {}, undefined, startTimeoutMs);
    return { cdp, pid: child.pid, dir, exited, close };
  } catch {
    await close();
    throw new LoginError('chrome_start_failed');
  }
}
