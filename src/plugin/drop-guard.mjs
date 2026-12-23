// Drop-link leak guard and broker poll back-off for the secrets plugin.
// Pure helpers, no I/O: index.mjs wires them to the turn hook, the chat events and the poll timer.
import { createHash } from 'node:crypto';

export const DROP_LINK_WARNING = 'Open it only from here. Never forward or paste this link into any chat.';
export const DROP_LINK_MASK = '[secret drop link removed]';
export const MAX_LEAK_CANDIDATES = 16;

// A drop URL is `<base>/d/<64 hex>#k=<87 b64url>&t=<43 b64url>&m=..&l=..`. The 64-hex path id and the
// submit token `t` are random per drop; either one names the drop. All patterns here are linear:
// fixed-length or single character-class runs, never a leading `\S*` (that one was quadratic).
const PATH_RE = /(?:\/|%2f)d(?:\/|%2f){1,2}([0-9a-f]{64})(?![0-9a-f])/gi;
// The link that makes a new passkey: `<base>/2fa/enroll/<64 hex>`. Cut out like a drop link. The broker has no drop
// to cancel for it, and the passkey counts only after the admin's yes at the terminal.
const ENROLL_RE = /(?:\/|%2f)2fa(?:\/|%2f){1,2}enroll(?:\/|%2f){1,2}[0-9a-f]{64}/gi;
const HEX_RUN_RE = /[0-9a-f]{64,}/gi;
const FRAG_RE = /(?:^|[#&?\s;,])([kt])(?:=|%3d)([A-Za-z0-9_-]{40,})/gi;
const CF_RE = /[\p{Cf}\u2028\u2029]/gu;
const WS_RE = /\s/;

const sha256 = (s) => createHash('sha256').update(s).digest('hex');

function percentDecode(text) {
  return text.replace(/%([0-9a-f]{2})/gi, (_m, h) => String.fromCharCode(Number.parseInt(h, 16)));
}

/** Detection views of the text: as typed, NFKC with format characters removed and %-escapes decoded,
 *  and that again with all whitespace removed (a link broken by a line wrap). */
function detectionViews(text) {
  const norm = percentDecode(text.normalize('NFKC').replace(CF_RE, ''));
  return [text, norm, norm.replace(/\s+/g, '')];
}

function collectIds(view, paths, bare) {
  PATH_RE.lastIndex = 0;
  let m;
  while ((m = PATH_RE.exec(view)) !== null) paths.add(m[1].toLowerCase());
  HEX_RUN_RE.lastIndex = 0;
  while ((m = HEX_RUN_RE.exec(view)) !== null) {
    // Exactly 64: a bare drop id. Longer: a run glued to other hex (whitespace removed) -> every window.
    bare.add(m[0].toLowerCase());
  }
}

function forEachWindow(run, fn) {
  for (let i = 0; i + 64 <= run.length; i++) fn(run.slice(i, i + 64));
}

function collectTokens(view, into) {
  FRAG_RE.lastIndex = 0;
  let m;
  while ((m = FRAG_RE.exec(view)) !== null) {
    const kind = m[1].toLowerCase();
    const val = m[2];
    if (kind === 't' && val.length >= 43) into.add(sha256(val.slice(0, 43)));
    if (kind === 'k' && val.length >= 87) into.add(sha256(val.slice(0, 87)));
  }
}

/** Spans [start, end) in `text` to mask: each drop path or fragment token, widened to whitespace. */
function maskSpans(text, isTrackedToken) {
  const spans = [];
  const widen = (start, end) => {
    let s = start;
    let e = end;
    const floor = spans.length ? spans[spans.length - 1][1] : 0;
    while (s > floor && !WS_RE.test(text[s - 1])) s -= 1;
    while (e < text.length && !WS_RE.test(text[e])) e += 1;
    return [s, e];
  };
  const raw = [];
  PATH_RE.lastIndex = 0;
  let m;
  while ((m = PATH_RE.exec(text)) !== null) raw.push([m.index, m.index + m[0].length]);
  for (const e of text.matchAll(ENROLL_RE)) raw.push([e.index, e.index + e[0].length]);
  // A fragment token on its own is masked only when it is one this plugin handed out: `t=`/`k=` values
  // of other links (signed URLs) stay. A token in the same word as a drop path goes with the path.
  FRAG_RE.lastIndex = 0;
  while ((m = FRAG_RE.exec(text)) !== null) {
    const kind = m[1].toLowerCase();
    const len = kind === 't' ? 43 : 87;
    if (m[2].length >= len && isTrackedToken(sha256(m[2].slice(0, len)))) raw.push([m.index, m.index + m[0].length]);
  }
  raw.sort((a, b) => a[0] - b[0]);
  for (const [a, b] of raw) {
    if (spans.length && a < spans[spans.length - 1][1]) continue;
    spans.push(widen(a, b));
  }
  return spans;
}

function applySpans(text, spans, extra = []) {
  const all = [...spans, ...extra].sort((a, b) => a[0] - b[0]);
  let out = '';
  let pos = 0;
  for (const [s, e] of all) {
    if (s < pos) {
      if (e > pos) pos = e;
      continue;
    }
    out += text.slice(pos, s) + DROP_LINK_MASK;
    pos = e;
  }
  return out + text.slice(pos);
}

/** Remembers the drop links this plugin handed out until they expire (owner chat and target lookup). */
export class DropLinkRegistry {
  #byPathId = new Map();
  #byToken = new Map();
  #now;
  #max;

  constructor({ now = () => Date.now(), max = 256 } = {}) {
    this.#now = now;
    this.#max = max;
  }

  get size() {
    this.#prune();
    return this.#byPathId.size;
  }

  /** Track a drop link from a broker drop-create reply. Returns false when the URL has no drop path. */
  track({ url, id, expiresAt, target = null, ownerChat = null }) {
    if (typeof url !== 'string' || typeof id !== 'string' || !/^[0-9a-f]{16}$/.test(id)) return false;
    PATH_RE.lastIndex = 0;
    const m = PATH_RE.exec(url);
    if (!m) return false;
    this.#prune();
    const pathId = m[1].toLowerCase();
    const exp = Number.isFinite(expiresAt) ? expiresAt : this.#now() + 15 * 60_000;
    const tokens = new Set();
    collectTokens(url, tokens);
    const entry = { id, pathId, expiresAt: exp, target, ownerChat, tokens: [...tokens] };
    this.#byPathId.set(pathId, entry);
    for (const t of tokens) this.#byToken.set(t, entry);
    while (this.#byPathId.size > this.#max) {
      const oldest = this.#byPathId.values().next().value;
      this.#drop(oldest);
    }
    return true;
  }

  get(pathId) {
    this.#prune();
    return this.#byPathId.get(pathId) ?? null;
  }

  forget(pathId) {
    const e = this.#byPathId.get(pathId);
    if (e) this.#drop(e);
  }

  /**
   * Scan text. Returns:
   * - `candidates`: 64-hex path ids to ask the broker about (tracked ones first, capped), so drops
   *   this registry never saw (2FA page, admin CLI, before a restart) are cancelled too;
   * - `tracked`: the tracked entries the text names;
   * - `masked`: the text with every drop path and fragment token replaced;
   * - `residual`: true when a tracked drop is still detectable after masking (a split or encoded link
   *   the masking cannot cut out cleanly): the caller must not pass the text on.
   */
  scan(text) {
    if (typeof text !== 'string' || !text) {
      return { candidates: [], tracked: [], sawPath: false, masked: text, changed: false, residual: false };
    }
    this.#prune();
    const paths = new Set();
    const bare = new Set();
    const tokens = new Set();
    for (const v of detectionViews(text)) {
      collectIds(v, paths, bare);
      collectTokens(v, tokens);
    }
    const tracked = new Map();
    const note = (id) => {
      const e = this.#byPathId.get(id);
      if (e) tracked.set(e.pathId, e);
    };
    for (const id of paths) note(id);
    for (const run of bare) forEachWindow(run, note);
    for (const t of tokens) {
      const e = this.#byToken.get(t);
      if (e) tracked.set(e.pathId, e);
    }
    // Untracked ids go to the broker only from a `/d/` path: a bare 64-hex string (a sha256, a digest)
    // without its fragment cannot submit a drop, so it is not worth a broker call.
    const untracked = [...paths].filter((id) => !tracked.has(id));
    const candidates = [...tracked.keys(), ...untracked].slice(0, MAX_LEAK_CANDIDATES);

    const spans = maskSpans(text, (h) => this.#byToken.has(h));
    // Bare 64-hex runs of tracked drops (no `/d/` in front) are masked too.
    const extra = [];
    if (tracked.size > 0) {
      HEX_RUN_RE.lastIndex = 0;
      let m;
      while ((m = HEX_RUN_RE.exec(text)) !== null) {
        const run = m[0].toLowerCase();
        let hit = false;
        forEachWindow(run, (w) => {
          if (tracked.has(w)) hit = true;
        });
        if (hit) extra.push([m.index, m.index + run.length]);
      }
    }
    const masked = spans.length || extra.length ? applySpans(text, spans, extra) : text;
    // Residual: after masking, a normalized view still shows a drop path (tracked or not), or a tracked
    // id or token. Such text must not reach the agent.
    const holdsEnroll = (s) => detectionViews(s).some((v) => v.search(ENROLL_RE) >= 0);
    let residual = holdsEnroll(text) && holdsEnroll(masked);
    if (paths.size > 0 || tracked.size > 0) {
      const p2 = new Set();
      const b2 = new Set();
      const t2 = new Set();
      for (const v of detectionViews(masked)) {
        collectIds(v, p2, b2);
        collectTokens(v, t2);
      }
      if (p2.size > 0) residual = true;
      for (const run of b2) {
        forEachWindow(run, (w) => {
          if (tracked.has(w)) residual = true;
        });
      }
      for (const t of t2) if (this.#byToken.has(t)) residual = true;
    }
    return {
      candidates,
      tracked: [...tracked.values()].map((e) => ({ ...e })),
      sawPath: paths.size > 0,
      masked,
      changed: masked !== text,
      residual,
    };
  }

  #drop(e) {
    this.#byPathId.delete(e.pathId);
    for (const t of e.tokens) {
      if (this.#byToken.get(t) === e) this.#byToken.delete(t);
    }
  }

  #prune() {
    const t = this.#now();
    for (const e of this.#byPathId.values()) {
      if (e.expiresAt <= t) this.#drop(e);
    }
  }
}

export const POLL_BASE_MS = 3_000;
export const POLL_MAX_MS = 5 * 60_000;
const MAX_LOG_ERROR_CHARS = 200;

/** One-line, bounded error text for a log line. */
export function cleanErrorText(err) {
  const s = typeof err === 'string' && err ? err : 'unreachable';
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ').slice(0, MAX_LOG_ERROR_CHARS);
}

/**
 * Exponential back-off for the broker status/notice poll. `record(ok, error, code)` returns the next
 * delay and, only when the state changes (up -> down, down -> up, or a different error class), one log line.
 */
export class BrokerPollBackoff {
  #failures = 0;
  #state = 'unknown';
  #lastClass = null;
  #base;
  #max;

  constructor({ baseMs = POLL_BASE_MS, maxMs = POLL_MAX_MS } = {}) {
    this.#base = baseMs;
    this.#max = maxMs;
  }

  get failures() {
    return this.#failures;
  }

  get state() {
    return this.#state;
  }

  nextDelayMs() {
    if (this.#failures === 0) return this.#base;
    const exp = Math.min(this.#failures - 1, 20);
    return Math.min(this.#base * 2 ** exp, this.#max);
  }

  record(ok, error = null, code = null) {
    let logLine = null;
    if (ok) {
      if (this.#state === 'down') {
        logLine = `secrets broker reachable again after ${this.#failures} failed poll(s)`;
      }
      this.#failures = 0;
      this.#state = 'up';
      this.#lastClass = null;
    } else {
      const text = cleanErrorText(error);
      const errClass = typeof code === 'string' && code ? code : text;
      this.#failures += 1;
      if (this.#state !== 'down' || errClass !== this.#lastClass) {
        logLine = `secrets broker unreachable (${text}); retrying with back-off up to ${Math.round(this.#max / 1000)}s, next log on change`;
      }
      this.#state = 'down';
      this.#lastClass = errClass;
    }
    return { delayMs: this.nextDelayMs(), logLine };
  }
}
