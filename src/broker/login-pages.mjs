// The exact page a login may fill: how a URL is read, compared and shown to the owner, and the
// store of pages the owner approved. No browser code here, so every login action can use it.
//
// Two URLs are the same page when scheme, host, port, path, query and fragment are the same text.
// One exception: the value of a VOLATILE_PARAMS query parameter, when it looks like a random token.

import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { assertAbsoluteSafePath, assertNotInGitOrWorkspace, readFileSafe, writeFileAtomicSafe } from './security/fs-safe.mjs';

const MAX_URL_LENGTH = 8192;
const MAX_PAGES = 500;
const MAX_ENTRY_PAGES = 50; // per entry and action: a site whose address changes each time pushes out only its own pages
const MAX_SHOWN_PART = 80;
const MAX_SHOWN_FRAGMENT = 200;
const MAX_SHOWN_HOSTS = 3;
const MAX_LIST_TEXT = 160;

// Sign-in parameters that hold a new random value on each visit and do not choose the page.
// Never add a parameter that can: redirect targets (redirect_uri, next, continue, RelayState), ids, tokens.
export const VOLATILE_PARAMS = new Set(['state', 'nonce', 'code_challenge', 'login_challenge', 'client-request-id', 'dsh', 'ifkv']);
// "<" is always percent-encoded in a URL query, so no real value can look like this.
const ANY_VALUE = '<any>';

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

/** Switches between lower case, upper case and digits as random text does, and is not made of words. */
function looksMixed(v) {
  const switches = v.match(/(?<=[a-z])[A-Z]|(?<=[A-Za-z])[0-9]|(?<=[0-9])[A-Za-z]/g)?.length ?? 0;
  const inWords = (v.match(/[A-Z]?[a-z]{2,}/g) ?? []).join('').length;
  return /[0-9]/.test(v) && switches >= Math.max(3, v.length * 0.16) && inWords <= v.length * 0.55;
}

/**
 * Random-looking text of 16 or more characters: a UUID, hex, Google's dsh form, a JWT, or base64 / base64url
 * that switches between lower case, upper case and digits as random text does. Words, paths, hosts, URLs
 * and plain numbers are not: they can name a page. It is a guess from the form, not a proof.
 */
export function isOpaqueToken(raw) {
  let v;
  try {
    v = decodeURIComponent(raw);
  } catch {
    return false;
  }
  if (v.length < 16 || !/[0-9]/.test(v)) return false;
  if (/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(v)) return true;
  if (/^[0-9a-f]+$/i.test(v)) return /[a-f]/i.test(v);
  if (/^S-?[0-9]+:[0-9]+$/.test(v)) return true;
  // Each part of a JWT alone, so a host name with one random-looking label does not pass.
  if (/^eyJ[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+){2,4}$/.test(v)) return v.split('.').every((x) => x.length >= 16 && looksMixed(x));
  if (!/^[A-Za-z0-9+][A-Za-z0-9+/]*={0,2}$/.test(v) && !/^[A-Za-z0-9_-]+={0,2}$/.test(v)) return false;
  // Random base64 has about one "/" in 64 characters; a path has many.
  if ((v.match(/\//g)?.length ?? 0) > 1 + v.length / 24) return false;
  return looksMixed(v);
}

function parseQuery(search) {
  if (search.length < 2) return [];
  return search.slice(1).split('&').map((raw) => {
    const k = raw.indexOf('=');
    const name = k < 0 ? raw : raw.slice(0, k);
    const value = k < 0 ? null : raw.slice(k + 1);
    return { raw, name, value, volatile: value !== null && VOLATILE_PARAMS.has(name) && isOpaqueToken(value) };
  });
}

/**
 * Read a page URL as the browser reports it. Returns { ok, url, host, port, key, id, path, params, fragment }
 * or { ok: false, error } (the text never holds the URL). `url` is the exact text, for the check at the fill.
 */
export function parseLoginPage(raw, { defaultPortOnly = true } = {}) {
  const no = (error) => ({ ok: false, error });
  if (typeof raw !== 'string' || !raw) return no('the tab has no page (or there is no such tab)');
  if (raw.length > MAX_URL_LENGTH) return no('the page address is too long');
  // A browser reports plain ASCII without spaces; anything else is not a URL it would report.
  if (/[^\x21-\x7e]/.test(raw)) return no('the page address has unexpected characters');
  let u;
  try {
    u = new URL(raw);
  } catch {
    return no('the page address is not a URL');
  }
  if (u.protocol !== 'https:') return no('the page is not https');
  if (u.username || u.password || /^https:[/\\]*[^/\\?#]*@/i.test(raw)) return no('the page address has a user name in it');
  if (defaultPortOnly && u.port !== '') return no('the page is not on the standard https port');
  const params = parseQuery(u.search);
  const query = params.map((p) => (p.volatile ? `${p.name}=${ANY_VALUE}` : p.raw)).join('&');
  const key = `https://${u.hostname}:${u.port || '443'}${u.pathname}?${query}${u.hash}`;
  return {
    ok: true, url: raw, host: u.hostname, port: u.port, path: u.pathname, params, fragment: u.hash, key, id: sha256(key).slice(0, 12),
  };
}

/** Shortened in the middle, and says so: both ends and the number of characters left out. */
function shorten(s, max = MAX_SHOWN_PART) {
  if (s.length <= max) return s;
  const tail = Math.floor(max / 4);
  const head = max - tail;
  return `${s.slice(0, head)}\u2026[${s.length - head - tail} characters not shown]\u2026${s.slice(-tail)}`;
}

// Our own marks hold spaces, which a URL never does, so an address cannot fake one.
const randomMark = (s) => `[random text, ${s.length} characters]`;

// "://host", "//host" and their encoded forms, up to the next slash.
const SLASH = '(?:[/\\\\]|%(?:25)*(?:2F|5C))';
const HOST_PART = new RegExp(`((?:(?::|%(?:25)*3A)${SLASH}|${SLASH}{2})${SLASH}*(?:(?!${SLASH}).)*)`, 'gi');

/** Each random-looking piece of a path, a fragment or a value replaced by its length. A host is always shown. */
function maskPieces(s) {
  const mask = (part) => part.split(/([/?&=;,#]|%[0-9A-Fa-f]{2})/).map((x) => (isOpaqueToken(x) ? randomMark(x) : x)).join('');
  return s.split(HOST_PART).map((part, i) => (i % 2 === 1 ? part : mask(part))).join('');
}

// A part without "=" can be a value, so its text is not kept.
const NO_NAME = '[text without =]';

/** What the store keeps for the owner's list: host, path and parameter names, no value of any kind. */
function storedText(page) {
  const mark = (s) => (isOpaqueToken(s) ? '[random text]' : s);
  const path = page.path.replace(/;([^/;]*)/g, (_, part) => `;${part === '' || part.includes('=') ? part.split('=')[0] : NO_NAME}`).split(/([/;])/).map(mark).join('');
  const names = page.params.filter((p) => p.raw !== '').map((p) => (p.value === null ? NO_NAME : mark(p.name)));
  const text = `${page.host}${page.port ? `:${page.port}` : ''}${path}${names.length > 0 ? `?${names.join('&')}` : ''}`;
  return `${shorten(text, MAX_LIST_TEXT)}${page.fragment ? ' (and a part after #)' : ''}`;
}

// ---- what the owner sees -----------------------------------------------------------------------

const HOST_CHARS = /^(?:\[[0-9a-f:.]+\]|[a-z0-9_-]+(?:\.[a-z0-9_-]+)*)$/;

/** The text with its percent codes undone, also when they are encoded several times; null when it does not end. */
function decodeAll(s) {
  let v = s;
  for (let i = 0; i < 6; i++) {
    let next;
    try {
      next = decodeURIComponent(v);
    } catch {
      // A bad code somewhere: undo the plain ones, so it cannot cover the rest.
      next = v.replace(/%([0-7][0-9a-f])/gi, (_, h) => String.fromCharCode(Number.parseInt(h, 16)));
    }
    if (next === v) return v;
    v = next;
  }
  return null;
}

// Names of parameters that say where to go next: only there can a plain number be an address (2130706433 is 127.0.0.1).
const REDIRECT_NAME = /next|continue|redir|return|ur[il]|goto|target|dest|forward|callback|relaystate|service|^(?:to|r|u)$/i;
const NUMBER = '(?:0x[0-9a-f]+|[0-9]+)';
const NUMBER_HOST = new RegExp(`^${NUMBER}(?:\\.${NUMBER}){0,3}$`, 'i');

// Parameters that hold the mail address of the person, which is written like a user name in front of a host.
const PERSON_NAME = /mail|login_?hint|user|account|identifier|^upn$/i;
const MAIL_ADDRESS = /^[^\s:/\\?#@\p{Cc}]+@[^\s:/\\?#@\p{Cc}]+$/u;

/**
 * The hosts of a value without "https://" that some sites put in front of it: "evil.example/x". Also behind the name
 * of the site itself, where ".evil.example" and "@evil.example" lead away from it. What stands in front of an "@" is
 * a user name, and a program can stop reading at a control character, so each part around one counts.
 */
function bareHosts(value, name, isTopLevel) {
  if (MAIL_ADDRESS.test(value.trim()) && PERSON_NAME.test(name) && !REDIRECT_NAME.test(name)) return [];
  const parts = /\p{Cc}/u.test(value) ? [value, ...value.split(/\p{Cc}+/u)] : [value];
  return parts.map((p) => bareHost(p, name, isTopLevel)).filter((h) => h !== null);
}

function bareHost(value, name, isTopLevel) {
  const s = value.trim().replace(/^[^/\\?#]*@/, '').replace(/^\.+/, '');
  const h = /^([\p{L}\p{M}\p{N}_-]+(?:\.[\p{L}\p{M}\p{N}_-]+)*)\.*(?::[0-9]+)?(?=$|[/\\?#])/u.exec(s)?.[1];
  if (!h) return null;
  const parts = h.split('.').length;
  const number = NUMBER_HOST.test(h);
  // A small number is a page or a count, and "1.2" a version.
  if (number ? parts < 4 && !(REDIRECT_NAME.test(name) && (parts > 1 || Number(h) >= 2 ** 24)) : parts < 2) return null;
  try {
    const { hostname } = new URL(`https://${h}`);
    return number || isTopLevel(hostname.slice(hostname.lastIndexOf('.') + 1)) ? hostname : null;
  } catch {
    return null;
  }
}

/**
 * Host names that a text can send a browser to, and whether it holds an address that cannot be read. `name`: the
 * text is the value of this parameter; null: it is no value.
 */
function hostsIn(raw, name, isTopLevel) {
  const text = decodeAll(raw);
  if (text === null) return { hosts: [], unread: true };
  // As a browser reads an address: other forms of the letters and the dot are the plain ones, and tabs, line ends
  // and invisible characters are not there.
  const v = text.normalize('NFKC').replace(/[\t\r\n\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '').replaceAll('\u3002', '.');
  const hosts = [];
  let unread = false;
  const add = (authority, scheme) => {
    // A program that stops at a control character does not see an "@" behind it.
    const cut = authority.search(/\p{Cc}/u);
    if (cut > 0) add(authority.slice(0, cut), scheme);
    let h = authority.slice(authority.lastIndexOf('@') + 1);
    try {
      h = new URL(`https://${h}`).hostname;
    } catch { /* judged below */ }
    h = h.replace(/\.+$/, '');
    if (HOST_CHARS.test(h)) {
      // "//" without a scheme and with no dot after it is only a double slash.
      if (scheme || /[.:]/.test(h)) hosts.push(h);
      return;
    }
    // Several addresses in a row, or odd characters: each piece that is a host name.
    const pieces = authority.toLowerCase().split(/[^a-z0-9.-]+/).filter((x) => x.includes('.') && HOST_CHARS.test(x));
    hosts.push(...pieces);
    if (scheme && pieces.length === 0) unread = true;
  };
  for (const m of v.matchAll(/((?:https?:)?[/\\]{2,}|https?:[/\\]?)(?=([^/\\?#]*))/gi)) if (m[2]) add(m[2], /^h/i.test(m[1]) || v.slice(0, m.index).endsWith(':'));
  // "next=evil.example/x": no scheme, but some sites add one. Also in a list of names and values inside this text.
  const values = name === null ? [] : [[name, v]];
  // A ";" can part two parameters, or be in a user name.
  for (const part of [...v.split(/[?&;#]/), ...(v.includes(';') ? v.split(/[?&#]/) : [])]) {
    const k = part.indexOf('=');
    if (k > 0) values.push([part.slice(0, k), part.slice(k + 1)]);
  }
  for (const [n, value] of values) {
    // A client id is often a host name, and only names the app that asks.
    if (!/(?:^|[/])client_id$/.test(n)) hosts.push(...bareHosts(value, n, isTopLevel));
  }
  return { hosts, unread };
}

/** Other hosts than the page's own that its path, parameters or part after # name. `isTopLevel`: is this a real last label ("com")? */
export function otherHosts(page, isTopLevel = (_label) => true) {
  const own = page.host.replace(/^www\./, '').replace(/\.+$/, '');
  const found = new Set();
  let unread = false;
  const look = (raw, name = null) => {
    const r = hostsIn(raw, name, isTopLevel);
    unread ||= r.unread;
    for (const h of r.hosts) if (h.replace(/^www\./, '') !== own) found.add(h);
  };
  look(page.path.slice(1));
  // Two slashes at the start of the path: some sites send on to that "host".
  if (/^[/\\]{2}/.test(page.path)) look(page.path);
  for (const p of page.params) {
    // "?evil.example", without a name, is a value too.
    look(p.name, p.value === null ? '' : null);
    if (p.value !== null) look(p.value, p.name);
  }
  look(page.fragment.slice(1));
  return { hosts: [...found], unread };
}

const STANDARD = /^(?:oauth|openid|saml|auth|login|signin)[-_]?v?\d$/i;

/**
 * Can the path or the part after # of this page hold a token, as the link of a password reset does? Then only the owner
 * may read it. A guess that is wrong costs little, so it is wide: a piece of 20 or more characters, or one of 6 or more with a digit
 * or with letters that switch between small and capital again and again. Names of sign-in standards are no token.
 */
export function mayHoldToken(page) {
  const text = decodeAll(`${page.path} ${page.fragment}`);
  if (text === null) return true;
  return text.split(/[\s/\\?&=;,:#]+/).some((x) => x.length >= 20 || (x.length >= 6 && /\d/.test(x) && !STANDARD.test(x)) || (x.match(/[a-z][A-Z]/g)?.length ?? 0) >= 2);
}

/**
 * A page for the approval message. A new page has its full host and path; `full` (Linux: the agent typed
 * the address) also leaves random-looking pieces as they are, else each shows only its length. Parameters
 * are only counted here (pageAuditText has them); what can send the login elsewhere is named.
 */
export function pageForMessage(page, { isNew, full = false, isTopLevel = undefined }) {
  const show = full ? (s) => s : maskPieces;
  const path = show(page.path);
  const { hosts, unread } = otherHosts(page, isTopLevel);
  return {
    address: `${page.host}${page.port ? `:${page.port}` : ''}${isNew ? path : shorten(path)}`,
    isNew,
    hosts: hosts.slice(0, MAX_SHOWN_HOSTS),
    moreHosts: Math.max(0, hosts.length - MAX_SHOWN_HOSTS),
    unread,
    hidden: page.params.filter((p) => p.raw !== '').length,
    fragment: page.fragment ? shorten(show(page.fragment.slice(1)), MAX_SHOWN_FRAGMENT) : '',
  };
}

// ---- what the audit log gets -------------------------------------------------------------------

const SECRET_NAME_RE = /pass|pwd|secret|token|otp|code|key|auth|sess|sid|sig|assertion|cred|ticket|hash|pin|jwt|saml|nonce|state|verifier/i;
const USER_INFO = /((?::|%(?:25)*3A)(?:\/|%(?:25)*2F){2})(?:(?!%(?:25)*(?:2F|3F|23|40))[^/?#@])*(?:@|%(?:25)*40)/gi;

/** In "name=value" (also encoded, also several in a row): no value after a name that says it is a secret. */
function hideNamedValue(part) {
  const bits = part.split(/(=|%(?:25)*3D)/i);
  for (let i = 0; i + 2 < bits.length; i += 2) {
    if (SECRET_NAME_RE.test(bits[i]) && bits.slice(i + 2).some((x) => x !== '')) return `${bits.slice(0, i + 2).join('')}[hidden]`;
  }
  return part;
}

/** A text for the audit log: no random-looking piece, no value under a name such as "token", no login in an address. */
export function auditText(s) {
  return maskPieces(String(s).replace(USER_INFO, '$1[hidden]@')
    .split(/([&;?#]|%(?:25)*(?:26|3B|3F|23))/i).map(hideNamedValue).join(''));
}

/** Page id, address and parameters for the audit log. */
export function pageAuditText(page) {
  const params = page.params.filter((p) => p.raw !== '')
    .map((p) => (p.value !== null && !p.volatile && isOpaqueToken(p.value) ? `${maskPieces(p.name)}=${randomMark(p.value)}` : auditText(p.raw)));
  return `page=${page.id} ${page.host}${page.port ? `:${page.port}` : ''}${auditText(page.path)}${params.length > 0 ? ` params: ${params.join(' & ')}` : ''}${page.fragment ? ` after #: ${auditText(page.fragment.slice(1))}` : ''}`;
}

/** The arguments of a run for the audit log; `skip`: positions that the page text has already. */
export function argsAuditText(args, skip = []) {
  return args.map((a, i) => (skip.includes(i) ? null
    : `[${i + 1}]=${JSON.stringify(i > 0 && /^--?[^=]*$/.test(args[i - 1]) && SECRET_NAME_RE.test(args[i - 1]) ? '[hidden]' : isOpaqueToken(a) ? randomMark(a) : auditText(a))}`))
    .filter((x) => x !== null).join(' ');
}

/** The most parameters that an address typed by the agent may have. */
export const MAX_FULL_PARAMS = 30;

/**
 * Pages the owner approved, per vault entry and action. Owner-only file (0600) in the broker's
 * state folder, read once at start. It holds a hash of each address and, for the owner's
 * list, the host, path and parameter names, never a value. Without a path it lives in memory only.
 */
export class LoginPageStore {
  #path;
  #workspaceDirs;
  #forbidGit;
  #now;
  /** @type {Map<string, { entry: string, action: string, page: string, title: string, text: string, addedAt: string }>} */
  #pages = new Map();

  constructor(path = null, { workspaceDirs = [], forbidGit = true, now = () => Date.now() } = {}) {
    if (path !== null) {
      assertAbsoluteSafePath(path, 'loginPageStorePath');
      assertNotInGitOrWorkspace(path, workspaceDirs, { forbidGit });
    }
    this.#path = path;
    this.#workspaceDirs = workspaceDirs;
    this.#forbidGit = forbidGit;
    this.#now = now;
  }

  /** `actions`: records of any other action are dropped (the file changes with the next save).
   *  Returns null, or why the file cannot be used. Then no page counts as approved, so each asks again. */
  load({ actions = null } = {}) {
    this.#pages.clear();
    if (this.#path === null || !existsSync(this.#path)) return null;
    try {
      const { bytes } = readFileSafe(this.#path, {
        maxBytes: 2 * 1024 * 1024,
        allowedOwnerUids: typeof process.getuid === 'function' ? [process.getuid()] : undefined,
        requireSingleLink: true,
        rejectGroupAccess: true,
        rejectWorldAccess: true,
      });
      const doc = JSON.parse(bytes.toString('utf8'));
      if (doc?.version !== 1 || !Array.isArray(doc.pages)) throw new Error('unknown form');
      const pages = new Map();
      for (const p of doc.pages.slice(-MAX_PAGES)) {
        if (!p || !/^[0-9a-f]{64}$/.test(p.page) || ['entry', 'action', 'title', 'text', 'addedAt'].some((k) => typeof p[k] !== 'string')) {
          throw new Error('damaged record');
        }
        if (actions && !actions.includes(p.action)) continue;
        pages.set(this.#recordKey(p.entry, p.action, p.page), { entry: p.entry, action: p.action, page: p.page, title: p.title, text: p.text, addedAt: p.addedAt });
      }
      this.#pages = pages;
      return null;
    } catch (err) {
      return `the list of approved login pages cannot be used (${err instanceof SyntaxError ? 'not JSON' : err?.message || 'read failed'})`;
    }
  }

  #recordKey(entry, action, page) {
    return JSON.stringify([entry, action, page]);
  }

  #save() {
    if (this.#path === null) return;
    writeFileAtomicSafe(this.#path, `${JSON.stringify({ version: 1, pages: [...this.#pages.values()] }, null, 1)}\n`, {
      mode: 0o600, forbidGit: this.#forbidGit, workspaceDirs: this.#workspaceDirs,
    });
  }

  has(entry, action, page) {
    return this.#pages.has(this.#recordKey(entry, action, sha256(page.key)));
  }

  /** Returns true when the page is new. Throws when it could not be saved (it then holds until the restart). */
  remember(entry, title, action, page) {
    const hash = sha256(page.key);
    const k = this.#recordKey(entry, action, hash);
    if (this.#pages.has(k)) return false;
    this.#pages.set(k, { entry, action, page: hash, title: String(title), text: storedText(page), addedAt: new Date(this.#now()).toISOString() });
    // The oldest page goes when the list is full: it only asks again.
    const own = [...this.#pages].filter(([, p]) => p.entry === entry && p.action === action);
    for (const [old] of own.slice(0, -MAX_ENTRY_PAGES)) this.#pages.delete(old);
    while (this.#pages.size > MAX_PAGES) this.#pages.delete(this.#pages.keys().next().value);
    this.#save();
    return true;
  }

  list() {
    return [...this.#pages.values()].map((p) => ({ id: p.page.slice(0, 12), title: p.title, action: p.action, text: p.text, addedAt: p.addedAt }));
  }

  /** Forget a page by its id (for every entry and action), or "all". Returns how many records went. */
  forget(id) {
    let n = 0;
    for (const [k, p] of this.#pages) {
      if (id === 'all' || p.page.slice(0, 12) === id) {
        this.#pages.delete(k);
        n++;
      }
    }
    if (n > 0) this.#save();
    return n;
  }
}
