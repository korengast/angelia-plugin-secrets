// Login browser service: the request format, the URL check and the fixed result codes.
// A result or an error holds a code from ERROR_CODES and nothing else: no page text, no
// value, no browser message.

import { parseLoginPage } from '../broker/login-pages.mjs';

/** The two sockets of the service: the broker's (logins) and the agent's (signed-in browsers). */
export const LOGIN_SOCKET = '/run/angelia-secrets/login-browser.sock';
export const SESSION_SOCKET = '/run/angelia-secrets/login-session.sock';
/** A login ends after this time, also when the site does not answer. */
export const LOGIN_MS = 120_000;

export const ERROR_CODES = Object.freeze([
  // the request
  'bad_request', 'bad_url', 'bad_selector', 'user_needed', 'code_needed', 'busy', 'cancelled',
  // the browser
  'chrome_unsafe', 'chrome_start_failed', 'sandbox_off', 'browser_closed', 'timeout', 'internal', 'profile_left',
  // the machine (only /check gives these)
  'dns_failed', 'ip_rules_off', 'limits_off',
  // the page
  'page_load_failed', 'site_error', 'wrong_scheme', 'wrong_host', 'wrong_port', 'wrong_path', 'wrong_page',
  'not_top_frame', 'page_unreadable',
  'login_form_not_found', 'user_target_not_text', 'password_target_not_password', 'code_target_not_text',
  // the outcome
  'user_name_rejected', 'login_rejected', 'code_rejected', 'not_confirmed', 'extra_step',
  // the new page load and the check after the login
  'session_lost',
  'password_exposed', 'check_incomplete',
]);
const CODES = new Set(ERROR_CODES);

export class LoginError extends Error {
  constructor(code) {
    const known = CODES.has(code) ? code : 'internal';
    super(known);
    this.name = 'LoginError';
    this.code = known;
  }
}

/** The fixed code of any error. An unknown error is `internal`; its text goes nowhere. */
export const errorCode = (err) => (err instanceof LoginError ? err.code : 'internal');

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$/;

/**
 * The exact login page. The text must already be in the browser's own normal form, so the URL
 * that somebody approved is, character for character, the URL that opens. Who may choose the URL
 * is the broker's decision (the exact-URL approval), not this function's.
 */
export function parseLoginUrl(text) {
  if (typeof text !== 'string' || text.length > 2048 || !/^[\x21-\x7e]+$/.test(text)) throw new LoginError('bad_url');
  let u;
  try { u = new URL(text); } catch { throw new LoginError('bad_url'); }
  if (u.protocol !== 'https:' || u.username || u.password || !HOST_RE.test(u.hostname) || u.href !== text) {
    throw new LoginError('bad_url');
  }
  const page = parseLoginPage(text, { defaultPortOnly: false });
  if (!page.ok) throw new LoginError('bad_url');
  return { href: u.href, key: page.key, protocol: u.protocol, hostname: u.hostname, port: u.port, pathname: u.pathname };
}

/**
 * Is the browser on the page of `url`? Returns '' or an error code. `exact` compares the page key of
 * the broker's approval (path, query and fragment, with its rule for random values); without it only
 * scheme, host and port count.
 */
export function pageError(href, url, exact) {
  let u;
  try { u = new URL(href); } catch { return 'wrong_page'; }
  if (u.protocol !== url.protocol) return 'wrong_scheme';
  if (u.hostname !== url.hostname) return 'wrong_host';
  if (u.port !== url.port) return 'wrong_port';
  if (!exact) return '';
  if (u.pathname !== url.pathname) return 'wrong_path';
  return parseLoginPage(href, { defaultPortOnly: false }).key === url.key ? '' : 'wrong_page';
}

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const onlyKeys = (o, keys) => isObj(o) && Object.keys(o).every((k) => keys.includes(k));
const text = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max && !v.includes('\0');

export const SELECTOR_KEYS = Object.freeze(['user', 'password', 'code', 'submit', 'success']);
const MAX_CODES = 10;

/**
 * { entry, login_url, selectors?: {user, password, code, submit, success},
 *   values: { user?, password, codes?: [{ code, not_before, not_after }] } }   (times: ms since 1970)
 * An unknown key is refused. The TOTP seed is not part of the request: the caller sends the codes
 * for the next minutes, so the seed never enters the user account that runs Chrome.
 */
export function parseLoginRequest(body) {
  const bad = () => new LoginError('bad_request');
  if (!onlyKeys(body, ['entry', 'login_url', 'selectors', 'values'])) throw bad();
  // eslint-disable-next-line no-control-regex
  if (!text(body.entry, 200) || /[\x00-\x1f\x7f]/.test(body.entry)) throw bad();
  const url = parseLoginUrl(body.login_url);
  const selectors = body.selectors ?? {};
  if (!onlyKeys(selectors, SELECTOR_KEYS) || !Object.values(selectors).every((s) => text(s, 300))) throw bad();
  const v = body.values;
  if (!onlyKeys(v, ['user', 'password', 'codes']) || !text(v.password, 4096)) throw bad();
  if (v.user !== undefined && !text(v.user, 1024)) throw bad();
  const codes = v.codes ?? [];
  if (!Array.isArray(codes) || codes.length > MAX_CODES) throw bad();
  for (const c of codes) {
    if (!onlyKeys(c, ['code', 'not_before', 'not_after']) || typeof c.code !== 'string' || !/^[0-9]{6,10}$/.test(c.code)
      || !Number.isSafeInteger(c.not_before) || !Number.isSafeInteger(c.not_after) || c.not_after <= c.not_before) throw bad();
  }
  return {
    entry: body.entry,
    url,
    selectors: { ...selectors },
    values: { user: v.user ?? '', password: v.password, codes: codes.map((c) => ({ ...c })) },
  };
}

/**
 * The code to type now. A code with less than `marginMs` left is skipped: { waitMs } says when the
 * next one starts. null: no code is left.
 */
export function pickCode(codes, now = Date.now(), marginMs = 3000) {
  const next = codes.filter((c) => c.not_after - now > marginMs).sort((a, b) => a.not_before - b.not_before)[0];
  if (!next) return null;
  return next.not_before <= now ? { code: next.code } : { waitMs: next.not_before - now };
}
