// The Linux website login (`builtin: login-browser` in the policy): the broker's side of the login service.
//
// It takes the place of a pinned script. The broker has checked the entry, the host, the exact page and the
// owner's approval before this runs. Here the entry's values go into one request on the service's socket. They
// are never in argv, env, a log, an error or a file, and the answer holds fixed codes only.

import { createHmac } from 'node:crypto';
import { ERROR_CODES, LOGIN_MS, LoginError, parseLoginUrl } from '../login-browser/request.mjs';
import { unixSocketJsonRequest } from '../shared/http-transport.mjs';
import { base32Decode } from './approvals.mjs';
import { LOGIN_ACTION, SELECTOR_FIELDS } from './login-action.mjs';
import { MAX_FULL_PARAMS, parseLoginPage } from './login-pages.mjs';

/** Codes that the broker adds to the service's own (request.mjs). */
export const BROKER_CODES = Object.freeze(['no_login_service', 'login_service_failed', 'totp_unreadable', 'code_later']);
/** A login that would wait longer than this for its first one-time code has no time left to use it. */
const CODE_WAIT_MS = 60_000;

/** The page address that the agent names, in the browser's own form: what the owner approves is what opens. */
export function parseLoginAddress(raw) {
  if (!raw) return { ok: false, error: 'the page address is empty' };
  if (raw.length > 2048) return { ok: false, error: 'the page address is too long (over 2048 characters)' };
  const page = parseLoginPage(raw);
  if (!page.ok) return page;
  try {
    parseLoginUrl(raw);
  } catch (err) {
    if (!(err instanceof LoginError)) throw err;
    return { ok: false, error: 'the page address is not in the form that a browser shows; copy it from the address bar of the login page' };
  }
  if (page.params.length > MAX_FULL_PARAMS) return { ok: false, error: `the page address has too many parameters for the approval message (over ${MAX_FULL_PARAMS})` };
  return page;
}

const ALGORITHMS = {
  sha1: 'sha1', sha256: 'sha256', sha512: 'sha512', 'hmac-sha-1': 'sha1', 'hmac-sha-256': 'sha256', 'hmac-sha-512': 'sha512',
};
const OTP_PARAMS = ['secret', 'issuer', 'algorithm', 'digits', 'period'];

/** The TOTP settings of an entry: null (it has none), or an error for a form that is not known. Same rules as chrome_login.py. */
function totpSettings(field) {
  const bad = () => new Error('totp');
  let secret;
  let digits;
  let period;
  let algorithm;
  const otp = field('otp').trim();
  if (otp) {
    if (!otp.startsWith('otpauth://totp/')) throw bad();
    const q = new URL(otp).searchParams;
    const keys = [...q.keys()];
    if (keys.some((k) => !OTP_PARAMS.includes(k)) || new Set(keys).size !== keys.length) throw bad();
    [secret, digits, period, algorithm] = [q.get('secret') ?? '', q.get('digits') ?? '6', q.get('period') ?? '30', q.get('algorithm') ?? 'SHA1'];
  } else {
    secret = field('TimeOtp-Secret-Base32');
    if (!secret) return null;
    [digits, period, algorithm] = [field('TimeOtp-Length') || '6', field('TimeOtp-Period') || '30', field('TimeOtp-Algorithm') || 'HMAC-SHA-1'];
  }
  const algo = Object.hasOwn(ALGORITHMS, algorithm.toLowerCase()) ? ALGORITHMS[algorithm.toLowerCase()] : null;
  if (!algo || !/^(?:[6-9]|10)$/.test(digits) || !/^[0-9]{2,3}$/.test(period) || Number(period) < 15 || Number(period) > 300) throw bad();
  return { key: base32Decode(secret), digits: Number(digits), period: Number(period), algo };
}

/**
 * The codes for the time that one login can take, made now. The seed stays in the broker: the service gets
 * these few codes and picks the one that is valid when the site asks. `after`: a site takes a code one time only,
 * so codes from before this time are left out, and the service waits for the next one.
 */
export function loginCodes(field, now = Date.now(), after = 0) {
  const s = totpSettings(field);
  if (!s) return [];
  try {
    const step = s.period * 1000;
    const codes = [];
    for (let n = Math.floor(now / step); (n * step < now + LOGIN_MS || codes.length === 0) && codes.length < 10; n++) {
      if (n * step < after) continue;
      const counter = Buffer.alloc(8);
      counter.writeBigUInt64BE(BigInt(n));
      const mac = createHmac(s.algo, s.key).update(counter).digest();
      const code = (mac.readUInt32BE(mac[mac.length - 1] & 15) & 0x7fffffff) % 10 ** s.digits;
      codes.push({ code: String(code).padStart(s.digits, '0'), not_before: n * step, not_after: (n + 1) * step });
    }
    return codes;
  } finally {
    s.key.fill(0);
  }
}

/** The last login used the codes up to `usedUntil`, and the next one starts too late to wait for it. */
export const codeIsLate = (usedUntil, now) => usedUntil > now + CODE_WAIT_MS;

/**
 * One login. `secrets` maps the refs of LOGIN_ACTION to buffers; the caller clears them.
 * `codesUsedUntil`: when the code of the last login with this entry ended (0: none); the answer has the new value.
 * @param {{ secrets: Map<string, Buffer>, title: string, pageUrl: string, socketPath: string | null, now?: () => number, codesUsedUntil?: number,
 *   request?: typeof unixSocketJsonRequest }} o
 * @returns {Promise<{ ok: boolean, error?: string, session?: string, confirmed?: boolean, expiresInMs?: number, codesUsedUntil?: number }>}
 */
export async function runWebLogin({ secrets, title, pageUrl, socketPath, now = Date.now, codesUsedUntil = 0, request = unixSocketJsonRequest }) {
  let codes = [];
  // Which code the site got is not known: count each one that was valid by now.
  const used = () => codes.findLast((c) => c.not_before <= now())?.not_after ?? codesUsedUntil;
  const fail = (error) => ({ ok: false, error, codesUsedUntil: used() });
  if (!socketPath) return fail('no_login_service');
  const field = (name) => (secrets.get(`$ENTRY#${name}`) ?? secrets.get(`$ENTRY#${name}?`))?.toString('utf8') ?? '';
  const selectors = {};
  for (const [name, key] of Object.entries(SELECTOR_FIELDS)) {
    const v = field(name).trim();
    if (v) selectors[key] = v;
  }
  let totpBad = false;
  try {
    codes = loginCodes(field, now(), codesUsedUntil);
  } catch {
    totpBad = true; // It matters only when the site asks for a code.
  }
  if (codes.length > 0 && codeIsLate(codes[0].not_before, now())) return fail('code_later');
  const user = field('UserName');
  let json;
  try {
    ({ json } = await request({
      socketPath, method: 'POST', path: '/login', timeoutMs: LOGIN_ACTION.timeout_seconds * 1000, label: 'login browser',
      body: { entry: title, login_url: pageUrl, selectors, values: { ...(user ? { user } : {}), password: field('Password'), ...(codes.length ? { codes } : {}) } },
    }));
  } catch (err) {
    return fail(['ENOENT', 'ECONNREFUSED', 'EACCES'].includes(err?.code) ? 'no_login_service' : 'login_service_failed');
  }
  if (json?.ok !== true) {
    if (json?.error === 'code_needed' && totpBad) return fail('totp_unreadable');
    return fail(ERROR_CODES.includes(json?.error) ? json.error : 'login_service_failed');
  }
  if (!/^[0-9a-f]{32}$/.test(json.session ?? '') || !Number.isSafeInteger(json.expires_in_ms)) return fail('login_service_failed');
  return {
    ok: true,
    session: json.session,
    confirmed: json.confirmed === true,
    expiresInMs: json.expires_in_ms,
    codesUsedUntil: used(),
  };
}
