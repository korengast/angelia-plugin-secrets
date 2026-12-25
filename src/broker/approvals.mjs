import { logMetadataOnly } from './security/fs-safe.mjs';
import { requireBrokerPython3 } from './security/python-path.mjs';
import { execFile, spawn } from 'node:child_process';
import { createHash, createHmac, createPublicKey, randomBytes, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';
import { existsSync } from 'node:fs';
import { promisify } from 'node:util';
import {
  assertAbsoluteSafePath,
  assertNotInGitOrWorkspace,
  readFileSafe,
  writeFileAtomicSafe,
} from './security/fs-safe.mjs';
import { zeroBuffer } from './storage/vault.mjs';
import { aboutTime, renderApproval, shownArg } from './approval-text.mjs';
import { SYSTEMD_UNIT_RE } from './policy.mjs';

const execFileAsync = promisify(execFile);

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_STEP_SECONDS = 30;
const CHALLENGE_TTL_MS = 300_000;
const MAX_BAD_ASK_ATTEMPTS = 5;
const ASK_LOCKOUT_MS = 300_000;
const MAX_GLOBAL_ASK_FAILS = 10;
const MAX_GLOBAL_2FA_FAILURES = 5;
const GLOBAL_2FA_WINDOW_MS = 15 * 60_000;
export const LOCK_2FA_MS = 15 * 60_000;
// The lock ends by itself, so guesses of 6-digit codes also get a limit per day: 20 a day with 3 valid codes
// in 1,000,000 is a chance of about 2% in a whole year.
const TOTP_FAIL_WINDOW_MS = 24 * 3_600_000;
const MAX_TOTP_FAILS_PER_WINDOW = 20;
const MAX_TOTAL_PENDING = 64;
const MAX_PROFILE_PENDING = 8;
// Requests that wait for hours: fewer, so they leave room for a login or another short request of the same profile.
const LONG_TTL_MS = 15 * 60_000;
const MAX_PROFILE_LONG_PENDING = 5;
// Requests asked in a profile's own chat, which others read: at once, and in one day. Counted apart, so they never use up
// the room of what the same profile asks in private.
const MAX_SHARED_PENDING = 5;
const MAX_SHARED_PER_DAY = 40;
const DAY_MS = 24 * 3_600_000;
const CREATE_RATE_WINDOW_MS = 10 * 60_000;
const CREATE_RATE_LIMIT = 5;
const MAX_CREATE_RATE_KEYS = 256;
const MAX_PENDING_PASSKEY_ENROLLMENTS = 8;
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
export const MAX_APPROVAL_ARGS_DISPLAY_CHARS = 1024;
const FORBIDDEN_FORMAT_CHAR_RE = /[\u2028\u2029\p{Cf}]/u;

export function hasForbiddenDisplayChar(str) {
  if (typeof str !== 'string') return true;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return FORBIDDEN_FORMAT_CHAR_RE.test(str);
}

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 0x1f];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 0x1f];
  }
  return out;
}

export function base32Decode(str) {
  const clean = String(str ?? '').replace(/=+$/g, '').replace(/\s+/g, '').toUpperCase();
  if (!clean.length) throw new Error('empty base32 secret');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`invalid base32 character "${ch}"`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function computeTotp(secretBuf, counter) {
  const ctrBuf = Buffer.alloc(8);
  ctrBuf.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac('sha1', secretBuf).update(ctrBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binCode % 1_000_000).padStart(6, '0');
}

export function verifyTotp(secretBuf, code, { nowMs = Date.now(), lastUsedStep = -1, window = 1 } = {}) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    return { ok: false, reason: 'TOTP code must be 6 digits' };
  }
  const currentStep = Math.floor(nowMs / 1000 / TOTP_STEP_SECONDS);
  const candidateBuf = Buffer.from(code, 'utf8');
  let matchedStep = null;

  for (let delta = -window; delta <= window; delta++) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const expected = Buffer.from(computeTotp(secretBuf, step), 'utf8');
    if (timingSafeEqual(expected, candidateBuf)) {
      matchedStep = step;
    }
  }

  if (matchedStep === null) {
    return { ok: false, reason: 'invalid TOTP code' };
  }
  if (matchedStep <= lastUsedStep) {
    return { ok: false, reason: 'TOTP code already used (replay rejected)' };
  }
  return { ok: true, step: matchedStep };
}

function decodeBase64UrlOrBuf(val, label) {
  if (Buffer.isBuffer(val)) return val;
  if (typeof val === 'string' && val.length > 0) {
    return Buffer.from(val, 'base64url');
  }
  throw new Error(`${label} is required`);
}

function readCborUint(buf, offset, ai) {
  if (ai < 24) return { value: ai, nextOffset: offset };
  if (ai === 24) {
    if (offset + 1 > buf.length) throw new Error('truncated CBOR uint8');
    return { value: buf[offset], nextOffset: offset + 1 };
  }
  if (ai === 25) {
    if (offset + 2 > buf.length) throw new Error('truncated CBOR uint16');
    return { value: buf.readUInt16BE(offset), nextOffset: offset + 2 };
  }
  if (ai === 26) {
    if (offset + 4 > buf.length) throw new Error('truncated CBOR uint32');
    return { value: buf.readUInt32BE(offset), nextOffset: offset + 4 };
  }
  throw new Error(`unsupported CBOR length info: ${ai}`);
}

function readCborItem(buf, offset) {
  if (offset >= buf.length) throw new Error('unexpected end of CBOR data');
  const initial = buf[offset];
  const major = initial >>> 5;
  const ai = initial & 0x1f;
  let pos = offset + 1;

  if (major === 0) {
    const r = readCborUint(buf, pos, ai);
    return { value: r.value, nextOffset: r.nextOffset };
  }
  if (major === 1) {
    const r = readCborUint(buf, pos, ai);
    return { value: -1 - r.value, nextOffset: r.nextOffset };
  }
  if (major === 2 || major === 3) {
    const lenRes = readCborUint(buf, pos, ai);
    pos = lenRes.nextOffset;
    if (pos + lenRes.value > buf.length) throw new Error('truncated CBOR string');
    const slice = buf.subarray(pos, pos + lenRes.value);
    return {
      value: major === 2 ? slice : slice.toString('utf8'),
      nextOffset: pos + lenRes.value,
    };
  }
  if (major === 4) {
    const lenRes = readCborUint(buf, pos, ai);
    pos = lenRes.nextOffset;
    const arr = [];
    for (let i = 0; i < lenRes.value; i++) {
      const item = readCborItem(buf, pos);
      arr.push(item.value);
      pos = item.nextOffset;
    }
    return { value: arr, nextOffset: pos };
  }
  if (major === 5) {
    const lenRes = readCborUint(buf, pos, ai);
    pos = lenRes.nextOffset;
    const map = new Map();
    for (let i = 0; i < lenRes.value; i++) {
      const k = readCborItem(buf, pos);
      const v = readCborItem(buf, k.nextOffset);
      map.set(k.value, v.value);
      pos = v.nextOffset;
    }
    return { value: map, nextOffset: pos };
  }
  if (major === 7) {
    if (ai === 20) return { value: false, nextOffset: pos };
    if (ai === 21) return { value: true, nextOffset: pos };
    if (ai === 22) return { value: null, nextOffset: pos };
    if (ai === 23) return { value: undefined, nextOffset: pos };
  }
  throw new Error(`unsupported CBOR major type ${major} (ai=${ai})`);
}

export function parseAttestedCoseEs256ToPem(authenticatorData) {
  const buf = decodeBase64UrlOrBuf(authenticatorData, 'authenticatorData');
  if (buf.length < 55) {
    throw new Error('attested authenticatorData must be at least 55 bytes');
  }
  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  if ((flags & 0x01) === 0) throw new Error('WebAuthn registration UP flag missing');
  if ((flags & 0x04) === 0) throw new Error('WebAuthn registration UV flag missing');
  if ((flags & 0x40) === 0) throw new Error('WebAuthn registration AT (attested credential data) flag missing');
  const signCount = buf.readUInt32BE(33);
  const credIdLen = buf.readUInt16BE(53);
  const coseOffset = 55 + credIdLen;
  if (credIdLen === 0 || credIdLen > 1024 || coseOffset >= buf.length) {
    throw new Error('invalid credentialId length in authenticatorData');
  }
  const credentialIdBuf = buf.subarray(55, coseOffset);
  const { value: coseMap } = readCborItem(buf, coseOffset);
  if (!(coseMap instanceof Map)) {
    throw new Error('COSE public key must be a CBOR map');
  }
  if (coseMap.get(1) !== 2) {
    throw new Error(`unsupported COSE key type (expected EC2/2, got ${String(coseMap.get(1))})`);
  }
  if (coseMap.get(3) !== -7) {
    throw new Error(`unsupported COSE algorithm (expected ES256/-7, got ${String(coseMap.get(3))})`);
  }
  if (coseMap.get(-1) !== 1) {
    throw new Error(`unsupported COSE EC curve (expected P-256/1, got ${String(coseMap.get(-1))})`);
  }
  const x = coseMap.get(-2);
  const y = coseMap.get(-3);
  if (!Buffer.isBuffer(x) || x.length !== 32 || !Buffer.isBuffer(y) || y.length !== 32) {
    throw new Error('COSE P-256 coordinates must be 32-byte buffers');
  }
  const spki = Buffer.concat([P256_SPKI_PREFIX, Buffer.from([0x04]), x, y]);
  const keyObj = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const publicKeyPem = keyObj.export({ type: 'spki', format: 'pem' }).toString();
  return {
    rpIdHash,
    flags,
    signCount,
    credentialId: credentialIdBuf.toString('base64url'),
    publicKeyPem,
  };
}

function validatePasskeyOriginAndRpId(origin, rpId) {
  let parsed;
  try {
    parsed = new URL(String(origin ?? ''));
  } catch {
    throw new Error('valid tailnet/localhost origin URL is required for passkey enrollment (e.g. https://host.ts.net:9443)');
  }
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && parsed.hostname === 'localhost')) {
    throw new Error('passkey enrollment origin must be https: (or http://localhost for local dev); IP literals are rejected by WebAuthn');
  }
  const effectiveRpId = String(rpId ?? parsed.hostname).trim();
  if (
    !effectiveRpId ||
    effectiveRpId.length > 253 ||
    /^\d+(?:\.\d+){3}$/.test(effectiveRpId) ||
    !/^[a-zA-Z0-9.-]+$/.test(effectiveRpId)
  ) {
    throw new Error(`invalid passkey rpId: ${String(effectiveRpId)}`);
  }
  if (parsed.hostname !== effectiveRpId && !parsed.hostname.endsWith(`.${effectiveRpId}`)) {
    throw new Error(`passkey rpId "${effectiveRpId}" does not match origin hostname "${parsed.hostname}"`);
  }
  return { cleanOrigin: parsed.origin, effectiveRpId };
}

export function verifyWebAuthnAssertion({
  credential,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  clientDataJSON,
  authenticatorData,
  signature,
}) {
  if (!credential || !credential.publicKeyPem) {
    return { ok: false, reason: 'unknown passkey credential' };
  }
  let clientDataBuf;
  let authDataBuf;
  let sigBuf;
  try {
    clientDataBuf = decodeBase64UrlOrBuf(clientDataJSON, 'clientDataJSON');
    authDataBuf = decodeBase64UrlOrBuf(authenticatorData, 'authenticatorData');
    sigBuf = decodeBase64UrlOrBuf(signature, 'signature');
  } catch (err) {
    return { ok: false, reason: err.message };
  }

  let clientData;
  try {
    clientData = JSON.parse(clientDataBuf.toString('utf8'));
  } catch {
    return { ok: false, reason: 'invalid clientDataJSON' };
  }

  if (!clientData || clientData.type !== 'webauthn.get') {
    return { ok: false, reason: 'invalid clientData.type (expected webauthn.get)' };
  }
  if (clientData.crossOrigin === true) {
    return { ok: false, reason: 'cross-origin WebAuthn assertions are rejected' };
  }
  if (typeof clientData.challenge !== 'string') {
    return { ok: false, reason: 'missing clientData.challenge' };
  }
  const chalExpectedBuf = Buffer.from(String(expectedChallenge), 'utf8');
  const chalActualBuf = Buffer.from(clientData.challenge, 'utf8');
  if (chalExpectedBuf.length !== chalActualBuf.length || !timingSafeEqual(chalExpectedBuf, chalActualBuf)) {
    return { ok: false, reason: 'WebAuthn challenge mismatch' };
  }
  if (clientData.origin !== expectedOrigin) {
    return { ok: false, reason: `WebAuthn origin mismatch: ${String(clientData.origin)}` };
  }

  if (authDataBuf.length < 37) {
    return { ok: false, reason: 'authenticatorData shorter than 37 bytes' };
  }
  const rpIdHashActual = authDataBuf.subarray(0, 32);
  const rpIdHashExpected = createHash('sha256').update(expectedRpId, 'utf8').digest();
  if (!timingSafeEqual(rpIdHashActual, rpIdHashExpected)) {
    return { ok: false, reason: 'WebAuthn rpIdHash mismatch' };
  }

  const flags = authDataBuf[32];
  if ((flags & 0x01) === 0) {
    return { ok: false, reason: 'WebAuthn User Present (UP) flag missing' };
  }
  if ((flags & 0x04) === 0) {
    return { ok: false, reason: 'WebAuthn User Verified (UV) flag missing' };
  }

  const newSignCount = authDataBuf.readUInt32BE(33);
  const prevSignCount = Number(credential.signCount ?? 0);
  if ((prevSignCount > 0 || newSignCount > 0) && newSignCount <= prevSignCount) {
    return { ok: false, reason: 'WebAuthn signCount rollback/replay rejected' };
  }

  const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
  const signedData = Buffer.concat([authDataBuf, clientDataHash]);
  let verified = false;
  try {
    verified = cryptoVerify('sha256', signedData, credential.publicKeyPem, sigBuf);
  } catch {
    verified = false;
  }
  if (!verified) {
    return { ok: false, reason: 'WebAuthn signature verification failed' };
  }

  return { ok: true, newSignCount };
}

function defaultLockout() {
  return {
    failedAttempts: 0,
    windowStartMs: null,
    lockedUntil: null,
    totpFailures: [], // when the wrong codes of the last day came
  };
}

/** The lock in the file. A lock of an earlier version had no end: it ends 15 minutes after it began. */
function readLockout(raw, t) {
  if (!raw || typeof raw !== 'object') return defaultLockout();
  const until = raw.lockedHard ? (Number(raw.lockedAt) || t) + LOCK_2FA_MS : Number(raw.lockedUntil) || null;
  return {
    failedAttempts: Number(raw.failedAttempts) || 0,
    windowStartMs: raw.windowStartMs ?? null,
    // Never longer than one lock from now, also when the clock was wrong.
    lockedUntil: until === null ? null : Math.min(until, t + LOCK_2FA_MS),
    totpFailures: Array.isArray(raw.totpFailures) ? raw.totpFailures.filter((x) => Number.isFinite(x)).map((x) => Math.min(x, t)) : [],
  };
}

export class TwoFactorStore {
  #storePath;
  #forbidGit;
  #workspaceDirs;
  #now;
  #data = { totp: null, passkeys: [], lockout: defaultLockout() };
  #pendingTotp = new Map();
  #pendingPasskeys = new Map();

  constructor(storePath, { forbidGit = true, workspaceDirs = [], now = () => Date.now() } = {}) {
    assertAbsoluteSafePath(storePath, 'twoFactorStorePath');
    if (forbidGit) {
      assertNotInGitOrWorkspace(storePath, workspaceDirs);
    }
    this.#storePath = storePath;
    this.#forbidGit = forbidGit;
    this.#workspaceDirs = workspaceDirs;
    this.#now = now;
  }

  load() {
    if (!existsSync(this.#storePath)) {
      this.#data = { totp: null, passkeys: [], lockout: defaultLockout() };
      return;
    }
    const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
    const { bytes } = readFileSafe(this.#storePath, {
      maxBytes: 256 * 1024,
      allowedOwnerUids: defaultUids,
      requireSingleLink: true,
      rejectGroupAccess: true,
      rejectWorldAccess: true,
    });
    const parsed = JSON.parse(bytes.toString('utf8'));
    zeroBuffer(bytes);
    if (!parsed || typeof parsed !== 'object') {
      throw new Error('corrupted 2FA store');
    }
    this.#data = {
      totp: parsed.totp ?? null,
      passkeys: Array.isArray(parsed.passkeys) ? parsed.passkeys : [],
      lockout: readLockout(parsed.lockout, this.#now()),
    };
  }

  #save() {
    const buf = Buffer.from(JSON.stringify(this.#data, null, 2) + '\n', 'utf8');
    try {
      writeFileAtomicSafe(this.#storePath, buf, {
        mode: 0o600,
        forbidGit: this.#forbidGit,
        workspaceDirs: this.#workspaceDirs,
      });
    } finally {
      zeroBuffer(buf);
    }
  }

  hasEnrolledFactors() {
    return Boolean(this.#data.totp) || this.#data.passkeys.length > 0;
  }

  isLockedOut() {
    return this.#now() < (this.#lockout().lockedUntil ?? 0);
  }

  /**
   * The lock, right for the clock of this moment. A clock that went back makes no lock longer: every time in it that
   * would be too late is moved, and kept so, or the end would move on with the clock.
   */
  #lockout() {
    const l = this.#data.lockout;
    const t = this.#now();
    if (l.lockedUntil !== null) l.lockedUntil = Math.min(l.lockedUntil, t + LOCK_2FA_MS);
    if (l.windowStartMs !== null) l.windowStartMs = Math.min(l.windowStartMs, t);
    l.totpFailures = l.totpFailures.map((x) => Math.min(x, t)).filter((x) => t - x < TOTP_FAIL_WINDOW_MS);
    return l;
  }

  /** When codes of the app count again after too many wrong ones in a day; null: they do now. */
  #codesOffUntil() {
    const { totpFailures } = this.#lockout();
    if (!this.#data.totp || totpFailures.length < MAX_TOTP_FAILS_PER_WINDOW) return null;
    return totpFailures.toSorted((a, b) => a - b)[totpFailures.length - MAX_TOTP_FAILS_PER_WINDOW] + TOTP_FAIL_WINDOW_MS;
  }

  /** For the message to the owner: what is locked, for how long from now, and is there another way. */
  #lockFacts() {
    const t = this.#now();
    const codesOff = this.#codesOffUntil();
    return { lockedMs: this.isLockedOut() ? this.#lockout().lockedUntil - t : 0, codesOffMs: codesOff === null ? 0 : codesOff - t, passkeys: this.#data.passkeys.length };
  }

  resetLockout() {
    this.#data.lockout = defaultLockout();
    this.#save();
    return { unlocked: true };
  }

  summary() {
    const codesOff = this.#codesOffUntil();
    return {
      totpEnrolled: Boolean(this.#data.totp),
      totpLabel: this.#data.totp?.label ?? null,
      passkeyCount: this.#data.passkeys.length,
      lockedGlobal: this.isLockedOut(),
      ...(this.isLockedOut() ? { lockedUntil: new Date(this.#data.lockout.lockedUntil).toISOString() } : {}),
      ...(this.#data.totp ? {
        wrongCodes24h: this.#lockout().totpFailures.length,
        wrongCodes24hLimit: MAX_TOTP_FAILS_PER_WINDOW,
        ...(codesOff === null ? {} : { codesRefusedUntil: new Date(codesOff).toISOString() }),
      } : {}),
      passkeys: this.#data.passkeys.map((p) => ({
        credentialId: p.credentialId,
        label: p.label,
        rpId: p.rpId,
        createdAt: p.createdAt,
      })),
    };
  }

  beginTotpEnrollment({ label = 'owner', issuer = 'Angelia Secrets' } = {}) {
    const secretBuf = randomBytes(20);
    const secretBase32 = base32Encode(secretBuf);
    zeroBuffer(secretBuf);
    const enrollmentId = randomBytes(12).toString('hex');
    this.#pendingTotp.set(enrollmentId, {
      secretBase32,
      label: String(label).slice(0, 64),
      expiresAt: this.#now() + 600_000,
    });
    const safeIssuer = encodeURIComponent(issuer);
    const safeLabel = encodeURIComponent(String(label).slice(0, 64));
    return {
      enrollmentId,
      secretBase32,
      otpauthUri: `otpauth://totp/${safeIssuer}:${safeLabel}?secret=${secretBase32}&issuer=${safeIssuer}&digits=6&period=30`,
    };
  }

  confirmTotpEnrollment({ enrollmentId, code }) {
    const pending = this.#pendingTotp.get(enrollmentId);
    if (!pending) throw new Error('unknown or expired TOTP enrollment');
    if (this.#now() > pending.expiresAt) {
      this.#pendingTotp.delete(enrollmentId);
      throw new Error('TOTP enrollment expired');
    }
    const secretBuf = base32Decode(pending.secretBase32);
    try {
      const check = verifyTotp(secretBuf, code, { nowMs: this.#now(), lastUsedStep: -1 });
      if (!check.ok) throw new Error(check.reason);
      this.#data.totp = {
        secretBase32: pending.secretBase32,
        label: pending.label,
        lastUsedStep: check.step,
        createdAt: new Date(this.#now()).toISOString(),
      };
      this.#pendingTotp.delete(enrollmentId);
      this.#save();
      return { enrolled: true, label: pending.label };
    } finally {
      zeroBuffer(secretBuf);
    }
  }

  registerPasskey({ credentialId, publicKeyPem, rpId, signCount = 0, label = 'passkey' }) {
    if (typeof credentialId !== 'string' || !credentialId.length) {
      throw new Error('credentialId is required');
    }
    if (typeof rpId !== 'string' || !rpId.length) {
      throw new Error('rpId is required');
    }
    const keyObj = createPublicKey(publicKeyPem);
    if (keyObj.asymmetricKeyType !== 'ec') {
      throw new Error(`passkey publicKeyPem must be an EC key (got ${keyObj.asymmetricKeyType})`);
    }
    const normalizedPem = keyObj.export({ type: 'spki', format: 'pem' }).toString();
    const existingIdx = this.#data.passkeys.findIndex((p) => p.credentialId === credentialId);
    const record = {
      credentialId,
      publicKeyPem: normalizedPem,
      rpId,
      signCount: Number.isInteger(signCount) && signCount >= 0 ? signCount : 0,
      label: String(label).slice(0, 64),
      createdAt: new Date(this.#now()).toISOString(),
    };
    if (existingIdx >= 0) this.#data.passkeys[existingIdx] = record;
    else this.#data.passkeys.push(record);
    this.#save();
    return { credentialId: record.credentialId, label: record.label, rpId: record.rpId };
  }

  #prunePasskeyEnrollments() {
    const t = this.#now();
    for (const [token, item] of this.#pendingPasskeys.entries()) {
      if (t > item.expiresAt) this.#pendingPasskeys.delete(token);
    }
  }

  /** @param {Record<string, any>} [opts0] */
  beginPasskeyEnrollment({ label = 'owner', origin, rpId, ttlMs = 600_000 } = {}) {
    this.#prunePasskeyEnrollments();
    if (this.#pendingPasskeys.size >= MAX_PENDING_PASSKEY_ENROLLMENTS) {
      throw new Error('too many pending passkey enrollments; wait for existing links to complete or expire');
    }
    const { cleanOrigin, effectiveRpId } = validatePasskeyOriginAndRpId(origin, rpId);
    const t = this.#now();
    const enrollToken = randomBytes(32).toString('hex');
    const enrollmentId = randomBytes(12).toString('hex');
    const challenge = randomBytes(32).toString('base64url');
    const userId = randomBytes(16).toString('base64url');
    const cleanLabel = String(label || 'owner').slice(0, 64);
    const expiresAt = t + ttlMs;
    const rec = {
      enrollmentId,
      enrollToken,
      label: cleanLabel,
      origin: cleanOrigin,
      rpId: effectiveRpId,
      challenge,
      userId,
      expiresAt,
    };
    this.#pendingPasskeys.set(enrollToken, rec);
    return {
      enrollmentId,
      enrollToken,
      enrollPath: `/2fa/enroll/${enrollToken}`,
      enrollUrl: `${cleanOrigin}/2fa/enroll/${enrollToken}`,
      rpId: effectiveRpId,
      origin: cleanOrigin,
      challenge,
      userId,
      label: cleanLabel,
      expiresAt,
    };
  }

  getPasskeyEnrollmentView(enrollToken) {
    this.#prunePasskeyEnrollments();
    const rec = this.#pendingPasskeys.get(enrollToken);
    // A link works once; what it made waits for the admin.
    if (!rec || rec.candidate) return null;
    return {
      enrollmentId: rec.enrollmentId,
      enrollToken: rec.enrollToken,
      rpId: rec.rpId,
      origin: rec.origin,
      challenge: rec.challenge,
      userId: rec.userId,
      label: rec.label,
      expiresAt: rec.expiresAt,
    };
  }

  getPendingPasskeyHosts() {
    this.#prunePasskeyEnrollments();
    const hosts = new Set();
    for (const rec of this.#pendingPasskeys.values()) {
      try {
        const u = new URL(rec.origin);
        hosts.add(u.host.toLowerCase());
        hosts.add(u.hostname.toLowerCase());
      } catch {
        // ignore invalid stored origin
      }
    }
    return hosts;
  }

  /**
   * The page made a passkey. Who has the link can do that, so it approves nothing yet: it waits until the admin
   * at the terminal confirms its id (confirmPasskeyEnrollment), and expires with the link.
   * @param {any} enrollToken @param {Record<string, any>} [opts1]
   */
  completePasskeyEnrollment(enrollToken, { credentialId, clientDataJSON, authenticatorData } = {}) {
    this.#prunePasskeyEnrollments();
    const rec = this.#pendingPasskeys.get(enrollToken);
    if (!rec) {
      throw new Error('unknown or expired passkey enrollment link');
    }
    if (rec.candidate) {
      throw new Error('this link was used already; if that was not you, answer no in the terminal');
    }
    if (this.#now() > rec.expiresAt) {
      this.#pendingPasskeys.delete(enrollToken);
      throw new Error('passkey enrollment expired');
    }

    const clientDataBuf = decodeBase64UrlOrBuf(clientDataJSON, 'clientDataJSON');
    let clientData;
    try {
      clientData = JSON.parse(clientDataBuf.toString('utf8'));
    } catch {
      throw new Error('invalid clientDataJSON');
    }
    if (!clientData || clientData.type !== 'webauthn.create') {
      throw new Error('invalid clientData.type (expected webauthn.create)');
    }
    if (clientData.crossOrigin === true) {
      throw new Error('cross-origin WebAuthn registration is rejected');
    }
    if (typeof clientData.challenge !== 'string') {
      throw new Error('missing clientData.challenge');
    }
    const expChalBuf = Buffer.from(rec.challenge, 'utf8');
    const actChalBuf = Buffer.from(clientData.challenge, 'utf8');
    if (expChalBuf.length !== actChalBuf.length || !timingSafeEqual(expChalBuf, actChalBuf)) {
      throw new Error('WebAuthn registration challenge mismatch');
    }
    if (clientData.origin !== rec.origin) {
      throw new Error(`WebAuthn registration origin mismatch: ${String(clientData.origin)}`);
    }

    const parsedAuth = parseAttestedCoseEs256ToPem(authenticatorData);
    const expectedRpIdHash = createHash('sha256').update(rec.rpId, 'utf8').digest();
    if (!timingSafeEqual(parsedAuth.rpIdHash, expectedRpIdHash)) {
      throw new Error('WebAuthn registration rpIdHash mismatch');
    }
    if (typeof credentialId !== 'string' || credentialId !== parsedAuth.credentialId) {
      throw new Error('WebAuthn registration credentialId mismatch');
    }

    if (this.#data.passkeys.some((p) => p.credentialId === parsedAuth.credentialId)) {
      throw new Error('this passkey is enrolled already');
    }
    rec.candidate = {
      credentialId: parsedAuth.credentialId,
      publicKeyPem: parsedAuth.publicKeyPem,
      rpId: rec.rpId,
      signCount: parsedAuth.signCount,
      label: rec.label,
    };
    return { ok: true, status: 'waiting', credentialId: parsedAuth.credentialId, label: rec.label, rpId: rec.rpId };
  }

  #enrollmentById(enrollmentId) {
    this.#prunePasskeyEnrollments();
    return [...this.#pendingPasskeys.values()].find((r) => r.enrollmentId === enrollmentId) ?? null;
  }

  /** For the terminal: { status: 'open' | 'waiting' | 'gone', credentialId? }. */
  passkeyEnrollmentStatus(enrollmentId) {
    const rec = this.#enrollmentById(enrollmentId);
    if (!rec) return { status: 'gone' };
    return rec.candidate ? { status: 'waiting', credentialId: rec.candidate.credentialId } : { status: 'open' };
  }

  /** The admin compared the id. `credentialId` must be the one that waits, so the yes is for that key only. */
  confirmPasskeyEnrollment({ enrollmentId, credentialId }) {
    const rec = this.#enrollmentById(enrollmentId);
    if (!rec?.candidate) throw new Error('no passkey waits for this confirmation (the link may have expired)');
    if (credentialId !== rec.candidate.credentialId) throw new Error('that is not the id of the passkey that waits');
    const saved = this.registerPasskey(rec.candidate);
    this.#pendingPasskeys.delete(rec.enrollToken);
    return saved;
  }

  /** Ends the link and forgets a passkey that waits. */
  cancelPasskeyEnrollment(enrollmentId) {
    const rec = this.#enrollmentById(enrollmentId);
    if (rec) this.#pendingPasskeys.delete(rec.enrollToken);
    return { cancelled: Boolean(rec) };
  }

  /** The right answer. The wrong codes of the day stay counted, so it gives nobody new guesses. */
  #recordSuccess() {
    this.#data.lockout = { ...defaultLockout(), totpFailures: this.#lockout().totpFailures };
    this.#save();
  }

  #recordFailure(reason, { totp = false } = {}) {
    const t = this.#now();
    const l = this.#lockout();
    if (totp) l.totpFailures.push(t);
    const day = totp && l.totpFailures.length >= MAX_TOTP_FAILS_PER_WINDOW;
    if (!l.windowStartMs || t - l.windowStartMs > GLOBAL_2FA_WINDOW_MS) {
      l.windowStartMs = t;
      l.failedAttempts = 0;
    }
    l.failedAttempts += 1;
    if (l.failedAttempts >= MAX_GLOBAL_2FA_FAILURES) {
      l.lockedUntil = t + LOCK_2FA_MS;
      l.failedAttempts = 0;
      l.windowStartMs = null;
      this.#save();
      return {
        ok: false,
        status: 429,
        lockedGlobal: true,
        alertOwner: this.#lockFacts(),
        reason: `${reason}; 2FA is now locked for ${LOCK_2FA_MS / 60_000} minutes after repeated failures`,
      };
    }
    this.#save();
    return { ok: false, status: 401, reason, ...(day ? { alertOwner: this.#lockFacts() } : {}) };
  }

  verifyFactor({
    kind,
    code,
    credentialId,
    clientDataJSON,
    authenticatorData,
    signature,
    expectedChallenge,
    expectedOrigin,
    expectedRpId,
  }) {
    if (this.isLockedOut()) {
      return {
        ok: false,
        status: 429,
        lockedGlobal: true,
        reason: `2FA is locked after wrong answers; it works again in ${Math.ceil((this.#data.lockout.lockedUntil - this.#now()) / 60_000)} min (or after angelia-secrets-admin 2fa reset-lockout)`,
      };
    }

    if (kind === 'totp') {
      if (!this.#data.totp) {
        return { ok: false, status: 403, reason: 'no TOTP factor enrolled' };
      }
      const codesOff = this.#codesOffUntil();
      if (codesOff !== null) {
        return { ok: false, status: 429, reason: `too many wrong codes in the last 24 hours; codes work again in ${aboutTime(codesOff - this.#now(), 'en')}. Until then: ${this.#data.passkeys.length > 0 ? 'use a passkey, or ' : ''}angelia-secrets-admin 2fa reset-lockout` };
      }
      const secretBuf = base32Decode(this.#data.totp.secretBase32);
      try {
        const res = verifyTotp(secretBuf, code, {
          nowMs: this.#now(),
          lastUsedStep: this.#data.totp.lastUsedStep ?? -1,
        });
        if (!res.ok) return this.#recordFailure(res.reason, { totp: true });
        this.#data.totp.lastUsedStep = res.step;
        this.#recordSuccess();
        return { ok: true, factor: 'totp' };
      } finally {
        zeroBuffer(secretBuf);
      }
    }

    if (kind === 'passkey') {
      const cred = this.#data.passkeys.find((p) => p.credentialId === credentialId);
      if (!cred) {
        // It proves nothing and guesses nothing: it counts only for this one request (verify2faByToken).
        return { ok: false, status: 401, reason: 'passkey credential is not enrolled' };
      }
      const rpId = expectedRpId ?? cred.rpId;
      if (cred.rpId !== rpId) {
        return this.#recordFailure('passkey rpId mismatch');
      }
      const res = verifyWebAuthnAssertion({
        credential: cred,
        expectedChallenge,
        expectedOrigin,
        expectedRpId: rpId,
        clientDataJSON,
        authenticatorData,
        signature,
      });
      if (!res.ok) return this.#recordFailure(res.reason);
      cred.signCount = res.newSignCount;
      this.#recordSuccess();
      return { ok: true, factor: 'passkey', credentialId: cred.credentialId };
    }

    return { ok: false, status: 400, reason: `unsupported 2FA factor kind: ${typeof kind === 'string' ? kind : typeof kind}` };
  }
}

export const PEERCRED_PYTHON_SCRIPT = [
  'import http.client, json, socket, struct, sys',
  'req = json.loads(sys.stdin.read())',
  'sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)',
  'sock.settimeout(float(req.get("timeoutSec", 5.0)))',
  'sock.connect(req["socketPath"])',
  'try:',
  '    if sys.platform.startswith("linux"):',
  '        cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))',
  '        peer_pid, peer_uid, peer_gid = struct.unpack("3i", cred)',
  '    elif sys.platform == "darwin":',
  '        peer_pid = struct.unpack("I", sock.getsockopt(0, 0x002, 4))[0]',
  '        xu = sock.getsockopt(0, 0x001, 76)',
  '        _, peer_uid = struct.unpack("2I", xu[:8])',
  '        peer_gid = -1',
  '    else:',
  '        print(json.dumps({"ok": False, "error": f"unsupported platform: {sys.platform}"}))',
  '        sys.exit(0)',
  '    exp_pid = req.get("expectedPeerPid")',
  '    if exp_pid is not None and peer_pid != int(exp_pid):',
  '        print(json.dumps({"ok": False, "error": f"turn_origin peer PID mismatch: expected {exp_pid}, got {peer_pid}"}))',
  '        sys.exit(0)',
  '    exp_uid = req.get("expectedPeerUid")',
  '    if exp_uid is not None and peer_uid != int(exp_uid):',
  '        print(json.dumps({"ok": False, "error": f"turn_origin peer UID mismatch: expected {exp_uid}, got {peer_uid}"}))',
  '        sys.exit(0)',
  '    exp_ident = req.get("expectedPeerIdentity")',
  '    def ident_now():',
  '        if sys.platform.startswith("linux"):',
  '            try:',
  '                pidfd = sock.getsockopt(socket.SOL_SOCKET, 77)',
  '            except OSError as e:',
  '                print(json.dumps({"ok": False, "error": f"SO_PEERPIDFD unavailable (needs Linux 6.5+): {e}"})); sys.exit(0)',
  '            live = -1',
  '            with open(f"/proc/self/fdinfo/{pidfd}") as f:',
  '                for line in f:',
  '                    if line.startswith("Pid:"):',
  '                        live = int(line.split()[1])',
  '            with open(f"/proc/{peer_pid}/stat") as f:',
  '                st = f.read()',
  '            return f"linux:{live}:" + st[st.rindex(")") + 2:].split(" ")[19]',
  '        tok = struct.unpack("8I", sock.getsockopt(0, 0x006, 32))',
  '        return f"darwin:{tok[5]}:{tok[7]}"',
  '    if exp_ident is not None:',
  '        # Hardening: prove the listener is this very process BEFORE any secret is sent. Linux: the',
  '        # pidfd of the process that called listen() must be alive with that PID. macOS: the token',
  '        # names the last process that used the server side, so first send a probe with no',
  '        # secret, read the answer, then read the token.',
  '        if not sys.platform.startswith("linux"):',
  '            sock.sendall(b"GET /turn-origin?key=gate5-probe HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: keep-alive\\r\\n\\r\\n")',
  '            probe = http.client.HTTPResponse(sock)',
  '            probe.begin()',
  '            probe.read(65536)',
  '            if probe.getheader("connection", "").lower() == "close":',
  '                print(json.dumps({"ok": False, "error": "turn_origin listener closed the probe connection"})); sys.exit(0)',
  '        try:',
  '            got_ident = ident_now()',
  '        except OSError as e:',
  '            print(json.dumps({"ok": False, "error": f"turn_origin listener identity unavailable (the server must keep the connection open): {e}"})); sys.exit(0)',
  '        if got_ident != exp_ident:',
  '            print(json.dumps({"ok": False, "error": "turn_origin listener is not this process (peer identity mismatch)"})); sys.exit(0)',
  '    body_bytes = b""',
  '    method = req.get("method", "GET")',
  '    path = req.get("path", "/")',
  '    headers = [f"{method} {path} HTTP/1.1", "Host: localhost", f"Authorization: Bearer {req[\'token\']}", "Connection: " + ("keep-alive" if req.get("expectedPeerIdentity") is not None else "close")]',
  '    if req.get("body") is not None:',
  '        body_bytes = json.dumps(req["body"]).encode("utf-8")',
  '        headers.append("Content-Type: application/json")',
  '        headers.append(f"Content-Length: {len(body_bytes)}")',
  '    sock.sendall(("\\r\\n".join(headers) + "\\r\\n\\r\\n").encode("utf-8") + body_bytes)',
  '    resp = http.client.HTTPResponse(sock)',
  '    resp.begin()',
  '    raw_text = resp.read(65536).decode("utf-8", errors="replace")',
  '    try:',
  '        parsed = json.loads(raw_text) if raw_text else None',
  '    except Exception:',
  '        parsed = None',
  '    try:',
  '        got_after = ident_now() if exp_ident is not None else None',
  '    except OSError as e:',
  '        print(json.dumps({"ok": False, "error": f"turn_origin listener identity unavailable after the answer (the server must keep the connection open): {e}"})); sys.exit(0)',
  '    if exp_ident is not None and got_after != exp_ident:',
  '        print(json.dumps({"ok": False, "error": "turn_origin listener is not this process (peer identity mismatch)"})); sys.exit(0)',
  '    print(json.dumps({"ok": True, "status": resp.status, "peerPid": peer_pid, "peerUid": peer_uid, "peerGid": peer_gid, "raw": raw_text, "json": parsed}))',
  'finally:',
  '    sock.close()',
].join('\n');

/** @param {Record<string, any>} opts0 */
export function peercredUnixSocketRequest({
  socketPath,
  method = 'POST',
  path = '/',
  token,
  body,
  expectedPeerPid = null,
  expectedPeerUid = null,
  expectedPeerIdentity = null,
  timeoutMs = 5000,
}) {
  if (typeof token !== 'string' || !token.length || /[\r\n\0]/.test(token)) {
    return Promise.reject(new Error('invalid turn-origin auth token (control characters disallowed)'));
  }
  if (typeof path !== 'string' || !path.startsWith('/') || /[\r\n\0]/.test(path)) {
    return Promise.reject(new Error('invalid turn-origin request path'));
  }
  if (typeof method !== 'string' || !/^[A-Z]{3,10}$/.test(method)) {
    return Promise.reject(new Error('invalid HTTP method for turn-origin request'));
  }
  return new Promise((resolveReq, rejectReq) => {
    const child = spawn(requireBrokerPython3(), ['-I', '-c', PEERCRED_PYTHON_SCRIPT], {
      env: { PATH: '/usr/bin:/bin' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let settled = false;
    const chunks = [];
    const errChunks = [];
    let total = 0;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      rejectReq(new Error('turn-origin socket peercred request timed out'));
    }, timeoutMs + 1000);
    timer.unref?.();

    child.stdout.on('data', (c) => {
      total += c.length;
      if (total <= 128 * 1024) chunks.push(c);
    });
    child.stderr.on('data', (c) => {
      if (errChunks.length < 16) errChunks.push(c);
    });
    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectReq(err);
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const rawOut = Buffer.concat(chunks).toString('utf8').trim();
      const rawErr = Buffer.concat(errChunks).toString('utf8').trim();
      if (code !== 0 && !rawOut) {
        rejectReq(new Error(rawErr || `peercred helper exited with code ${code}`));
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(rawOut);
      } catch {
        rejectReq(new Error(rawErr || `invalid peercred helper response: ${rawOut.slice(0, 120)}`));
        return;
      }
      if (!parsed.ok) {
        rejectReq(new Error(parsed.error || 'turn-origin peer credential check failed'));
        return;
      }
      resolveReq({
        status: parsed.status ?? 0,
        json: parsed.json ?? null,
        raw: parsed.raw ?? '',
        peerPid: parsed.peerPid,
        peerUid: parsed.peerUid,
      });
    });

    const inputJson = JSON.stringify({
      socketPath,
      method,
      path,
      token,
      ...(body !== undefined ? { body } : {}),
      expectedPeerPid: expectedPeerPid ?? null,
      expectedPeerUid: expectedPeerUid ?? null,
      expectedPeerIdentity: expectedPeerIdentity ?? null,
      timeoutSec: timeoutMs / 1000,
    });
    child.stdin.on('error', () => {});
    child.stdin.end(inputJson, 'utf8');
  });
}

export function parseSystemdUnitProperties(stdout) {
  const props = new Map();
  for (const line of String(stdout ?? '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    props.set(trimmed.slice(0, eq).trim(), trimmed.slice(eq + 1).trim());
  }
  return props;
}

export function daemonServiceIdForPlatform(transport, platform = process.platform) {
  if (!transport) return null;
  if (platform === 'linux') return transport.daemon_systemd_unit ?? null;
  return null;
}

/** @param {any} unitOrLabel @param {Record<string, any>} [opts1] */
export async function defaultCheckMainPid(unitOrLabel, { platform = process.platform } = {}) {
  if (platform === 'linux') {
    if (typeof unitOrLabel !== 'string' || !SYSTEMD_UNIT_RE.test(unitOrLabel)) {
      return { ok: false, reason: 'invalid systemd unit name' };
    }
    const { stdout } = await execFileAsync(
      'systemctl',
      ['show', '-p', 'ActiveState', '-p', 'MainPID', '--', unitOrLabel],
      {
        env: { PATH: '/usr/bin:/bin' },
        timeout: 5000,
      },
    );
    const props = parseSystemdUnitProperties(stdout);
    const activeState = props.get('ActiveState') ?? '';
    const rawPid = props.get('MainPID') ?? '';
    if (activeState !== 'active') {
      return { ok: false, reason: `systemd unit ${unitOrLabel} is not active (ActiveState=${activeState || 'unknown'})` };
    }
    const pid = Number.parseInt(rawPid, 10);
    if (!Number.isInteger(pid) || pid <= 1) {
      return { ok: false, reason: `systemd unit ${unitOrLabel} has inactive MainPID (${rawPid})` };
    }
    return { ok: true, pid };
  }

  return { ok: false, reason: `unsupported platform for MainPID check: ${platform}` };
}

// Hardening: the broker never connects to a turn-origin socket. A socket path
// that the angelia user can replace, and a listener PID that can be reused, were the weak
// points. The broker asks the daemon instead, over the daemon's own connection to agent.sock,
// which is verified as the current daemon process on every request (process identity). The
// daemon side (the plugin, inside the daemon) answers from its own turn-origin service and
// checks that this listener is its own process. `originAsk({ kind, key, token, grant?, secret? })`
// resolves with `{ status, json }`, or rejects when the daemon does not answer in time.

function originConfigured(policy, turnOriginSocket) {
  return Boolean(turnOriginSocket ?? policy?.transport?.turn_origin_socket);
}

function chatBindingCheck(profilePolicy, profile, chatKey, requireChatBinding) {
  const boundChats = profilePolicy.chats ?? [];
  if (requireChatBinding && boundChats.length === 0) {
    return { ok: false, reason: `profile "${profile}" has no policy.profiles.${profile}.chats binding` };
  }
  if (boundChats.length > 0 && !boundChats.includes(chatKey)) {
    return { ok: false, reason: `chat "${chatKey}" is not authorized for profile "${profile}"` };
  }
  return null;
}

/** @param {Record<string, any>} opts0 */
export async function verifyChatSession({
  policy,
  profile,
  chatKey,
  chatToken,
  turnOriginSocket,
  requireChatBinding = true,
  originAsk,
}) {
  const profilePolicy = policy?.profiles && Object.hasOwn(policy.profiles, profile) ? policy.profiles[profile] : null;
  if (!profilePolicy) {
    return { ok: false, reason: `unknown profile "${profile}"` };
  }
  if (!chatKey || !chatToken) {
    return { ok: false, reason: 'chatKey and chatToken are required to authenticate chat caller' };
  }
  const bind = chatBindingCheck(profilePolicy, profile, chatKey, requireChatBinding);
  if (bind) return bind;
  if (!originConfigured(policy, turnOriginSocket)) {
    return { ok: false, reason: 'turn_origin_socket is not configured' };
  }
  if (typeof originAsk !== 'function') {
    return { ok: false, reason: 'no verified daemon origin channel' };
  }
  let resp;
  try {
    resp = await originAsk({ kind: 'session', key: chatKey, token: chatToken });
  } catch (err) {
    return { ok: false, reason: `turn-origin chat verification failed: ${err.message}` };
  }
  if (resp?.status !== 200) {
    return { ok: false, reason: resp?.json?.error || `turn-origin rejected chat token (status ${resp?.status})` };
  }
  return { ok: true };
}

/** @param {Record<string, any>} opts0 */
export async function verifyOwnerTurn({
  policy,
  profile,
  chatKey,
  turnGrant,
  turnSecret,
  chatToken,
  turnOriginSocket,
  requireChatBinding = false,
  originAsk,
}) {
  const profilePolicy = policy?.profiles && Object.hasOwn(policy.profiles, profile) ? policy.profiles[profile] : null;
  if (!profilePolicy || profilePolicy.accept_edits_sandboxed !== true) {
    return {
      ok: false,
      reason: `profile "${profile}" is not eligible for owner-turn (requires accept_edits_sandboxed: true)`,
    };
  }
  const boundChats = profilePolicy.chats ?? [];
  if (requireChatBinding && boundChats.length === 0) {
    return { ok: false, reason: `profile "${profile}" has no chats binding for owner-turn` };
  }
  if (boundChats.length > 0 && !boundChats.includes(chatKey)) {
    return { ok: false, reason: `chat "${chatKey}" is not bound to profile "${profile}"` };
  }
  if (!originConfigured(policy, turnOriginSocket)) {
    return { ok: false, reason: 'turn_origin_socket is not configured' };
  }
  if (!chatKey || !turnGrant || !turnSecret || !chatToken) {
    return { ok: false, reason: 'owner-turn requires chatKey, turnGrant, turnSecret, and chatToken' };
  }
  if (typeof originAsk !== 'function') {
    return { ok: false, reason: 'no verified daemon origin channel' };
  }
  let resp;
  try {
    resp = await originAsk({ kind: 'check', key: chatKey, token: chatToken, grant: turnGrant, secret: turnSecret });
  } catch (err) {
    return { ok: false, reason: `turn-origin check failed: ${err.message}` };
  }
  if (resp?.status !== 200 || resp.json?.valid !== true || typeof resp.json?.turn !== 'string' || !resp.json.turn) {
    return {
      ok: false,
      reason: resp?.json?.reason || resp?.json?.error || `turn-origin rejected grant (status ${resp?.status})`,
    };
  }
  return { ok: true, turn: resp.json.turn };
}

function generateApprovalCode() {
  const raw = base32Encode(randomBytes(10)).slice(0, 16);
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`;
}

function normalizeAskCode(raw) {
  return (typeof raw === 'string' ? raw : '')
    .replace(/[\s-]+/g, '')
    .toUpperCase();
}

/** How the messages name one request: the start of its id, which the agent has. It approves nothing. */
export const requestRef = (id) => String(id).slice(0, 6);

export function hashActionArgs(args = []) {
  return createHash('sha256').update(JSON.stringify(args), 'utf8').digest('hex');
}

export function formatApprovalArgsDisplay(args = []) {
  if (!Array.isArray(args) || args.length === 0) return '(0 args)';
  const parts = [];
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    if (hasForbiddenDisplayChar(a)) {
      const err = new Error('action argument contains forbidden control or invisible/bidi format characters');
      err.status = 400;
      throw err;
    }
    // First-strong isolates (U+2068..U+2069): a right-to-left argument cannot reorder its neighbours.
    parts.push(`[${i + 1}]=\u2068${shownArg(a)}\u2069`);
  }
  const formatted = `(${args.length} args) ${parts.join(' ')}`;
  if (formatted.length > MAX_APPROVAL_ARGS_DISPLAY_CHARS) {
    const err = new Error(
      `action arguments exceed approval display limit (${MAX_APPROVAL_ARGS_DISPLAY_CHARS} chars); refusing unreviewable approval`,
    );
    err.status = 400;
    throw err;
  }
  return formatted;
}

export class ApprovalEngine {
  #twoFactorStore;
  #now;
  #onSecurityAlert;
  #pending = new Map();
  #globalFailedAskTimestamps = [];
  #createTimestamps = new Map();
  /** @type {Map<string, { at: number }[]>} profile -> when it was asked in its own chat, in the last day */
  #sharedAsks = new Map();
  #onApproved = null;

  /** @param {Record<string, any>} [opts0] */
  constructor({ twoFactorStore, now = () => Date.now(), onSecurityAlert = null, onApproved = null } = {}) {
    this.#twoFactorStore = twoFactorStore ?? null;
    this.#now = now;
    this.#onSecurityAlert = onSecurityAlert;
    this.#onApproved = typeof onApproved === 'function' ? onApproved : null;
  }

  /** True when this profile may not create another approval now (rate limit). */
  createLimited(profile) {
    const t = this.#now();
    const rateKey = String(profile || 'unknown').slice(0, 64);
    const recent = (this.#createTimestamps.get(rateKey) ?? []).filter((ts) => t - ts < CREATE_RATE_WINDOW_MS);
    return recent.length >= CREATE_RATE_LIMIT;
  }

  /** Was this profile asked so often in its own chat in the last day that the private chat is next? */
  sharedDayFull(profile) {
    const t = this.#now();
    const asks = this.#sharedAsks.get(profile) ?? [];
    // The clock was set back: count such a time from now, so it still counts, and for no more than a day.
    for (const a of asks) a.at = Math.min(a.at, t);
    const day = asks.filter((a) => t - a.at < DAY_MS);
    if (day.length > 0) this.#sharedAsks.set(profile, day);
    else this.#sharedAsks.delete(profile);
    return day.length >= MAX_SHARED_PER_DAY;
  }

  /** The times that sharedDayFull counts, for the state file: { profile: [time] }. */
  sharedAskTimes() {
    const t = this.#now();
    return Object.fromEntries([...this.#sharedAsks].map(([profile, asks]) => [profile, asks.map((a) => a.at).filter((at) => t - at < DAY_MS)]).filter(([, times]) => times.length > 0));
  }

  /** What an earlier broker counted. */
  restoreSharedAsks(times) {
    for (const [profile, list] of Object.entries(times)) this.#sharedAsks.set(profile, list.map((at) => ({ at })));
  }

  /** Why this profile may not have one more open request in its own chat, or null. */
  sharedLimit(profile) {
    const t = this.#now();
    const open = [...this.#pending.values()].filter((e) => e.shared && e.profile === profile && e.status === 'pending' && t <= e.expiresAt).length;
    return open >= MAX_SHARED_PENDING ? `profile "${profile}" already has ${MAX_SHARED_PENDING} open requests in its approval chat, which is the limit; wait until an owner has answered one` : null;
  }

  /** It went to the private chat after all. */
  notShared(id) {
    const entry = this.#pending.get(id);
    if (!entry?.shared) return;
    entry.shared = false;
    this.#sharedAsks.set(entry.profile, (this.#sharedAsks.get(entry.profile) ?? []).filter((a) => a !== entry.sharedAsk));
  }

  /** The request is over for good, whatever its answer was: this approval can never start a run. */
  end(id) {
    const entry = this.#pending.get(id);
    if (entry && (entry.status === 'pending' || entry.status === 'approved')) entry.status = 'ended';
  }

  /** Called once (on a later tick) when a challenge reaches "approved", by any gate. */
  setOnApproved(fn) {
    this.#onApproved = typeof fn === 'function' ? fn : null;
  }

  get twoFactorStore() {
    return this.#twoFactorStore;
  }

  #pruneExpired() {
    const t = this.#now();
    for (const [id, entry] of this.#pending.entries()) {
      if (t > entry.expiresAt && entry.status === 'pending') {
        entry.status = 'expired';
      }
      if (t > entry.expiresAt + 60_000) {
        this.#pending.delete(id);
      }
    }
    this.#globalFailedAskTimestamps = this.#globalFailedAskTimestamps.filter((ts) => t - ts < ASK_LOCKOUT_MS);
    for (const [k, list] of this.#createTimestamps.entries()) {
      const active = list.filter((ts) => t - ts < CREATE_RATE_WINDOW_MS);
      if (active.length === 0) {
        this.#createTimestamps.delete(k);
      } else if (active.length !== list.length) {
        this.#createTimestamps.set(k, active);
      }
    }
  }

  createPending({
    kind = 'action',
    action,
    target,
    profile,
    chatKey,
    args = [],
    argsShown = args, // what the 2FA page shows, when the message shows the rest better
    scriptHash = '',
    required = ['ask'],
    ttlMs = CHALLENGE_TTL_MS,
    choices = 0,
    shared = false, // asked in the profile's own chat
    named = false, // the message has the start of the id, for a later line about this request
    view = null, // what the message says (approval-text.mjs); null: only the action and its arguments
  }) {
    this.#pruneExpired();
    if (!Array.isArray(required) || required.length === 0 || required.includes('auto')) {
      throw new Error(`invalid approval gates for pending challenge: ${JSON.stringify(required)}`);
    }

    const argsDisplay = formatApprovalArgsDisplay(argsShown);
    const t = this.#now();
    const normTarget = target ?? action ?? null;
    const normAction = action ?? null;
    const argHash = hashActionArgs(args);
    const reqKey = required.join(',');
    const viewKey = JSON.stringify(view);

    let activeTotal = 0;
    let activeProfile = 0;
    let activeLong = 0;
    for (const existing of this.#pending.values()) {
      if (existing.status === 'pending' && t <= existing.expiresAt) {
        activeTotal++;
        if (existing.profile === profile) {
          activeProfile++;
          if (existing.ttlMs > LONG_TTL_MS && existing.shared === shared) activeLong++;
        }
        if (
          existing.kind === kind &&
          existing.action === normAction &&
          existing.target === normTarget &&
          existing.profile === profile &&
          existing.chatKey === chatKey &&
          existing.argHash === argHash &&
          existing.scriptHash === scriptHash &&
          existing.required.join(',') === reqKey &&
          existing.choices === (Number.isInteger(choices) && choices > 1 ? choices : 0) &&
          existing.viewKey === viewKey
        ) {
          return { ...this.#publicSummary(existing), reused: true };
        }
      }
    }

    if (activeTotal >= MAX_TOTAL_PENDING) {
      const err = new Error('too many open pending approvals');
      err.status = 429;
      throw err;
    }
    if (activeProfile >= MAX_PROFILE_PENDING) {
      const err = new Error(`profile "${profile}" has too many open pending approvals`);
      err.status = 429;
      throw err;
    }

    const sharedLimit = shared ? this.sharedLimit(profile) : null;
    if (sharedLimit) throw Object.assign(new Error(sharedLimit), { status: 429 });
    if (ttlMs > LONG_TTL_MS && activeLong >= MAX_PROFILE_LONG_PENDING) {
      throw Object.assign(new Error(`profile "${profile}" already has ${MAX_PROFILE_LONG_PENDING} open requests with a long approval time; wait until the owner has answered one`), { status: 429 });
    }

    const rateKey = String(profile || 'unknown').slice(0, 64);
    if (!this.#createTimestamps.has(rateKey) && this.#createTimestamps.size >= MAX_CREATE_RATE_KEYS) {
      const err = new Error('too many tracked approval rate buckets; try again later');
      err.status = 429;
      throw err;
    }
    const recent = (this.#createTimestamps.get(rateKey) ?? []).filter((ts) => t - ts < CREATE_RATE_WINDOW_MS);
    if (recent.length >= CREATE_RATE_LIMIT) {
      this.#createTimestamps.set(rateKey, recent);
      const err = new Error(`approval creation rate limit exceeded for profile "${profile}"`);
      err.status = 429;
      throw err;
    }
    recent.push(t);
    this.#createTimestamps.set(rateKey, recent);

    const id = randomBytes(16).toString('hex');
    const entry = {
      id,
      kind,
      action: normAction,
      target: normTarget,
      profile,
      chatKey,
      argHash,
      argSummary: `${args.length} arg(s)`,
      argsDisplay,
      scriptHash,
      required: [...required],
      satisfied: new Set(),
      status: 'pending',
      code: required.includes('ask') ? generateApprovalCode() : null,
      verifyToken: required.includes('ask-2fa') ? randomBytes(32).toString('hex') : null,
      webauthnChallenge: required.includes('ask-2fa') ? randomBytes(32).toString('base64url') : null,
      shared,
      failedAskAttempts: 0,
      failed2faAttempts: 0,
      createdAt: t,
      expiresAt: t + ttlMs,
      ttlMs,
      approvedAt: null,
      // Several vault entries fit: the owner picks one by number with the code (`ask` only).
      choices: Number.isInteger(choices) && choices > 1 ? choices : 0,
      choice: null,
      ref: named ? requestRef(id) : null,
      view: view ?? { type: 'run', args: argsShown.map((a, i) => ({ n: i + 1, text: String(a) })) },
      viewKey,
    };
    if (entry.choices && !entry.required.includes('ask')) {
      throw Object.assign(new Error('choosing among several entries needs the ask gate'), { status: 409 });
    }
    this.#pending.set(id, entry);
    if (shared) {
      entry.sharedAsk = { at: t };
      this.#sharedAsks.set(profile, [...(this.#sharedAsks.get(profile) ?? []), entry.sharedAsk]);
    }
    return { ...this.#publicSummary(entry), reused: false };
  }

  #publicSummary(entry) {
    return {
      id: entry.id,
      kind: entry.kind,
      action: entry.action,
      target: entry.target,
      profile: entry.profile,
      argHash: entry.argHash,
      argSummary: entry.argSummary,
      argsDisplay: entry.argsDisplay,
      scriptHash: entry.scriptHash,
      required: [...entry.required],
      satisfied: Array.from(entry.satisfied),
      status: entry.status,
      expiresAt: entry.expiresAt,
      hasCode: Boolean(entry.code),
      has2fa: Boolean(entry.webauthnChallenge),
      choices: entry.choices,
      choice: entry.choice,
      approvedAt: entry.approvedAt,
    };
  }

  getPending(approvalId) {
    this.#pruneExpired();
    const entry = this.#pending.get(approvalId);
    if (!entry) return null;
    if (this.#now() > entry.expiresAt && entry.status === 'pending') {
      entry.status = 'expired';
    }
    return this.#publicSummary(entry);
  }

  #findByVerifyToken(verifyToken) {
    if (typeof verifyToken !== 'string' || !/^[0-9a-f]{64}$/.test(verifyToken)) {
      return null;
    }
    const givenBuf = Buffer.from(verifyToken, 'utf8');
    let matched = null;
    for (const entry of this.#pending.values()) {
      if (!entry.verifyToken) continue;
      const expectedBuf = Buffer.from(entry.verifyToken, 'utf8');
      if (givenBuf.length === expectedBuf.length && timingSafeEqual(givenBuf, expectedBuf)) {
        matched = entry;
      }
    }
    return matched;
  }

  get2faChallengeViewByToken(verifyToken) {
    const entry = this.#findByVerifyToken(verifyToken);
    if (!entry) return null;
    if (this.#now() > entry.expiresAt) {
      if (entry.status === 'pending') entry.status = 'expired';
      return null;
    }
    if (entry.status !== 'pending' || !entry.required.includes('ask-2fa')) {
      return null;
    }
    return {
      id: entry.id,
      verifyToken: entry.verifyToken,
      kind: entry.kind,
      action: entry.action,
      target: entry.target,
      profile: entry.profile,
      argHashPrefix: entry.argHash.slice(0, 12),
      argSummary: entry.argSummary,
      argsDisplay: entry.argsDisplay,
      // The same words as in the message, so two open pages cannot be mixed up.
      message: Object.fromEntries(Object.entries(this.#textsOf(entry, null)).map(([lang, x]) => [lang, x.body])),
      required: [...entry.required],
      satisfied: Array.from(entry.satisfied),
      webauthnChallenge: entry.webauthnChallenge,
      expiresAt: entry.expiresAt,
      factors: this.#twoFactorStore ? this.#twoFactorStore.summary() : { totpEnrolled: false, passkeyCount: 0, lockedGlobal: false, passkeys: [] },
    };
  }

  /**
   * The message for the owner. `text` is complete (English, answered with the code). `reply` is for the
   * daemon only: the code, and both languages with both endings, so the plugin can offer a swipe answer.
   * `chat`: { key, profile }, the profile's own approval chat; `moved`: { profile, why }, why it is not asked there.
   * @param {any} approvalId @param {Record<string, any>} [opts1]
   */
  noticeFor(approvalId, { base2faUrl, chat = null, moved = null } = {}) {
    const entry = this.#pending.get(approvalId);
    if (!entry) throw new Error(`unknown approval id: ${approvalId}`);
    const texts = this.#textsOf(entry, entry.verifyToken
      ? base2faUrl ? `${base2faUrl.replace(/\/$/, '')}/2fa/${entry.verifyToken}` : `2fa-token:${entry.verifyToken}`
      : null);
    return {
      text: [texts.en.body, texts.en.code].filter(Boolean).join('\n'),
      reply: {
        // Only a request that one code answers alone: a swipe never stands for a 2FA.
        code: entry.code && !entry.required.includes('ask-2fa') ? entry.code : null,
        choices: entry.choices,
        expiresAt: entry.expiresAt,
        texts,
        ...(chat ? { chat } : {}),
        ...(moved ? { moved } : {}),
      },
    };
  }

  #textsOf(entry, verifyUrl) {
    return renderApproval({
      kind: entry.kind,
      profile: entry.profile,
      action: entry.action,
      target: entry.target,
      chatKey: entry.chatKey,
      required: entry.required,
      satisfied: [...entry.satisfied],
      code: entry.required.includes('ask') ? entry.code : null,
      choices: entry.choices,
      verifyUrl,
      ttlMs: entry.expiresAt - entry.createdAt,
      ref: entry.ref,
      view: entry.view,
    });
  }

  renderNotice(approvalId, opts = {}) {
    return this.noticeFor(approvalId, opts).text;
  }

  #syncStatus(entry) {
    if (entry.status !== 'pending') return;
    if (entry.required.every((gate) => entry.satisfied.has(gate))) {
      entry.status = 'approved';
      // The time to use an approval counts from the approval, not from the request.
      const t = this.#now();
      entry.approvedAt = t;
      // Never longer than the default: the broker starts the run by itself, so this only covers a full queue.
      entry.expiresAt = t + Math.min(entry.ttlMs, CHALLENGE_TTL_MS);
      const cb = this.#onApproved;
      if (cb) {
        const summary = this.#publicSummary(entry);
        queueMicrotask(() => {
          Promise.resolve()
            .then(() => cb(summary))
            .catch((err) => logMetadataOnly('approvals', 'on-approved-failed', err));
        });
      }
    }
  }

  satisfyOwnerTurn(approvalId) {
    const entry = this.#pending.get(approvalId);
    if (!entry) throw new Error(`unknown approval id: ${approvalId}`);
    if (this.#now() > entry.expiresAt) {
      entry.status = 'expired';
      throw new Error('approval expired');
    }
    if (entry.status !== 'pending') {
      throw new Error(`approval is not pending (status: ${entry.status})`);
    }
    if (!entry.required.includes('owner-turn')) {
      throw new Error('approval does not accept owner-turn');
    }
    entry.satisfied.add('owner-turn');
    this.#syncStatus(entry);
    return this.#publicSummary(entry);
  }

  #recordBadAskAttempt(t) {
    this.#globalFailedAskTimestamps.push(t);
    for (const entry of this.#pending.values()) {
      if (entry.status !== 'pending' || !entry.required.includes('ask')) continue;
      entry.failedAskAttempts += 1;
    }
    const alertTriggered =
      this.#globalFailedAskTimestamps.length === MAX_BAD_ASK_ATTEMPTS ||
      this.#globalFailedAskTimestamps.length === MAX_GLOBAL_ASK_FAILS;
    if (alertTriggered && typeof this.#onSecurityAlert === 'function') {
      void Promise.resolve(
        this.#onSecurityAlert({
          type: 'ask-lockout',
          text: 'SECURITY ALERT: Repeated invalid /secret approve attempts triggered ask throttling.',
        }),
      ).catch((err) => logMetadataOnly('approvals', 'security-alert-failed', err));
    }
    return { throttledNow: this.#globalFailedAskTimestamps.length >= MAX_GLOBAL_ASK_FAILS, alertTriggered };
  }

  decideAskByCode({ code, decision = 'approve', ownerId = 'owner', choice = null }) {
    const t = this.#now();
    this.#pruneExpired();
    if (this.#globalFailedAskTimestamps.length >= MAX_GLOBAL_ASK_FAILS) {
      return {
        ok: false,
        status: 429,
        throttled: true,
        reason: 'too many invalid approval code attempts; try again later',
      };
    }

    const normalized = normalizeAskCode(code);
    if (!normalized) {
      this.#recordBadAskAttempt(t);
      return { ok: false, status: 400, reason: 'approval code is required' };
    }

    const givenBuf = Buffer.from(normalized, 'utf8');
    let matched = null;
    for (const entry of this.#pending.values()) {
      if (!entry.code) continue;
      const expectedBuf = Buffer.from(normalizeAskCode(entry.code), 'utf8');
      if (givenBuf.length === expectedBuf.length && timingSafeEqual(givenBuf, expectedBuf)) {
        matched = entry;
      }
    }

    if (!matched) {
      const { throttledNow } = this.#recordBadAskAttempt(t);
      if (throttledNow) {
        return {
          ok: false,
          status: 429,
          lockoutTriggered: true,
          reason: 'invalid approval code; approval verification temporarily throttled after repeated failures',
        };
      }
      return { ok: false, status: 404, reason: 'invalid approval code' };
    }
    if (t > matched.expiresAt) {
      matched.status = 'expired';
      return { ok: false, status: 410, reason: 'approval code expired' };
    }
    if (decision === 'deny' && matched.status === 'consumed') {
      return { ok: false, status: 409, reason: 'this request already runs or has run; a deny cannot stop it' };
    }
    // An approved request that has not run yet can still be denied.
    if (matched.status !== 'pending' && !(decision === 'deny' && matched.status === 'approved')) {
      return { ok: false, status: matched.status === 'locked' ? 429 : 409, reason: `approval already ${matched.status}` };
    }
    if (!matched.required.includes('ask')) {
      return { ok: false, status: 403, reason: 'this request requires 2FA approval, not a chat code' };
    }

    if (decision === 'deny') {
      matched.status = 'denied';
      matched.decidedBy = ownerId;
      return { ok: true, status: 'denied', approval: this.#publicSummary(matched) };
    }

    if (matched.choices) {
      const n = typeof choice === 'number' ? choice : /^[0-9]{1,3}$/.test(String(choice ?? '')) ? Number(choice) : NaN;
      if (!Number.isInteger(n) || n < 1 || n > matched.choices) {
        // The code was right: no bad-attempt count, the approval stays open.
        return { ok: false, status: 400, reason: `several entries fit: reply /secret approve <code> <1-${matched.choices}>` };
      }
      matched.choice = n;
    }
    matched.satisfied.add('ask');
    matched.decidedBy = ownerId;
    this.#syncStatus(matched);
    return { ok: true, status: matched.status, approval: this.#publicSummary(matched) };
  }

  verify2faByToken(verifyToken, payload = {}) {
    const t = this.#now();
    const entry = this.#findByVerifyToken(verifyToken);
    if (!entry) {
      return { ok: false, status: 404, reason: 'unknown approval challenge' };
    }
    if (t > entry.expiresAt) {
      if (entry.status === 'pending') entry.status = 'expired';
      return { ok: false, status: 410, reason: 'approval challenge expired' };
    }
    if (entry.status === 'locked') {
      return { ok: false, status: 429, reason: 'challenge locked after too many failed attempts' };
    }
    if (entry.status !== 'pending') {
      return { ok: false, status: 409, reason: `challenge is already ${entry.status}` };
    }
    if (!entry.required.includes('ask-2fa')) {
      return { ok: false, status: 403, reason: 'challenge does not accept ask-2fa' };
    }

    if (payload.decision === 'deny') {
      entry.status = 'denied';
      return { ok: true, status: 'denied', approval: this.#publicSummary(entry) };
    }

    if (!this.#twoFactorStore || !this.#twoFactorStore.hasEnrolledFactors()) {
      return { ok: false, status: 403, reason: 'no 2FA passkey or TOTP is enrolled on broker' };
    }

    const res = this.#twoFactorStore.verifyFactor({
      kind: payload.kind,
      code: payload.code,
      credentialId: payload.credentialId,
      clientDataJSON: payload.clientDataJSON,
      authenticatorData: payload.authenticatorData,
      signature: payload.signature,
      expectedChallenge: entry.webauthnChallenge,
      expectedOrigin: payload.expectedOrigin,
      expectedRpId: payload.expectedRpId,
    });

    if (!res.ok) {
      entry.failed2faAttempts++;
      if (res.lockedGlobal || entry.failed2faAttempts >= MAX_GLOBAL_2FA_FAILURES) {
        entry.status = 'locked';
      }
      return {
        ok: false,
        status: entry.status === 'locked' ? 429 : res.status ?? 401,
        reason: res.reason,
        alertOwner: res.alertOwner ?? null,
      };
    }

    entry.satisfied.add('ask-2fa');
    this.#syncStatus(entry);
    return {
      ok: true,
      status: entry.status,
      factor: res.factor,
      approval: this.#publicSummary(entry),
    };
  }

  consumeApproval(
    approvalId,
    { kind = 'action', action = null, target = null, profile, chatKey, argHash, scriptHash = '', requiredGates = null },
  ) {
    const t = this.#now();
    const entry = this.#pending.get(approvalId);
    if (!entry) {
      throw new Error(`unknown approval id: ${typeof approvalId === 'string' ? approvalId : typeof approvalId}`);
    }
    if (t > entry.expiresAt) {
      if (entry.status === 'pending') entry.status = 'expired';
      throw new Error('approval has expired');
    }
    if (entry.status === 'consumed') {
      throw new Error('approval has already been consumed');
    }
    if (entry.status === 'pending') {
      throw new Error(`approval is still pending (missing: ${entry.required.filter((g) => !entry.satisfied.has(g)).join(', ')})`);
    }
    if (entry.status !== 'approved') {
      throw new Error(`approval cannot be consumed (status: ${entry.status})`);
    }
    if (Array.isArray(requiredGates)) {
      if (entry.required.length !== requiredGates.length || !entry.required.every((g, i) => g === requiredGates[i])) {
        throw new Error('approval gates no longer match current policy');
      }
    }
    if (!entry.required.every((g) => entry.satisfied.has(g))) {
      throw new Error('approval missing required verification gates');
    }
    if (entry.kind !== kind) {
      throw new Error(`approval kind mismatch: expected ${entry.kind}, got ${kind}`);
    }
    if ((entry.action ?? null) !== (action ?? null) || (entry.target ?? null) !== (target ?? action ?? null)) {
      throw new Error('approval target/action binding mismatch');
    }
    if (entry.profile !== profile) {
      throw new Error('approval profile binding mismatch');
    }
    if (chatKey !== undefined && (entry.chatKey ?? '') !== (typeof chatKey === 'string' ? chatKey : '')) {
      throw new Error('approval chatKey binding mismatch');
    }
    if (entry.argHash !== argHash) {
      throw new Error('approval argument binding mismatch');
    }
    if (entry.scriptHash !== scriptHash) {
      throw new Error('approval script hash binding mismatch');
    }

    entry.status = 'consumed';
    return this.#publicSummary(entry);
  }
}
