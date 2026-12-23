import { logMetadataOnly } from './security/fs-safe.mjs';
import { createDecipheriv, createECDH, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { zeroBuffer } from './storage/vault.mjs';

export const MAX_ACTIVE_DROPS = 8;
export const MIN_DROP_TTL_SECONDS = 60;
export const MAX_DROP_TTL_SECONDS = 900;
export const DEFAULT_DROP_TTL_SECONDS = 600;
export const MAX_DROP_FAILURES = 5;
export const DEFAULT_FAILURE_BACKOFF_MS = 1000;
export const MAX_SECRET_PLAINTEXT_BYTES = 32 * 1024;
export const MAX_CIPHERTEXT_BYTES = 48 * 1024;
export const MAX_NOTES_LENGTH = 1024;
export const MAX_LOGIN_USERNAME_LENGTH = 512;
export const MAX_LOGIN_URL_LENGTH = 2048;
export const MAX_LOGIN_OTP_LENGTH = 1024;
/** Cloudflare ends the TLS of a quick tunnel and passes on the page that encrypts, so it could change that page. */
export const LOGIN_OVER_CLOUDFLARED = 'a login form is not allowed over cloudflared, because Cloudflare could read what you type in it; use via:tailscale or via:localhost';
const CLOUDFLARED_NOTE = 'Note: this link goes over Cloudflare. The page encrypts the value, but Cloudflare sends you that page and could change it to read the value. For a value that matters, use via:tailscale.';
/** What to say under the link of a drop. */
export const cloudflaredNote = (drop) => (drop?.transport === 'cloudflared' ? `\n${CLOUDFLARED_NOTE}` : '');
export const DROP_FORMS = Object.freeze(['login']);
export const DAEMON_HANDOFF_TTL_MS = 30_000;
export const MAX_HANDOFF_WAIT_MS = 20_000;
export const DROP_PROTOCOL_INFO_PREFIX = 'angelia-secrets-drop-v1:';
const RECENT_INACTIVE_TTL_MS = 60 * 60_000;
const MAX_RECENT_INACTIVE = 256;

const DROP_KINDS = new Set(['set', 'unlock', 'auto-unlock', 'once']);
/** Forms that ask for the vault password. */
export const isVaultPasswordKind = (kind) => kind === 'unlock' || kind === 'auto-unlock';
const DROP_TRANSPORTS = new Set(['localhost', 'tailscale', 'cloudflared']);
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const hexIdRe = /^[0-9a-f]{16}$/;
const hexDropIdRe = /^[0-9a-f]{64}$/;
const TMUX_TARGET_RE = /^[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+(?:\.[0-9]+)?)?$/;
const GH_HOSTNAME_RE = /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

export function validateTmuxTarget(raw) {
  if (typeof raw !== 'string') {
    throw new Error('tmux target must be a non-empty string');
  }
  const target = raw.trim();
  if (!target || target.length > 128 || target.startsWith('-') || !TMUX_TARGET_RE.test(target)) {
    throw new Error(`invalid tmux target: ${target || '(empty)'}`);
  }
  return target;
}

export function validateGhHostname(raw) {
  if (typeof raw !== 'string') {
    throw new Error('gh hostname must be a string');
  }
  const host = raw.trim().toLowerCase();
  if (!host || host.startsWith('-') || !GH_HOSTNAME_RE.test(host)) {
    throw new Error(`invalid GitHub hostname: ${host || '(empty)'}`);
  }
  return host;
}

export function isValidDropTransport(transport) {
  return typeof transport === 'string' && DROP_TRANSPORTS.has(transport);
}

export function isValidDropKind(kind) {
  return typeof kind === 'string' && DROP_KINDS.has(kind);
}

export function buildDropAad(dropId, kind, target, form = null) {
  // The form (login) is bound into the AAD: a link whose `f=` was removed or added fails to decrypt.
  return Buffer.from(`${DROP_PROTOCOL_INFO_PREFIX}${dropId}:${kind}${form ? `+${form}` : ''}:${target}`, 'utf8');
}

export function buildDropHkdfInfo(dropId, clientPubBuf, serverPubBuf) {
  return Buffer.concat([
    Buffer.from(`${DROP_PROTOCOL_INFO_PREFIX}${dropId}:`, 'utf8'),
    clientPubBuf,
    serverPubBuf,
  ]);
}

export function buildDropProofTranscript(dropId, clientPubBuf, saltBuf, ivBuf, ciphertextBuf) {
  return Buffer.concat([
    Buffer.from(dropId, 'utf8'),
    clientPubBuf,
    saltBuf,
    ivBuf,
    ciphertextBuf,
  ]);
}

export function buildDropFragment({ serverPubBuf, submitTokenBuf, kind, target, form = null }) {
  return (
    `#k=${serverPubBuf.toString('base64url')}` +
    `&t=${submitTokenBuf.toString('base64url')}` +
    `&m=${encodeURIComponent(kind)}` +
    `&l=${encodeURIComponent(target)}` +
    (form ? `&f=${encodeURIComponent(form)}` : '')
  );
}

export function isValidDropForm(form) {
  return form === null || form === undefined || (typeof form === 'string' && DROP_FORMS.includes(form));
}

const BASE32_RE = /^[A-Z2-7]+=*$/;

/**
 * Normalize a TOTP seed typed on the login drop page: an otpauth:// URI is kept as is (after checks),
 * a bare base32 seed becomes an otpauth://totp URI (the KeePassXC "otp" field format).
 * Errors never include the value.
 */
export function normalizeOtpInput(raw, label) {
  if (typeof raw !== 'string') throw new Error('otp must be a string');
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.length > MAX_LOGIN_OTP_LENGTH || UNSAFE_TEXT_RE.test(trimmed)) {
    throw new Error('otp is too long or has control characters');
  }
  let seed;
  let issuer = 'Angelia';
  let account = label;
  const params = [];
  if (/^otpauth:\/\//i.test(trimmed)) {
    let u;
    try {
      u = new URL(trimmed);
    } catch {
      throw new Error('otp URI is not a valid otpauth:// URI');
    }
    if (u.protocol !== 'otpauth:' || u.host.toLowerCase() !== 'totp') {
      throw new Error('otp URI must be otpauth://totp/... (TOTP only)');
    }
    const secrets = u.searchParams.getAll('secret');
    if (secrets.length !== 1) throw new Error('otp URI must carry exactly one secret= parameter');
    seed = secrets[0];
    const issuers = u.searchParams.getAll('issuer');
    if (issuers.length > 1) throw new Error('otp URI must carry at most one issuer= parameter');
    let pathLabel = '';
    try {
      pathLabel = decodeURIComponent(u.pathname.replace(/^\/+/, ''));
    } catch {
      throw new Error('otp URI label is not valid');
    }
    if (UNSAFE_TEXT_RE.test(pathLabel) || (issuers[0] && UNSAFE_TEXT_RE.test(issuers[0]))) {
      throw new Error('otp URI label has control characters');
    }
    const colon = pathLabel.indexOf(':');
    if (issuers[0]) issuer = issuers[0];
    else if (colon > 0) issuer = pathLabel.slice(0, colon);
    if (pathLabel) account = colon >= 0 ? pathLabel.slice(colon + 1) : pathLabel;
    for (const key of u.searchParams.keys()) {
      if (!['secret', 'issuer', 'digits', 'period', 'algorithm'].includes(key)) {
        throw new Error('otp URI has a parameter that is not supported (allowed: secret, issuer, digits, period, algorithm)');
      }
    }
    const digits = u.searchParams.getAll('digits');
    if (digits.length > 1 || (digits.length === 1 && !/^[678]$/.test(digits[0]))) throw new Error('otp digits must be 6, 7 or 8');
    if (digits.length === 1) params.push(`digits=${digits[0]}`);
    const period = u.searchParams.getAll('period');
    if (period.length > 1 || (period.length === 1 && !(/^\d{2,3}$/.test(period[0]) && Number(period[0]) >= 15 && Number(period[0]) <= 120))) {
      throw new Error('otp period must be 15..120 seconds');
    }
    if (period.length === 1) params.push(`period=${Number(period[0])}`);
    const algorithm = u.searchParams.getAll('algorithm').map((a) => a.toUpperCase());
    if (algorithm.length > 1 || (algorithm.length === 1 && !['SHA1', 'SHA256', 'SHA512'].includes(algorithm[0]))) {
      throw new Error('otp algorithm must be SHA1, SHA256 or SHA512');
    }
    if (algorithm.length === 1) params.push(`algorithm=${algorithm[0]}`);
  } else {
    seed = trimmed;
  }
  const clean = seed.replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/, '');
  if (!BASE32_RE.test(clean) || clean.length < 16) {
    throw new Error('otp must be an otpauth://totp URI or a base32 seed (at least 16 characters)');
  }
  // Built again from checked parts, so what is stored is what was checked.
  const query = [`secret=${clean}`, `issuer=${encodeURIComponent(issuer)}`, ...params].join('&');
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?${query}`;
}

/** The login URL goes into the KDBX URL field, which KeePass-family clients may open or run
 *  (`cmd://`). Only http and https are accepted. Errors never include the value. */
export function normalizeLoginUrl(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (UNSAFE_TEXT_RE.test(trimmed)) throw fieldError('url has control or invisible characters');
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw fieldError('url must be a full http:// or https:// address');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw fieldError('url must use http:// or https://');
  }
  if (!/^https?:\/\//i.test(trimmed)) throw fieldError('url must be a full http:// or https:// address');
  if (u.username || u.password) throw fieldError('url must not hold a user name or password (use the fields above)');
  return u.href;
}

/** A login-field error after the proof and decryption passed: the sender holds the link, so it is a
 *  typing error, not an attack. The server answers 422 without counting a failed proof. */
function fieldError(message) {
  const err = new Error(message);
  err.postAuthValidation = true;
  return err;
}

// Unicode control, format (bidi, zero-width) and line/paragraph separators.
const UNSAFE_TEXT_RE = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

function optionalBoundedString(val, name, maxLen) {
  if (val === undefined || val === null) return undefined;
  if (typeof val !== 'string') throw fieldError(`${name} must be a string`);
  if (val.length > maxLen) throw fieldError(`${name} exceeds ${maxLen} characters`);
  return val.length > 0 ? val : undefined;
}

function preProofError(message) {
  const err = new Error(message);
  err.preProofError = true;
  return err;
}

function decodeBase64UrlFixed(raw, expectedBytes, label, maxStrLen = null) {
  const strCap = maxStrLen ?? (expectedBytes !== null ? Math.ceil((expectedBytes * 4) / 3) : 65536);
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > strCap || !BASE64URL_RE.test(raw)) {
    throw preProofError(`invalid ${label} encoding`);
  }
  const buf = Buffer.from(raw, 'base64url');
  if (expectedBytes !== null && buf.length !== expectedBytes) {
    throw preProofError(`invalid ${label} length`);
  }
  return buf;
}

export function decryptDropSubmission(drop, payload) {
  if (!drop || !drop.ecdh || !drop.submitTokenBuf || !drop.serverPubBuf) {
    throw new Error('drop cryptographic state is unavailable');
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw preProofError('submission payload must be an object');
  }

  const clientPubBuf = decodeBase64UrlFixed(payload.clientPub, 65, 'clientPub', 87);
  if (clientPubBuf[0] !== 0x04) {
    throw preProofError('clientPub must be an uncompressed P-256 point');
  }
  const saltBuf = decodeBase64UrlFixed(payload.salt, 32, 'salt', 43);
  const ivBuf = decodeBase64UrlFixed(payload.iv, 12, 'iv', 16);
  const proofBuf = decodeBase64UrlFixed(payload.proof, 32, 'proof', 43);
  const ciphertextBuf = decodeBase64UrlFixed(payload.ciphertext, null, 'ciphertext', 65536);
  if (ciphertextBuf.length < 17 || ciphertextBuf.length > MAX_CIPHERTEXT_BYTES) {
    throw preProofError('invalid ciphertext length');
  }

  const transcript = buildDropProofTranscript(drop.dropId, clientPubBuf, saltBuf, ivBuf, ciphertextBuf);
  const expectedProof = createHmac('sha256', drop.submitTokenBuf).update(transcript).digest();
  if (expectedProof.length !== proofBuf.length || !timingSafeEqual(expectedProof, proofBuf)) {
    throw Object.assign(new Error('invalid drop submission proof'), { badProof: true });
  }

  let sharedSecret = null;
  let aesKeyBuf = null;
  let plaintextBuf = null;
  try {
    try {
      sharedSecret = drop.ecdh.computeSecret(clientPubBuf);
    } catch {
      throw new Error('invalid ECDH client public key');
    }
    const info = buildDropHkdfInfo(drop.dropId, clientPubBuf, drop.serverPubBuf);
    aesKeyBuf = Buffer.from(hkdfSync('sha256', sharedSecret, saltBuf, info, 32));

    const enc = ciphertextBuf.subarray(0, -16);
    const tag = ciphertextBuf.subarray(-16);
    const aad = buildDropAad(drop.dropId, drop.kind, drop.target, drop.form ?? null);

    const decipher = createDecipheriv('aes-256-gcm', aesKeyBuf, ivBuf);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    try {
      plaintextBuf = Buffer.concat([decipher.update(enc), decipher.final()]);
    } catch {
      throw new Error('failed to authenticate drop ciphertext');
    }

    let parsed;
    try {
      parsed = JSON.parse(plaintextBuf.toString('utf8'));
    } catch {
      throw new Error('decrypted drop payload is not valid JSON');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.v !== 1) {
      throw new Error('decrypted drop payload has unsupported format');
    }
    if (typeof parsed.secret !== 'string' || parsed.secret.length === 0) {
      throw new Error('secret value must be a non-empty string');
    }
    if (Buffer.byteLength(parsed.secret, 'utf8') > MAX_SECRET_PLAINTEXT_BYTES) {
      throw new Error(`secret value exceeds ${MAX_SECRET_PLAINTEXT_BYTES} bytes`);
    }
    let notes;
    if (parsed.notes !== undefined && parsed.notes !== null) {
      if (typeof parsed.notes !== 'string') {
        throw new Error('notes must be a string');
      }
      if (parsed.notes.length > MAX_NOTES_LENGTH) {
        throw new Error(`notes exceed ${MAX_NOTES_LENGTH} characters`);
      }
      if (parsed.notes.length > 0) {
        notes = parsed.notes;
      }
    }
    const userName = optionalBoundedString(parsed.userName, 'userName', MAX_LOGIN_USERNAME_LENGTH);
    if (userName !== undefined && UNSAFE_TEXT_RE.test(userName)) throw fieldError('userName has control or invisible characters');
    const urlRaw = optionalBoundedString(parsed.url, 'url', MAX_LOGIN_URL_LENGTH);
    const url = urlRaw === undefined ? undefined : normalizeLoginUrl(urlRaw);
    const otpRaw = optionalBoundedString(parsed.otp, 'otp', MAX_LOGIN_OTP_LENGTH);
    const hasLoginFields = userName !== undefined || url !== undefined || otpRaw !== undefined;
    if (hasLoginFields && drop.form !== 'login') {
      throw fieldError('login fields are only accepted on a login drop');
    }
    let otpBuf;
    if (otpRaw !== undefined) {
      let normalized;
      try {
        normalized = normalizeOtpInput(otpRaw, drop.target);
      } catch (otpErr) {
        throw fieldError(otpErr.message);
      }
      if (normalized) otpBuf = Buffer.from(normalized, 'utf8');
    }
    return {
      secretBuf: Buffer.from(parsed.secret, 'utf8'),
      ...(notes !== undefined ? { notes } : {}),
      ...(userName !== undefined ? { userName } : {}),
      ...(url !== undefined ? { url } : {}),
      ...(otpBuf !== undefined ? { otpBuf } : {}),
    };
  } finally {
    zeroBuffer(sharedSecret);
    zeroBuffer(aesKeyBuf);
    zeroBuffer(plaintextBuf);
  }
}

export async function encryptDropSubmission({
  dropId,
  serverPubB64u,
  submitTokenB64u,
  kind,
  target,
  secret,
  notes,
  login = null,
  form = null,
}) {
  const serverPubBuf = decodeBase64UrlFixed(serverPubB64u, 65, 'serverPub');
  const submitTokenBuf = decodeBase64UrlFixed(submitTokenB64u, 32, 'submitToken');
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto subtle API is unavailable');
  }

  const clientKp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const clientPubRaw = new Uint8Array(await subtle.exportKey('raw', clientKp.publicKey));
  const importedServerPub = await subtle.importKey('raw', serverPubBuf, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const sharedBits = await subtle.deriveBits({ name: 'ECDH', public: importedServerPub }, clientKp.privateKey, 256);

  const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const info = buildDropHkdfInfo(dropId, Buffer.from(clientPubRaw), serverPubBuf);
  const hkdfBase = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const payloadObj = { v: 1, secret };
  if (typeof notes === 'string' && notes.length > 0) {
    payloadObj.notes = notes;
  }
  if (login && typeof login === 'object') {
    for (const key of ['userName', 'url', 'otp']) {
      if (typeof login[key] === 'string' && login[key].length > 0) payloadObj[key] = login[key];
    }
  }
  const plaintext = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  const aad = buildDropAad(dropId, kind, target, form || null);
  const ciphertext = Buffer.from(
    await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, aesKey, plaintext),
  );
  zeroBuffer(plaintext);

  const transcript = buildDropProofTranscript(
    dropId,
    Buffer.from(clientPubRaw),
    Buffer.from(salt),
    Buffer.from(iv),
    ciphertext,
  );
  const hmacKey = await subtle.importKey('raw', submitTokenBuf, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const proof = Buffer.from(await subtle.sign('HMAC', hmacKey, transcript));

  return {
    clientPub: Buffer.from(clientPubRaw).toString('base64url'),
    salt: Buffer.from(salt).toString('base64url'),
    iv: Buffer.from(iv).toString('base64url'),
    ciphertext: ciphertext.toString('base64url'),
    proof: proof.toString('base64url'),
  };
}

function hasAsciiControlChar(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

function validateConsumerSpec(kind, consumer) {
  if (kind !== 'once') {
    if (consumer !== null && consumer !== undefined) {
      throw new Error(`consumer is only allowed for once drops (got drop kind "${kind}")`);
    }
    return null;
  }
  if (!consumer || typeof consumer !== 'object' || Array.isArray(consumer)) {
    throw new Error('once drops require a consumer specification');
  }
  if (consumer.kind === 'action') {
    if (typeof consumer.action !== 'string' || !consumer.action) {
      throw new Error('action consumer requires non-empty action name');
    }
    if (typeof consumer.secretName !== 'string' || !consumer.secretName) {
      throw new Error('action consumer requires non-empty secretName');
    }
    const args = Array.isArray(consumer.args) ? [...consumer.args] : [];
    return {
      kind: 'action',
      action: consumer.action,
      secretName: consumer.secretName,
      args,
    };
  }
  if (consumer.kind === 'claude-login') {
    const target = validateTmuxTarget(consumer.target);
    return {
      kind: 'claude-login',
      target,
    };
  }
  if (consumer.kind === 'gh-login') {
    const hostname = consumer.hostname === undefined ? 'github.com' : validateGhHostname(consumer.hostname);
    return {
      kind: 'gh-login',
      hostname,
    };
  }
  throw new Error(`unsupported one-time drop consumer: ${String(consumer.kind)}`);
}

function wipeDropCryptoState(drop) {
  zeroBuffer(drop.submitTokenBuf);
  zeroBuffer(drop.serverPrivBuf);
  if (drop.ecdh) {
    try {
      const dummy = randomBytes(drop.serverPrivBuf.length);
      drop.ecdh.setPrivateKey(dummy);
      zeroBuffer(dummy);
    } catch {
      // Ignore if Node rejects weak/unusual random ECDH key during wipe.
    }
    drop.ecdh = null;
  }
}

export class DropStore {
  #now;
  #maxActiveDrops;
  #maxFailures;
  #failureBackoffMs;
  #handoffTtlMs;
  #onDropInactive;
  #dropsById = new Map();
  #dropsByDropId = new Map();
  #handoffs = new Map();
  #claimWaiters = new Map();

  constructor({
    now = () => Date.now(),
    maxActiveDrops = MAX_ACTIVE_DROPS,
    maxFailures = MAX_DROP_FAILURES,
    failureBackoffMs = DEFAULT_FAILURE_BACKOFF_MS,
    handoffTtlMs = DAEMON_HANDOFF_TTL_MS,
    onDropInactive = null,
  } = {}) {
    this.#now = now;
    this.#maxActiveDrops = maxActiveDrops;
    this.#maxFailures = maxFailures;
    this.#failureBackoffMs = failureBackoffMs;
    this.#handoffTtlMs = handoffTtlMs;
    this.#onDropInactive = onDropInactive;
  }

  get activeCount() {
    this.pruneExpired();
    return this.#dropsById.size;
  }

  hasActiveForTransport(transport) {
    this.pruneExpired();
    for (const drop of this.#dropsById.values()) {
      if (drop.transport === transport) return true;
    }
    return false;
  }

  hasCloudflaredActive() {
    return this.hasActiveForTransport('cloudflared');
  }

  activeCountForTransport(transport) {
    this.pruneExpired();
    let count = 0;
    for (const drop of this.#dropsById.values()) {
      if (drop.transport === transport) count += 1;
    }
    return count;
  }

  activeCountForCaller(callerKind) {
    this.pruneExpired();
    const targetKind = callerKind === 'daemon-owner' ? 'daemon-owner' : 'admin';
    let count = 0;
    for (const drop of this.#dropsById.values()) {
      if (drop.callerKind === targetKind) count += 1;
    }
    return count;
  }

  getActiveAllowedHosts(transport = null) {
    this.pruneExpired();
    const out = new Set();
    for (const drop of this.#dropsById.values()) {
      if (transport !== null && drop.transport !== transport) continue;
      for (const h of drop.allowedHosts) {
        out.add(h);
      }
    }
    return out;
  }

  createDrop({
    kind,
    target,
    transport,
    ttlSeconds = DEFAULT_DROP_TTL_SECONDS,
    allowedHosts = [],
    consumer = null,
    ownerId = 'admin',
    forbidCloudflared = false,
    callerKind = 'admin',
    approved2fa = false,
    approvedAsk = false,
    approvedOwnerTurn = true,
    approvedScriptHash = '',
    overwriteApproved = false,
    setApprovalMode = null,
    form = null,
  }) {
    this.pruneExpired();
    const normalizedCallerKind = callerKind === 'daemon-owner' ? 'daemon-owner' : 'admin';
    let callerActiveCount = 0;
    for (const existingDrop of this.#dropsById.values()) {
      if (existingDrop.callerKind === normalizedCallerKind) callerActiveCount += 1;
    }
    if (callerActiveCount >= this.#maxActiveDrops) {
      const err = new Error(
        `too many active ${normalizedCallerKind} drops (max ${this.#maxActiveDrops}); cancel existing drops first`,
      );
      err.status = 429;
      throw err;
    }
    if (!isValidDropKind(kind)) {
      const err = new Error(`invalid drop kind: ${String(kind)}`);
      err.status = 400;
      throw err;
    }
    if (!isValidDropTransport(transport)) {
      const err = new Error(`invalid drop transport: ${String(transport)}`);
      err.status = 400;
      throw err;
    }
    if (isVaultPasswordKind(kind) && transport === 'cloudflared') {
      const err = new Error('vault unlock drops are forbidden over cloudflared (H8); use tailscale or localhost');
      err.status = 403;
      throw err;
    }
    if (form === 'login' && transport === 'cloudflared') {
      const err = new Error(LOGIN_OVER_CLOUDFLARED);
      err.status = 403;
      throw err;
    }
    if (forbidCloudflared && transport === 'cloudflared') {
      const err = new Error(`${kind} drop is forbidden over cloudflared (H8); use tailscale or localhost`);
      err.status = 403;
      throw err;
    }
    if (typeof target !== 'string' || !target || target.length > 200 || hasAsciiControlChar(target)) {
      const err = new Error('invalid drop target label');
      err.status = 400;
      throw err;
    }
    if (!Number.isInteger(ttlSeconds) || ttlSeconds < MIN_DROP_TTL_SECONDS || ttlSeconds > MAX_DROP_TTL_SECONDS) {
      const err = new Error(`drop TTL must be an integer between ${MIN_DROP_TTL_SECONDS} and ${MAX_DROP_TTL_SECONDS} seconds`);
      err.status = 400;
      throw err;
    }

    if (!isValidDropForm(form) || (form && kind !== 'set')) {
      const err = new Error(`invalid drop form: ${String(form)} (only "login" on set drops)`);
      err.status = 400;
      throw err;
    }
    const cleanForm = form || null;

    const cleanConsumer = validateConsumerSpec(kind, consumer);

    const ecdh = createECDH('prime256v1');
    const serverPubBuf = Buffer.from(ecdh.generateKeys());
    const serverPrivBuf = Buffer.from(ecdh.getPrivateKey());
    const submitTokenBuf = randomBytes(32);
    const id = randomBytes(8).toString('hex');
    const dropId = randomBytes(32).toString('hex');
    const createdAt = this.#now();
    const expiresAt = createdAt + ttlSeconds * 1000;

    let claimToken = null;
    const isDaemonLogin = cleanConsumer && (cleanConsumer.kind === 'claude-login' || cleanConsumer.kind === 'gh-login');
    if (isDaemonLogin) {
      const claimTokenBuf = randomBytes(32);
      claimToken = claimTokenBuf.toString('hex');
      this.#handoffs.set(id, {
        id,
        callerKind: normalizedCallerKind,
        consumer: cleanConsumer,
        claimTokenBuf,
        secretBuf: null,
        status: 'pending',
        expiresAt,
        handoffTimer: null,
      });
    }

    const drop = {
      id,
      dropId,
      kind,
      target,
      transport,
      consumer: cleanConsumer,
      ownerId: typeof ownerId === 'string' && ownerId ? ownerId : 'admin',
      callerKind: normalizedCallerKind,
      forbidCloudflared: Boolean(forbidCloudflared),
      approved2fa: Boolean(approved2fa),
      approvedAsk: Boolean(approvedAsk),
      approvedOwnerTurn: Boolean(approvedOwnerTurn),
      approvedScriptHash: typeof approvedScriptHash === 'string' ? approvedScriptHash : '',
      overwriteApproved: Boolean(overwriteApproved),
      setApprovalMode: setApprovalMode === 'create' || setApprovalMode === 'overwrite' ? setApprovalMode : null,
      form: cleanForm,
      createdAt,
      expiresAt,
      ecdh,
      serverPubBuf,
      serverPrivBuf,
      submitTokenBuf,
      allowedHosts: new Set(
        (Array.isArray(allowedHosts) ? allowedHosts : []).map((h) => String(h).trim().toLowerCase()).filter(Boolean),
      ),
      failures: 0,
      nextAllowedAt: 0,
      malformedFailures: 0,
      nextMalformedAt: 0,
      consuming: false,
      timer: null,
      inactive: false,
    };

    const delayMs = Math.max(1, expiresAt - this.#now());
    drop.timer = setTimeout(() => {
      drop.timer = null;
      // A submission in progress ends the drop itself (complete or abort).
      if (!drop.consuming) this.#deactivateDrop(drop, 'expired');
    }, delayMs);
    drop.timer.unref?.();

    this.#dropsById.set(id, drop);
    this.#dropsByDropId.set(dropId, drop);

    const fragment = buildDropFragment({
      serverPubBuf,
      submitTokenBuf,
      kind,
      target,
      form: cleanForm,
    });

    return {
      id,
      dropId,
      kind,
      target,
      ...(cleanForm ? { form: cleanForm } : {}),
      transport,
      createdAt,
      expiresAt,
      fragment,
      ...(claimToken ? { claimToken } : {}),
    };
  }

  setAllowedHosts(id, hosts) {
    const drop = this.#dropsById.get(id);
    if (!drop) return false;
    drop.allowedHosts = new Set(
      (Array.isArray(hosts) ? hosts : []).map((h) => String(h).trim().toLowerCase()).filter(Boolean),
    );
    return true;
  }

  getById(id) {
    if (typeof id !== 'string' || !hexIdRe.test(id)) return null;
    this.pruneExpired();
    return this.#dropsById.get(id) ?? null;
  }

  // Why a recent drop is no longer active, keyed by a hash of its path id (the leak guard words its
  // notice by it: a link seen after a normal submit is not a security alarm). Bounded and short-lived.
  #recentInactive = new Map();

  #rememberInactive(drop, reason) {
    const key = createHmac('sha256', 'angelia-drop-inactive').update(drop.dropId).digest('hex');
    this.#recentInactive.set(key, { reason, at: this.#now(), id: drop.id, kind: drop.kind, target: drop.target });
    const cutoff = this.#now() - RECENT_INACTIVE_TTL_MS;
    for (const [k, v] of this.#recentInactive) {
      if (v.at < cutoff || this.#recentInactive.size > MAX_RECENT_INACTIVE) this.#recentInactive.delete(k);
      else break;
    }
  }

  /** `{ reason, id, kind, target }` for a drop that ended in the last hour, else null. */
  recentInactive(dropId) {
    if (typeof dropId !== 'string' || !hexDropIdRe.test(dropId)) return null;
    const key = createHmac('sha256', 'angelia-drop-inactive').update(dropId).digest('hex');
    const v = this.#recentInactive.get(key);
    if (!v || v.at < this.#now() - RECENT_INACTIVE_TTL_MS) return null;
    return { reason: v.reason, id: v.id, kind: v.kind, target: v.target };
  }

  getByDropId(dropId) {
    if (typeof dropId !== 'string' || !hexDropIdRe.test(dropId)) return null;
    this.pruneExpired();
    return this.#dropsByDropId.get(dropId) ?? null;
  }

  listActiveMetadata() {
    this.pruneExpired();
    return Array.from(this.#dropsById.values()).map((d) => ({
      id: d.id,
      kind: d.kind,
      target: d.target,
      transport: d.transport,
      createdAt: d.createdAt,
      expiresAt: d.expiresAt,
      failures: d.failures,
      ...(d.consumer ? { consumerKind: d.consumer.kind } : {}),
    }));
  }

  checkBackoff(drop) {
    const t = this.#now();
    const waitAuth = drop.nextAllowedAt > t ? drop.nextAllowedAt - t : 0;
    const waitMalformed = drop.nextMalformedAt > t ? drop.nextMalformedAt - t : 0;
    return {
      blocked: waitAuth > 0,
      retryAfterMs: waitAuth,
      malformedBlocked: waitMalformed > 0,
      malformedRetryAfterMs: waitMalformed,
    };
  }

  recordMalformed(drop) {
    if (!drop || drop.inactive) {
      return { burned: false, malformedFailures: 0, retryAfterMs: 0 };
    }
    drop.malformedFailures += 1;
    const baseMs = this.#failureBackoffMs > 0 ? Math.min(500, this.#failureBackoffMs) : 0;
    const backoffMs = baseMs * Math.pow(2, Math.min(drop.malformedFailures - 1, 4));
    drop.nextMalformedAt = backoffMs > 0 ? this.#now() + backoffMs : 0;
    return {
      burned: false,
      malformedFailures: drop.malformedFailures,
      retryAfterMs: backoffMs,
    };
  }

  recordFailure(drop) {
    if (!drop || drop.inactive) {
      return { burned: true, failures: this.#maxFailures, retryAfterMs: 0, attemptsRemaining: 0 };
    }
    drop.failures += 1;
    if (drop.failures >= this.#maxFailures) {
      this.#deactivateDrop(drop, 'burned');
      return { burned: true, failures: drop.failures, retryAfterMs: 0, attemptsRemaining: 0 };
    }
    const backoffMs = this.#failureBackoffMs * Math.pow(2, drop.failures - 1);
    drop.nextAllowedAt = this.#now() + backoffMs;
    return {
      burned: false,
      failures: drop.failures,
      retryAfterMs: backoffMs,
      attemptsRemaining: Math.max(0, this.#maxFailures - drop.failures),
    };
  }

  beginConsume(drop) {
    if (!drop || drop.inactive || drop.consuming) return false;
    if (this.#now() >= drop.expiresAt) {
      this.#deactivateDrop(drop, 'expired');
      return false;
    }
    drop.consuming = true;
    return true;
  }

  abortConsume(drop) {
    if (!drop || drop.inactive) return;
    drop.consuming = false;
    drop.submitting = false;
    if (drop.cancelRequested) {
      this.#deactivateDrop(drop, 'cancelled');
      return;
    }
    if (this.#now() >= drop.expiresAt) {
      this.#deactivateDrop(drop, 'expired');
    }
  }

  completeConsume(drop) {
    if (!drop || drop.inactive) return false;
    this.#deactivateDrop(drop, 'consumed');
    return true;
  }

  storeDaemonHandoff(id, secretBuf) {
    const entry = this.#handoffs.get(id);
    if (!entry) {
      throw new Error(`no daemon handoff slot for drop ${id}`);
    }
    if (!Buffer.isBuffer(secretBuf) || secretBuf.length === 0) {
      throw new Error('handoff secret buffer must be non-empty');
    }
    zeroBuffer(entry.secretBuf);
    entry.secretBuf = Buffer.from(secretBuf);
    entry.status = 'ready';
    entry.expiresAt = this.#now() + this.#handoffTtlMs;
    if (entry.handoffTimer) {
      clearTimeout(entry.handoffTimer);
    }
    entry.handoffTimer = setTimeout(() => {
      this.#expireHandoff(id, 'expired');
    }, Math.max(1, this.#handoffTtlMs));
    entry.handoffTimer.unref?.();

    this.#wakeClaimWaiters(id);
  }

  async claimDaemonHandoff({ id, claimToken, waitMs = 15_000 }) {
    this.pruneExpired();
    if (typeof id !== 'string' || !hexIdRe.test(id) || typeof claimToken !== 'string' || !/^[0-9a-f]{64}$/.test(claimToken)) {
      return { ok: false, status: 'forbidden', error: 'valid drop id and claimToken are required' };
    }
    const entry = this.#handoffs.get(id);
    if (!entry) {
      return { ok: false, status: 'not_found', error: `unknown or expired handoff for drop ${id}` };
    }
    const providedBuf = Buffer.from(claimToken, 'hex');
    if (providedBuf.length !== entry.claimTokenBuf.length || !timingSafeEqual(providedBuf, entry.claimTokenBuf)) {
      return { ok: false, status: 'forbidden', error: 'invalid claimToken' };
    }

    if (entry.status === 'ready' && entry.secretBuf) {
      return this.#popReadyHandoff(entry);
    }
    if (entry.status !== 'pending') {
      const terminalStatus = entry.status;
      this.#cleanupHandoff(id);
      return { ok: false, status: terminalStatus, error: `drop ${terminalStatus}` };
    }

    const boundedWait = Number.isFinite(waitMs) ? Math.max(0, Math.min(MAX_HANDOFF_WAIT_MS, waitMs)) : 0;
    if (boundedWait === 0) {
      return { ok: true, status: 'pending', consumer: entry.consumer };
    }

    await new Promise(/** @param {(value?: any) => void} resolveWait */ (resolveWait) => {
      let waiters = this.#claimWaiters.get(id);
      if (!waiters) {
        waiters = new Set();
        this.#claimWaiters.set(id, waiters);
      }
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(t);
        waiters.delete(done);
        if (waiters.size === 0) this.#claimWaiters.delete(id);
        resolveWait();
      };
      const t = setTimeout(done, boundedWait);
      t.unref?.();
      waiters.add(done);
    });

    const latest = this.#handoffs.get(id);
    if (!latest) {
      return { ok: false, status: 'expired', error: `handoff expired for drop ${id}` };
    }
    if (latest.status === 'ready' && latest.secretBuf) {
      return this.#popReadyHandoff(latest);
    }
    if (latest.status !== 'pending') {
      const terminalStatus = latest.status;
      this.#cleanupHandoff(id);
      return { ok: false, status: terminalStatus, error: `drop ${terminalStatus}` };
    }
    return { ok: true, status: 'pending', consumer: latest.consumer };
  }

  #popReadyHandoff(entry) {
    const outBuf = Buffer.from(entry.secretBuf);
    const consumer = entry.consumer;
    this.#cleanupHandoff(entry.id);
    return { ok: true, status: 'ready', consumer, secretBuf: outBuf };
  }

  #wakeClaimWaiters(id) {
    const waiters = this.#claimWaiters.get(id);
    if (!waiters) return;
    for (const fn of Array.from(waiters)) {
      fn();
    }
  }

  #expireHandoff(id, terminalStatus) {
    const entry = this.#handoffs.get(id);
    if (!entry) return;
    entry.status = terminalStatus;
    zeroBuffer(entry.secretBuf);
    entry.secretBuf = null;
    if (entry.handoffTimer) {
      clearTimeout(entry.handoffTimer);
      entry.handoffTimer = null;
    }
    this.#wakeClaimWaiters(id);
    if (!this.#claimWaiters.has(id) && terminalStatus !== 'consumed') {
      // Keep terminal status briefly unless waiters already drained; prune on next claim or cancel.
      const keepAlive = setTimeout(() => {
        this.#cleanupHandoff(id);
      }, 5000);
      keepAlive.unref?.();
      entry.handoffTimer = keepAlive;
    }
  }

  #cleanupHandoff(id) {
    const entry = this.#handoffs.get(id);
    if (!entry) return;
    if (entry.handoffTimer) {
      clearTimeout(entry.handoffTimer);
      entry.handoffTimer = null;
    }
    zeroBuffer(entry.secretBuf);
    entry.secretBuf = null;
    zeroBuffer(entry.claimTokenBuf);
    this.#handoffs.delete(id);
  }

  cancel(id, { callerKind = null } = {}) {
    const drop = this.getById(id);
    if (drop) {
      if (callerKind !== null && drop.callerKind !== callerKind) {
        return false;
      }
      // A drop whose submit handler runs already holds the decrypted value: cancelling
      // now would report "cancelled" for a value that is stored or used.
      // Mark it; a failed submission then ends it as cancelled (no restore).
      if (drop.submitting) {
        drop.cancelRequested = true;
        return false;
      }
      this.#deactivateDrop(drop, 'cancelled');
      return true;
    }
    if (typeof id === 'string' && this.#handoffs.has(id)) {
      const handoff = this.#handoffs.get(id);
      if (callerKind !== null && handoff?.callerKind !== callerKind) {
        return false;
      }
      this.#expireHandoff(id, 'cancelled');
      return true;
    }
    return false;
  }

  cancelByKind(kind) {
    let count = 0;
    for (const drop of Array.from(this.#dropsById.values())) {
      if (drop.kind === kind) {
        if (drop.submitting) {
          drop.cancelRequested = true;
          continue;
        }
        this.#deactivateDrop(drop, 'cancelled');
        count += 1;
      }
    }
    return count;
  }

  cancelAll({ callerKind = null } = {}) {
    let count = 0;
    for (const drop of Array.from(this.#dropsById.values())) {
      if (callerKind !== null && drop.callerKind !== callerKind) continue;
      if (drop.submitting) {
        drop.cancelRequested = true;
        continue;
      }
      this.#deactivateDrop(drop, 'cancelled');
      count += 1;
    }
    for (const [id, entry] of Array.from(this.#handoffs.entries())) {
      if (callerKind !== null && entry?.callerKind !== callerKind) continue;
      this.#expireHandoff(id, 'cancelled');
      this.#cleanupHandoff(id);
    }
    return count;
  }

  pruneExpired() {
    const t = this.#now();
    for (const drop of Array.from(this.#dropsById.values())) {
      if (t >= drop.expiresAt && !drop.consuming) {
        this.#deactivateDrop(drop, 'expired');
      }
    }
    for (const [id, entry] of Array.from(this.#handoffs.entries())) {
      if (entry.status === 'pending' && t >= entry.expiresAt) {
        this.#expireHandoff(id, 'expired');
      }
    }
  }

  shutdown() {
    this.cancelAll();
  }

  #deactivateDrop(drop, reason) {
    if (drop.inactive) return;
    drop.inactive = true;
    this.#rememberInactive(drop, reason);
    if (drop.timer) {
      clearTimeout(drop.timer);
      drop.timer = null;
    }
    this.#dropsById.delete(drop.id);
    this.#dropsByDropId.delete(drop.dropId);
    wipeDropCryptoState(drop);

    const handoff = this.#handoffs.get(drop.id);
    if (handoff) {
      if (reason === 'consumed') {
        // The submit handler stores secretBuf via storeDaemonHandoff before completeConsume runs.
      } else {
        this.#expireHandoff(drop.id, reason);
      }
    }

    if (typeof this.#onDropInactive === 'function') {
      try {
        this.#onDropInactive(drop, reason);
      } catch (err) {
        // A teardown callback error must not break expiry or cleanup.
        logMetadataOnly('drops', 'drop-inactive-callback-failed', err);
      }
    }
  }
}
