import { createHash, createSign } from 'node:crypto';
import { lstatSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  acquireFileLock,
  assertAbsoluteSafePath,
  assertNotInGitOrWorkspace,
  readFileSafe,
  verifyParentDirSafe,
  writeFileAtomicSafe,
} from '../security/fs-safe.mjs';
import { assertKdbxHeaderSafe } from './kdbx.mjs';
import { zeroBuffer } from './vault.mjs';

export const GDRIVE_FILE_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
const DEFAULT_API_BASE_URL = 'https://www.googleapis.com';
const DEFAULT_TOKEN_URI = 'https://oauth2.googleapis.com/token';
const DEFAULT_DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.file';
const ALLOWED_GOOGLE_TOKEN_HOSTS = new Set(['oauth2.googleapis.com', 'accounts.google.com']);
const ALLOWED_GOOGLE_API_HOSTS = new Set(['www.googleapis.com']);
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const TRANSIENT_STATUSES = new Set([408, 429, 500, 502, 503, 504]);
const RATE_LIMIT_403_REASONS = new Set(['rateLimitExceeded', 'userRateLimitExceeded']);
const MAX_RETRY_AFTER_MS = 30_000;
const MAX_REVISION_PAGES = 20;
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_TOTAL_SYNC_DEADLINE_MS = 45_000;
const DEFAULT_MAX_VAULT_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_JSON_BYTES = 1024 * 1024;
const MAX_CREDENTIALS_BYTES = 64 * 1024;
const MAX_STATE_BYTES = 64 * 1024;

export function validateGDriveFileId(fileId, label = 'Google Drive file_id') {
  if (typeof fileId !== 'string') {
    throw new Error(`${label} must be a non-empty string`);
  }
  const trimmed = fileId.trim();
  if (!GDRIVE_FILE_ID_RE.test(trimmed)) {
    throw new Error(`${label} must match 8..128 [A-Za-z0-9_-] chars`);
  }
  return trimmed;
}

/** @param {any} err @param {Record<string, any>} [opts1] */
export function sanitizeGDriveError(err, { fileId, credentialsPath, statePath, vaultPath } = {}) {
  const baseMsg = err instanceof Error ? err.message : String(err ?? 'Google Drive sync failed');
  const causeMsg = err instanceof Error && err.cause instanceof Error && err.cause.message
    ? ` (${err.cause.message})`
    : '';
  let msg = `${baseMsg}${causeMsg && !baseMsg.includes(err.cause.message) ? causeMsg : ''}`;
  msg = msg.replace(/[\r\n]+/g, ' ').trim();
  if (fileId) {
    msg = msg.split(fileId).join('[FILE_ID]');
  }
  if (credentialsPath) {
    msg = msg.split(credentialsPath).join('[CREDENTIALS_PATH]');
    const credsDir = dirname(credentialsPath);
    if (credsDir && credsDir.length > 1) {
      msg = msg.split(credsDir).join('[CREDENTIALS_DIR]');
    }
  }
  if (statePath) {
    msg = msg.split(statePath).join('[STATE_PATH]');
  }
  if (vaultPath) {
    msg = msg.split(vaultPath).join('[VAULT_PATH]');
  }
  msg = msg.replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]');
  msg = msg.replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/g, '[REDACTED_JWT]');
  msg = msg.replace(
    /("(?:access_token|refresh_token|client_secret|private_key|assertion)"\s*:\s*")[^"]*(")/gi,
    '$1[REDACTED]$2',
  );
  msg = msg.replace(/((?:access_token|refresh_token|client_secret|assertion)=)[^&\s]+/gi, '$1[REDACTED]');
  msg = msg.replace(/-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----/g, '[REDACTED_KEY]');
  if (msg.length > 240) {
    msg = msg.slice(0, 237) + '...';
  }
  return msg || 'Google Drive sync failed';
}

function validateEndpointUrl(rawUrl, allowedHosts, allowInsecureTestUrls, label) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new Error(`invalid ${label}: ${String(rawUrl)}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not embed credentials`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`${label} must not contain query parameters or fragments`);
  }
  const host = parsed.hostname.toLowerCase();
  if (allowInsecureTestUrls) {
    if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(host)) {
      return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
    }
    if (parsed.protocol === 'https:' && (allowedHosts.has(host) || LOOPBACK_HOSTS.has(host))) {
      return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
    }
    throw new Error(`${label} must use allowed Google hosts or loopback test URL (got ${parsed.origin})`);
  }
  if (parsed.protocol !== 'https:' || !allowedHosts.has(host)) {
    throw new Error(`${label} must use https:// with an official Google endpoint (${Array.from(allowedHosts).join(', ')})`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, '')}`;
}

function md5Hex(buf) {
  return createHash('md5').update(buf).digest('hex');
}

function parseRetryAfterMs(headerVal) {
  if (!headerVal) return null;
  const trimmed = String(headerVal).trim();
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const secs = Number(trimmed);
    if (Number.isFinite(secs) && secs >= 0) {
      return Math.min(MAX_RETRY_AFTER_MS, Math.round(secs * 1000));
    }
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(MAX_RETRY_AFTER_MS, delta);
    return 0;
  }
  return null;
}

function scrubCredentialObject(creds) {
  if (!creds || typeof creds !== 'object') return;
  for (const k of ['client_secret', 'refresh_token', 'private_key', 'private_key_id']) {
    if (Object.hasOwn(creds, k)) {
      creds[k] = '';
    }
  }
}

async function readResponseBytesBounded(res, maxBytes, label) {
  const cl = res.headers?.get?.('content-length');
  if (cl !== null && cl !== undefined && String(cl).trim() !== '') {
    if (!/^\d+$/.test(String(cl).trim())) {
      await res.body?.cancel?.().catch(() => {});
      throw new Error(`${label} returned invalid content-length`);
    }
    const declared = Number(cl);
    if (declared > maxBytes) {
      await res.body?.cancel?.().catch(() => {});
      throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`);
    }
  }

  if (!res.body || typeof res.body.getReader !== 'function') {
    const ab = await res.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`);
    }
    return Buffer.from(ab);
  }

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error(`${label} exceeds maximum size of ${maxBytes} bytes`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

export class GDriveKdbxSync {
  #vault;
  #fileId;
  #credentialsPath;
  #statePath;
  #workspaceDirs;
  #forbidGit;
  #allowedOwnerUids;
  #allowInsecureTestUrls;
  #apiBaseUrl;
  #tokenUriOverride;
  #scope;
  #fetchFn;
  #timeoutMs;
  #maxVaultBytes;
  #maxJsonBytes;
  #maxTransientRetries;
  #maxConflictRetries;
  #baseBackoffMs;
  #sleepFn;
  #now;
  #onSecurityAlert;
  #syncLockTimeoutMs;
  #totalSyncDeadlineMs;
  #syncLockStaleMs;
  #tokenCache = null;
  #stateCache = null;
  #syncQueue = Promise.resolve();
  #authExpiredAlerted = false;
  #remoteRekeyAlerted = false;
  #remoteKdfOverLimitAlerted = false;

  /** @param {Record<string, any>} opts0 */
  constructor({
    vault,
    fileId,
    credentialsPath,
    statePath,
    workspaceDirs = [],
    forbidGit = true,
    allowedOwnerUids,
    allowInsecureTestUrls = false,
    apiBaseUrl = DEFAULT_API_BASE_URL,
    tokenUri = null,
    scope = DEFAULT_DRIVE_SCOPE,
    fetchFn = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    totalSyncDeadlineMs = DEFAULT_TOTAL_SYNC_DEADLINE_MS,
    maxVaultBytes = DEFAULT_MAX_VAULT_BYTES,
    maxJsonBytes = DEFAULT_MAX_JSON_BYTES,
    maxTransientRetries = 3,
    maxConflictRetries = 3,
    baseBackoffMs = 250,
    sleepFn = (ms) => new Promise((r) => setTimeout(r, ms)),
    now = () => Date.now(),
    onSecurityAlert = null,
    syncLockTimeoutMs = 30_000,
  }) {
    if (!vault || typeof vault.path !== 'string') {
      throw new Error('vault is required for GDriveKdbxSync');
    }
    if (typeof fetchFn !== 'function') {
      throw new Error('fetch implementation is required');
    }
    if (!Number.isFinite(totalSyncDeadlineMs) || totalSyncDeadlineMs <= 0) {
      throw new Error('totalSyncDeadlineMs must be a positive number');
    }

    this.#vault = vault;
    this.#fileId = validateGDriveFileId(fileId);
    assertAbsoluteSafePath(credentialsPath, 'credentialsPath');
    assertAbsoluteSafePath(statePath, 'statePath');
    this.#forbidGit = forbidGit !== false;
    this.#workspaceDirs = workspaceDirs;
    if (this.#forbidGit) {
      assertNotInGitOrWorkspace(credentialsPath, workspaceDirs);
      assertNotInGitOrWorkspace(statePath, workspaceDirs);
    }

    this.#credentialsPath = credentialsPath;
    this.#statePath = statePath;
    this.#allowedOwnerUids = allowedOwnerUids;
    this.#allowInsecureTestUrls = Boolean(allowInsecureTestUrls);
    this.#apiBaseUrl = validateEndpointUrl(
      apiBaseUrl,
      ALLOWED_GOOGLE_API_HOSTS,
      this.#allowInsecureTestUrls,
      'Google Drive apiBaseUrl',
    );
    this.#tokenUriOverride = tokenUri
      ? validateEndpointUrl(tokenUri, ALLOWED_GOOGLE_TOKEN_HOSTS, this.#allowInsecureTestUrls, 'OAuth tokenUri')
      : null;
    this.#scope = typeof scope === 'string' && scope.trim() ? scope.trim() : DEFAULT_DRIVE_SCOPE;
    this.#fetchFn = fetchFn;
    this.#timeoutMs = timeoutMs;
    this.#totalSyncDeadlineMs = Math.round(totalSyncDeadlineMs);
    this.#maxVaultBytes = maxVaultBytes;
    this.#maxJsonBytes = maxJsonBytes;
    this.#maxTransientRetries = maxTransientRetries;
    this.#maxConflictRetries = maxConflictRetries;
    this.#baseBackoffMs = baseBackoffMs;
    this.#sleepFn = sleepFn;
    this.#now = now;
    this.#onSecurityAlert = onSecurityAlert;
    this.#syncLockTimeoutMs = syncLockTimeoutMs;
    this.#syncLockStaleMs = Math.max(120_000, this.#totalSyncDeadlineMs * 2);
  }

  get kind() {
    return 'gdrive';
  }

  status() {
    const st = this.#readStateBestEffort();
    return {
      kind: 'gdrive',
      configured: true,
      lastSyncedAt: st.lastSyncedAt ?? null,
      lastHeadRevisionId: st.lastHeadRevisionId ?? null,
      lastError: st.lastError ?? null,
      conflictDetectionDegraded: Boolean(st.conflictDetectionDegraded),
      ...(st.conflictDetectionReason ? { conflictDetectionReason: st.conflictDetectionReason } : {}),
    };
  }

  clearTokenCache() {
    this.#tokenCache = null;
  }

  #enqueue(fn) {
    const run = this.#syncQueue.then(fn, fn);
    this.#syncQueue = run.catch(() => {});
    return run;
  }

  #defaultState() {
    return {
      version: 1,
      fileId: this.#fileId,
      vaultRootUuid: null,
      lastHeadRevisionId: null,
      lastRemoteMd5: null,
      lastLocalMd5: null,
      lastSyncedAt: null,
      lastError: null,
      conflictDetectionDegraded: false,
      conflictDetectionReason: null,
      pendingVerification: null,
    };
  }

  #normalizePendingVerification(raw) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    return {
      baseRevisionId: typeof raw.baseRevisionId === 'string' && raw.baseRevisionId ? raw.baseRevisionId : null,
      baseMd5: typeof raw.baseMd5 === 'string' && raw.baseMd5 ? raw.baseMd5 : null,
      baseModifiedTime: typeof raw.baseModifiedTime === 'string' && raw.baseModifiedTime ? raw.baseModifiedTime : null,
      uploadedRevisionId:
        typeof raw.uploadedRevisionId === 'string' && raw.uploadedRevisionId ? raw.uploadedRevisionId : null,
      uploadedMd5: typeof raw.uploadedMd5 === 'string' && raw.uploadedMd5 ? raw.uploadedMd5 : null,
      mergedRevisionIds: Array.isArray(raw.mergedRevisionIds)
        ? raw.mergedRevisionIds.filter((id) => typeof id === 'string' && id.length > 0)
        : [],
    };
  }

  #readState() {
    try {
      lstatSync(this.#statePath);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        const empty = this.#defaultState();
        this.#stateCache = empty;
        return empty;
      }
      throw err;
    }

    const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
    const { bytes } = readFileSafe(this.#statePath, {
      maxBytes: MAX_STATE_BYTES,
      allowedOwnerUids: this.#allowedOwnerUids ?? defaultUids,
      requireSingleLink: true,
      rejectGroupAccess: true,
      rejectWorldAccess: true,
    });
    let parsed;
    try {
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch {
      const reset = this.#defaultState();
      this.#stateCache = reset;
      return reset;
    }
    if (!parsed || typeof parsed !== 'object' || (parsed.fileId && parsed.fileId !== this.#fileId)) {
      const reset = this.#defaultState();
      this.#stateCache = reset;
      return reset;
    }
    const state = {
      version: 1,
      fileId: this.#fileId,
      vaultRootUuid: typeof parsed.vaultRootUuid === 'string' && parsed.vaultRootUuid ? parsed.vaultRootUuid : null,
      lastHeadRevisionId: typeof parsed.lastHeadRevisionId === 'string' ? parsed.lastHeadRevisionId : null,
      lastRemoteMd5: typeof parsed.lastRemoteMd5 === 'string' ? parsed.lastRemoteMd5 : null,
      lastLocalMd5: typeof parsed.lastLocalMd5 === 'string' ? parsed.lastLocalMd5 : null,
      lastSyncedAt: typeof parsed.lastSyncedAt === 'string' ? parsed.lastSyncedAt : null,
      lastError: typeof parsed.lastError === 'string' ? parsed.lastError : null,
      conflictDetectionDegraded: Boolean(parsed.conflictDetectionDegraded),
      conflictDetectionReason:
        typeof parsed.conflictDetectionReason === 'string' && parsed.conflictDetectionReason
          ? parsed.conflictDetectionReason
          : null,
      pendingVerification: this.#normalizePendingVerification(parsed.pendingVerification),
    };
    this.#stateCache = state;
    return state;
  }

  #readStateBestEffort() {
    try {
      return this.#readState();
    } catch {
      return this.#stateCache ?? this.#defaultState();
    }
  }

  #writeState(nextState) {
    const clean = {
      version: 1,
      fileId: this.#fileId,
      vaultRootUuid: nextState.vaultRootUuid ?? null,
      lastHeadRevisionId: nextState.lastHeadRevisionId ?? null,
      lastRemoteMd5: nextState.lastRemoteMd5 ?? null,
      lastLocalMd5: nextState.lastLocalMd5 ?? null,
      lastSyncedAt: nextState.lastSyncedAt ?? null,
      lastError: nextState.lastError ?? null,
      conflictDetectionDegraded: Boolean(nextState.conflictDetectionDegraded),
      conflictDetectionReason: nextState.conflictDetectionReason ?? null,
      pendingVerification: this.#normalizePendingVerification(nextState.pendingVerification),
    };
    writeFileAtomicSafe(this.#statePath, Buffer.from(JSON.stringify(clean, null, 2) + '\n', 'utf8'), {
      mode: 0o600,
      forbidGit: this.#forbidGit,
      workspaceDirs: this.#workspaceDirs,
    });
    this.#stateCache = clean;
    return clean;
  }

  #sanitize(err) {
    return sanitizeGDriveError(err, {
      fileId: this.#fileId,
      credentialsPath: this.#credentialsPath,
      statePath: this.#statePath,
      vaultPath: this.#vault.path,
    });
  }

  #recordErrorState(err) {
    const sanitized = this.#sanitize(err);
    try {
      const prev = this.#readStateBestEffort();
      this.#writeState({ ...prev, lastError: sanitized });
    } catch {
      if (this.#stateCache) {
        this.#stateCache = { ...this.#stateCache, lastError: sanitized };
      }
    }
    return sanitized;
  }

  #wrapSanitizedError(err) {
    const sanitized = this.#recordErrorState(err);
    const out = new Error(sanitized);
    if (err?.status !== undefined) out.status = err.status;
    if (err?.authExpired !== undefined) out.authExpired = err.authExpired;
    if (err?.invalidPassphrase !== undefined) out.invalidPassphrase = err.invalidPassphrase;
    if (err?.remoteMasterKeyMismatch !== undefined) out.remoteMasterKeyMismatch = err.remoteMasterKeyMismatch;
    if (err?.remoteKdfOverLimit !== undefined) out.remoteKdfOverLimit = err.remoteKdfOverLimit;
    if (err?.md5Mismatch !== undefined) out.md5Mismatch = err.md5Mismatch;
    if (err?.syncTimeout !== undefined) out.syncTimeout = err.syncTimeout;
    if (err?.code !== undefined) out.code = err.code;
    return out;
  }

  #remainingMs(deadlineMs) {
    const remaining = deadlineMs - this.#now();
    if (remaining <= 0) {
      const err = new Error(`Google Drive sync exceeded overall deadline of ${this.#totalSyncDeadlineMs}ms`);
      err.status = 504;
      err.syncTimeout = true;
      throw err;
    }
    return remaining;
  }

  async #sleepBounded(delayMs, deadlineMs) {
    const remaining = this.#remainingMs(deadlineMs);
    if (remaining <= 1 || delayMs >= remaining) {
      const err = new Error(`Google Drive sync exceeded overall deadline of ${this.#totalSyncDeadlineMs}ms`);
      err.status = 504;
      err.syncTimeout = true;
      throw err;
    }
    await this.#sleepFn(Math.min(Math.max(0, delayMs), remaining - 1));
    this.#remainingMs(deadlineMs);
  }

  #loadCredentials() {
    const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
    const ownerUids = this.#allowedOwnerUids ?? defaultUids;
    const dirStat = verifyParentDirSafe(dirname(this.#credentialsPath), {
      allowedOwnerUids: ownerUids,
      rejectGroupOrWorldWritable: true,
    });
    if ((dirStat.mode & 0o077) !== 0) {
      throw new Error('Google Drive credentials parent directory permissions are too open (expected 0700)');
    }
    const { bytes } = readFileSafe(this.#credentialsPath, {
      maxBytes: MAX_CREDENTIALS_BYTES,
      allowedOwnerUids: ownerUids,
      requireSingleLink: true,
      rejectGroupAccess: true,
      rejectWorldAccess: true,
    });
    try {
      let parsed;
      try {
        parsed = JSON.parse(bytes.toString('utf8'));
      } catch {
        throw new Error('Google Drive credentials file is not valid JSON');
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Google Drive credentials file must be a JSON object');
      }
      return parsed;
    } finally {
      zeroBuffer(bytes);
    }
  }

  #emitAuthExpiredAlert(text) {
    if (this.#authExpiredAlerted) return;
    this.#authExpiredAlerted = true;
    this.#onSecurityAlert?.({
      type: 'gdrive-auth-expired',
      text,
    });
  }

  #wrapRemoteKdfOverLimitError(err) {
    const recoveryHint =
      'raise policy.vault.kdbx_remote_cost_multiplier (max 8) or kdbx_max_argon2_* and restart broker; if remote KDF rose more than 8x, run angelia-secrets-admin rebootstrap (which checks absolute limits)';
    if (!this.#remoteKdfOverLimitAlerted) {
      this.#remoteKdfOverLimitAlerted = true;
      this.#onSecurityAlert?.({
        type: 'gdrive-remote-kdf-over-limit',
        text: `Remote Google Drive KDBX KDF parameters exceed broker limits; ${recoveryHint}.`,
      });
    }
    const out = new Error(
      `${err?.message || 'remote Google Drive KDBX KDF parameters exceed broker limits'}; ${recoveryHint}`,
    );
    out.status = 409;
    out.remoteKdfOverLimit = true;
    return out;
  }

  async #runRemoteVaultOp(fn) {
    try {
      const res = await fn();
      this.#remoteRekeyAlerted = false;
      this.#remoteKdfOverLimitAlerted = false;
      return res;
    } catch (err) {
      if (err?.kdfOverLimit === true) {
        throw this.#wrapRemoteKdfOverLimitError(err);
      }
      if (err?.invalidPassphrase === true) {
        if (!this.#remoteRekeyAlerted) {
          this.#remoteRekeyAlerted = true;
          this.#onSecurityAlert?.({
            type: 'gdrive-remote-rekey',
            text: 'Remote Google Drive KDBX vault could not be decrypted with the local master key (possible remote master key change); re-sync or re-key offline.',
          });
        }
        const out = new Error(
          'remote Google Drive KDBX vault could not be decrypted with the current local master key (possible remote master key change); re-sync or re-key offline',
        );
        out.status = 409;
        out.invalidPassphrase = true;
        out.remoteMasterKeyMismatch = true;
        if (err?.code !== undefined) out.code = err.code;
        throw out;
      }
      throw err;
    }
  }

  async #fetchAccessToken(deadlineMs = this.#now() + this.#totalSyncDeadlineMs) {
    const creds = this.#loadCredentials();
    try {
      const rawTokenUri = this.#tokenUriOverride ?? creds.token_uri ?? DEFAULT_TOKEN_URI;
      const tokenUri = validateEndpointUrl(
        rawTokenUri,
        ALLOWED_GOOGLE_TOKEN_HOSTS,
        this.#allowInsecureTestUrls,
        'OAuth token_uri',
      );

      let form;
      if (creds.type === 'service_account' || (creds.client_email && creds.private_key)) {
        if (typeof creds.client_email !== 'string' || !creds.client_email.trim()) {
          throw new Error('service_account credentials missing client_email');
        }
        if (typeof creds.private_key !== 'string' || !creds.private_key.includes('PRIVATE KEY')) {
          throw new Error('service_account credentials missing valid private_key');
        }
        const iat = Math.floor(this.#now() / 1000);
        const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' }), 'utf8').toString('base64url');
        const claimsB64 = Buffer.from(
          JSON.stringify({
            iss: creds.client_email,
            scope: this.#scope,
            aud: tokenUri,
            iat,
            exp: iat + 3600,
          }),
          'utf8',
        ).toString('base64url');
        const signingInput = `${headerB64}.${claimsB64}`;
        const signer = createSign('RSA-SHA256');
        signer.update(signingInput, 'utf8');
        signer.end();
        const sigB64 = signer.sign(creds.private_key, 'base64url');
        form = new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: `${signingInput}.${sigB64}`,
        });
      } else {
        const clientId = creds.client_id;
        const clientSecret = creds.client_secret;
        const refreshToken = creds.refresh_token;
        if (typeof clientId !== 'string' || !clientId || typeof clientSecret !== 'string' || !clientSecret || typeof refreshToken !== 'string' || !refreshToken) {
          throw new Error('authorized_user credentials require client_id, client_secret, and refresh_token');
        }
        form = new URLSearchParams({
          client_id: clientId,
          client_secret: clientSecret,
          refresh_token: refreshToken,
          grant_type: 'refresh_token',
        });
      }

      let res;
      for (let attempt = 0; ; attempt++) {
        const remaining = this.#remainingMs(deadlineMs);
        const perCallTimeout = Math.max(1, Math.min(this.#timeoutMs, remaining));
        try {
          res = await this.#fetchFn(tokenUri, {
            method: 'POST',
            headers: { 'content-type': 'application/x-www-form-urlencoded' },
            body: form.toString(),
            redirect: 'error',
            signal: AbortSignal.timeout(perCallTimeout),
          });
        } catch (netErr) {
          this.#remainingMs(deadlineMs);
          const isRedirect = /redirect/i.test(`${netErr?.message || ''} ${netErr?.cause?.message || ''}`);
          if (attempt < this.#maxTransientRetries && !isRedirect) {
            await this.#sleepBounded(
              Math.min(MAX_RETRY_AFTER_MS, this.#baseBackoffMs * 2 ** attempt),
              deadlineMs,
            );
            continue;
          }
          throw new Error(`OAuth token request failed: ${this.#sanitize(netErr)}`);
        }

        const rawBuf = await readResponseBytesBounded(res, this.#maxJsonBytes, 'OAuth token response');
        let data = null;
        try {
          data = JSON.parse(rawBuf.toString('utf8'));
        } catch {
          data = null;
        } finally {
          zeroBuffer(rawBuf);
        }

        if (res.ok && data && typeof data.access_token === 'string' && data.access_token) {
          const expiresInSec = Number.isFinite(Number(data.expires_in)) ? Math.max(60, Number(data.expires_in)) : 3600;
          this.#authExpiredAlerted = false;
          this.#tokenCache = {
            accessToken: data.access_token,
            expiresAtMs: this.#now() + expiresInSec * 1000,
          };
          data.access_token = '';
          return this.#tokenCache.accessToken;
        }

        const rawErrCode = typeof data?.error === 'string' ? data.error : '';
        const errCode = /^[a-z_]{1,40}$/.test(rawErrCode) ? rawErrCode : '';
        if (errCode === 'invalid_grant' || res.status === 400 || res.status === 401 || res.status === 403) {
          const isAuthExpired = errCode === 'invalid_grant' || res.status === 401;
          const reason = errCode || `http_${res.status}`;
          if (isAuthExpired) {
            this.#tokenCache = null;
            this.#emitAuthExpiredAlert(
              `Google Drive OAuth credentials expired or revoked (${reason}); re-enroll Drive credentials.`,
            );
          }
          const err = new Error(
            isAuthExpired
              ? `Google Drive OAuth authentication failed (${reason})`
              : `OAuth token exchange rejected (${res.status}${errCode ? `: ${errCode}` : ''})`,
          );
          err.status = res.status;
          if (isAuthExpired) err.authExpired = true;
          throw err;
        }

        if (TRANSIENT_STATUSES.has(res.status) && attempt < this.#maxTransientRetries) {
          const retryMs = parseRetryAfterMs(res.headers?.get?.('retry-after')) ??
            Math.min(MAX_RETRY_AFTER_MS, this.#baseBackoffMs * 2 ** attempt);
          await this.#sleepBounded(retryMs, deadlineMs);
          continue;
        }

        const err = new Error(`OAuth token endpoint returned HTTP ${res.status}`);
        err.status = res.status;
        throw err;
      }
    } finally {
      scrubCredentialObject(creds);
    }
  }

  async #getAccessToken({ forceRefresh = false, deadlineMs = this.#now() + this.#totalSyncDeadlineMs } = {}) {
    if (!forceRefresh && this.#tokenCache && this.#now() < this.#tokenCache.expiresAtMs - 60_000) {
      return this.#tokenCache.accessToken;
    }
    return this.#fetchAccessToken(deadlineMs);
  }

  async #authorizedRequest(url, init = {}, opts = {}) {
    const maxBytes = opts.maxBytes ?? this.#maxJsonBytes;
    const responseType = opts.responseType ?? 'json';
    const allowStatus = new Set(opts.allowStatus ?? []);
    const deadlineMs = opts.deadlineMs ?? this.#now() + this.#totalSyncDeadlineMs;

    let refreshedOn401 = false;
    let forceRefreshNext = false;
    for (let attempt = 0; ; attempt++) {
      const remaining = this.#remainingMs(deadlineMs);
      const token = await this.#getAccessToken({ forceRefresh: forceRefreshNext, deadlineMs });
      forceRefreshNext = false;
      const headers = {
        ...init.headers,
        authorization: `Bearer ${token}`,
      };
      const perCallTimeout = Math.max(1, Math.min(this.#timeoutMs, this.#remainingMs(deadlineMs)));

      let res;
      try {
        res = await this.#fetchFn(url, {
          ...init,
          headers,
          redirect: 'error',
          signal: AbortSignal.timeout(perCallTimeout),
        });
      } catch (netErr) {
        this.#remainingMs(deadlineMs);
        const isRedirect = /redirect/i.test(`${netErr?.message || ''} ${netErr?.cause?.message || ''}`);
        if (attempt < this.#maxTransientRetries && !isRedirect && remaining > 1) {
          await this.#sleepBounded(
            Math.min(MAX_RETRY_AFTER_MS, this.#baseBackoffMs * 2 ** attempt),
            deadlineMs,
          );
          continue;
        }
        throw new Error(`Drive request failed: ${this.#sanitize(netErr)}`);
      }

      if (res.status === 401 && !refreshedOn401) {
        await res.body?.cancel?.().catch(() => {});
        this.#tokenCache = null;
        refreshedOn401 = true;
        forceRefreshNext = true;
        continue;
      }

      if (allowStatus.has(res.status)) {
        await res.body?.cancel?.().catch(() => {});
        return {
          status: res.status,
          etag: res.headers?.get?.('etag') ?? null,
          body: null,
        };
      }

      if (TRANSIENT_STATUSES.has(res.status) && attempt < this.#maxTransientRetries) {
        const retryMs = parseRetryAfterMs(res.headers?.get?.('retry-after')) ??
          Math.min(MAX_RETRY_AFTER_MS, this.#baseBackoffMs * 2 ** attempt);
        await res.body?.cancel?.().catch(() => {});
        await this.#sleepBounded(retryMs, deadlineMs);
        continue;
      }

      if (!res.ok) {
        const errBuf = await readResponseBytesBounded(res, 16 * 1024, 'Drive error response').catch(() => Buffer.alloc(0));
        const rawErrText = errBuf.toString('utf8');
        let apiMessage = `Drive API returned HTTP ${res.status}`;
        let is403RateLimit = false;
        try {
          const parsedErr = JSON.parse(rawErrText);
          if (typeof parsedErr?.error?.message === 'string' && parsedErr.error.message) {
            apiMessage = `Drive API HTTP ${res.status}: ${parsedErr.error.message}`;
          }
          if (res.status === 403) {
            const reasons = Array.isArray(parsedErr?.error?.errors)
              ? parsedErr.error.errors.map((item) => item?.reason)
              : [];
            is403RateLimit =
              reasons.some((r) => RATE_LIMIT_403_REASONS.has(r)) ||
              RATE_LIMIT_403_REASONS.has(parsedErr?.error?.status);
          }
        } catch {
          // Keep generic message.
        }
        if (is403RateLimit && attempt < this.#maxTransientRetries) {
          const retryMs = parseRetryAfterMs(res.headers?.get?.('retry-after')) ??
            Math.min(MAX_RETRY_AFTER_MS, this.#baseBackoffMs * 2 ** attempt);
          await this.#sleepBounded(retryMs, deadlineMs);
          continue;
        }
        const err = new Error(this.#sanitize(apiMessage));
        err.status = res.status;
        if (res.status === 401 && refreshedOn401) {
          this.#tokenCache = null;
          err.authExpired = true;
          this.#emitAuthExpiredAlert(
            'Google Drive API repeatedly returned HTTP 401 even after refreshing the OAuth access token; re-enroll Drive credentials.',
          );
        }
        throw err;
      }

      const buf = await readResponseBytesBounded(
        res,
        maxBytes,
        responseType === 'buffer' ? 'Drive media response' : 'Drive JSON response',
      );
      if (responseType === 'buffer') {
        return {
          status: res.status,
          etag: res.headers?.get?.('etag') ?? null,
          body: buf,
        };
      }
      let parsed;
      try {
        parsed = JSON.parse(buf.toString('utf8'));
      } catch {
        const parseErr = new Error('Drive API returned invalid JSON response');
        parseErr.status = 502;
        throw parseErr;
      }
      return {
        status: res.status,
        etag: res.headers?.get?.('etag') ?? null,
        body: parsed,
      };
    }
  }

  async #fetchMetadata(deadlineMs) {
    const encId = encodeURIComponent(this.#fileId);
    const url = `${this.#apiBaseUrl}/drive/v3/files/${encId}?fields=id,md5Checksum,headRevisionId,modifiedTime,size,trashed&supportsAllDrives=false`;
    const res = await this.#authorizedRequest(
      url,
      { method: 'GET' },
      { maxBytes: this.#maxJsonBytes, responseType: 'json', deadlineMs },
    );
    const meta = res.body;
    if (!meta || typeof meta !== 'object' || meta.id !== this.#fileId) {
      throw new Error('Drive metadata response returned unexpected file ID');
    }
    if (meta.trashed === true) {
      const err = new Error('remote Drive KDBX file is trashed');
      err.status = 409;
      throw err;
    }
    if (meta.size !== undefined && meta.size !== null) {
      const sizeNum = Number(meta.size);
      if (!Number.isFinite(sizeNum) || sizeNum < 0 || sizeNum > this.#maxVaultBytes) {
        throw new Error(`remote Drive KDBX file size (${String(meta.size)}) exceeds safe limit of ${this.#maxVaultBytes} bytes`);
      }
    }
    return {
      id: meta.id,
      md5Checksum: typeof meta.md5Checksum === 'string' && meta.md5Checksum ? meta.md5Checksum.toLowerCase() : null,
      headRevisionId: typeof meta.headRevisionId === 'string' && meta.headRevisionId ? meta.headRevisionId : null,
      modifiedTime: typeof meta.modifiedTime === 'string' ? meta.modifiedTime : null,
      etag: res.etag,
    };
  }

  async #downloadFileMedia(expectedMd5 = null, deadlineMs = this.#now() + this.#totalSyncDeadlineMs) {
    const encId = encodeURIComponent(this.#fileId);
    const url = `${this.#apiBaseUrl}/drive/v3/files/${encId}?alt=media`;
    const res = await this.#authorizedRequest(
      url,
      { method: 'GET' },
      { maxBytes: this.#maxVaultBytes, responseType: 'buffer', deadlineMs },
    );
    const bytes = res.body;
    this.#remainingMs(deadlineMs);
    try {
      assertKdbxHeaderSafe(bytes, 'remote Drive KDBX file', this.#vault?.getRemoteHeaderLimits?.() ?? null);
    } catch (hdrErr) {
      if (hdrErr?.kdfOverLimit === true) {
        throw this.#wrapRemoteKdfOverLimitError(hdrErr);
      }
      throw hdrErr;
    }
    this.#remoteKdfOverLimitAlerted = false;
    const actualMd5 = md5Hex(bytes);
    if (expectedMd5 && actualMd5 !== expectedMd5.toLowerCase()) {
      const err = new Error(`Drive download MD5 mismatch (expected ${expectedMd5}, got ${actualMd5})`);
      err.md5Mismatch = true;
      throw err;
    }
    return { bytes, md5: actualMd5 };
  }

  async #downloadRevisionMedia(revisionId, expectedMd5 = null, deadlineMs = this.#now() + this.#totalSyncDeadlineMs) {
    const encId = encodeURIComponent(this.#fileId);
    const encRev = encodeURIComponent(revisionId);
    const url = `${this.#apiBaseUrl}/drive/v3/files/${encId}/revisions/${encRev}?alt=media`;
    const res = await this.#authorizedRequest(
      url,
      { method: 'GET' },
      { maxBytes: this.#maxVaultBytes, responseType: 'buffer', deadlineMs },
    );
    const bytes = res.body;
    this.#remainingMs(deadlineMs);
    try {
      assertKdbxHeaderSafe(bytes, 'remote Drive revision KDBX file', this.#vault?.getRemoteHeaderLimits?.() ?? null);
    } catch (hdrErr) {
      if (hdrErr?.kdfOverLimit === true) {
        throw this.#wrapRemoteKdfOverLimitError(hdrErr);
      }
      throw hdrErr;
    }
    this.#remoteKdfOverLimitAlerted = false;
    const actualMd5 = md5Hex(bytes);
    if (expectedMd5 && actualMd5 !== expectedMd5.toLowerCase()) {
      const err = new Error(`Drive revision MD5 mismatch (expected ${expectedMd5}, got ${actualMd5})`);
      err.md5Mismatch = true;
      throw err;
    }
    return { bytes, md5: actualMd5 };
  }

  async #uploadFileMedia(bytes, etag = null, deadlineMs = this.#now() + this.#totalSyncDeadlineMs) {
    assertKdbxHeaderSafe(bytes, 'local KDBX payload');
    const encId = encodeURIComponent(this.#fileId);
    const url = `${this.#apiBaseUrl}/upload/drive/v3/files/${encId}?uploadType=media&fields=id,md5Checksum,headRevisionId,modifiedTime`;
    const headers = {
      'content-type': 'application/octet-stream',
      ...(etag ? { 'if-match': etag } : {}),
    };
    const res = await this.#authorizedRequest(
      url,
      { method: 'PATCH', headers, body: bytes },
      { maxBytes: this.#maxJsonBytes, responseType: 'json', allowStatus: [412], deadlineMs },
    );
    if (res.status === 412) {
      return { conflict: true };
    }
    const body = res.body;
    if (!body || typeof body !== 'object' || body.id !== this.#fileId) {
      throw new Error('Drive upload response returned unexpected file ID');
    }
    const localMd5 = md5Hex(bytes);
    const remoteMd5 = typeof body.md5Checksum === 'string' && body.md5Checksum ? body.md5Checksum.toLowerCase() : null;
    if (remoteMd5 && remoteMd5 !== localMd5) {
      throw new Error(`Drive upload MD5 verification failed (local=${localMd5}, remote=${remoteMd5})`);
    }
    return {
      conflict: false,
      headRevisionId: typeof body.headRevisionId === 'string' && body.headRevisionId ? body.headRevisionId : null,
      md5Checksum: remoteMd5 ?? localMd5,
      modifiedTime: typeof body.modifiedTime === 'string' ? body.modifiedTime : null,
    };
  }

  async #listRevisions(deadlineMs) {
    const encId = encodeURIComponent(this.#fileId);
    const all = [];
    let pageToken = null;
    for (let page = 0; page < MAX_REVISION_PAGES; page++) {
      const qs = new URLSearchParams({
        fields: 'revisions(id,md5Checksum,modifiedTime),nextPageToken',
        pageSize: '100',
      });
      if (pageToken) qs.set('pageToken', pageToken);
      const url = `${this.#apiBaseUrl}/drive/v3/files/${encId}/revisions?${qs.toString()}`;
      let res;
      try {
        res = await this.#authorizedRequest(
          url,
          { method: 'GET' },
          { maxBytes: this.#maxJsonBytes, responseType: 'json', deadlineMs },
        );
      } catch (err) {
        if (err?.status === 403 || err?.status === 404) {
          return {
            revisions: all,
            unavailableReason: err.status === 403 ? 'revisions_http_403' : 'revisions_http_404',
          };
        }
        throw err;
      }
      const list = Array.isArray(res.body?.revisions) ? res.body.revisions : [];
      for (const r of list) {
        if (r && typeof r === 'object' && typeof r.id === 'string') {
          all.push({
            id: r.id,
            md5Checksum: typeof r.md5Checksum === 'string' ? r.md5Checksum.toLowerCase() : null,
            modifiedTime: typeof r.modifiedTime === 'string' ? r.modifiedTime : null,
          });
        }
      }
      pageToken = typeof res.body?.nextPageToken === 'string' && res.body.nextPageToken ? res.body.nextPageToken : null;
      if (!pageToken) {
        return { revisions: all, unavailableReason: null };
      }
    }
    return { revisions: all, unavailableReason: 'revisions_truncated' };
  }

  async #verifyAndRecoverUpload({ pending, deadlineMs, state, currentVaultId }) {
    const workingPending = this.#normalizePendingVerification(pending);
    const alreadyMerged = new Set(workingPending.mergedRevisionIds);
    let newlyMerged = false;
    let conflictCheckSkipped = false;
    let conflictCheckReason = null;

    if (workingPending.uploadedRevisionId && workingPending.baseRevisionId) {
      const { revisions, unavailableReason } = await this.#listRevisions(deadlineMs);
      const myIdx = revisions.findIndex((r) => r.id === workingPending.uploadedRevisionId);
      if (myIdx >= 0) {
        const baseIdx = revisions.findIndex((r) => r.id === workingPending.baseRevisionId);
        let rawBetween = [];
        if (baseIdx >= 0 && baseIdx < myIdx) {
          rawBetween = revisions.slice(baseIdx + 1, myIdx);
        } else if (baseIdx === -1 && myIdx > 0) {
          // Base revision was compacted/pruned or omitted; scan backwards until matching base MD5 or base timestamp (bounded to 10).
          const collected = [];
          for (let idx = myIdx - 1; idx >= 0 && collected.length < 10; idx--) {
            const cand = revisions[idx];
            if (workingPending.baseMd5 && cand.md5Checksum && cand.md5Checksum === workingPending.baseMd5) {
              break;
            }
            if (
              workingPending.baseModifiedTime &&
              cand.modifiedTime &&
              cand.modifiedTime < workingPending.baseModifiedTime
            ) {
              break;
            }
            collected.unshift(cand);
          }
          rawBetween = collected;
        }
        const intervening = rawBetween.filter(
          (rev) =>
            rev.id !== workingPending.baseRevisionId &&
            (!workingPending.baseMd5 || !rev.md5Checksum || rev.md5Checksum !== workingPending.baseMd5) &&
            !alreadyMerged.has(rev.id),
        );
        for (const rev of intervening) {
          this.#remainingMs(deadlineMs);
          const missed = await this.#downloadRevisionMedia(rev.id, rev.md5Checksum, deadlineMs);
          this.#remainingMs(deadlineMs);
          await this.#runRemoteVaultOp(() => this.#vault.mergeRemoteBytes(missed.bytes));
          this.#remainingMs(deadlineMs);
          alreadyMerged.add(rev.id);
          workingPending.mergedRevisionIds.push(rev.id);
          newlyMerged = true;
          this.#writeState({
            ...state,
            vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
            pendingVerification: workingPending,
            lastError: null,
          });
        }
        if (newlyMerged || alreadyMerged.size > 0) {
          return { recovered: true, conflictCheckSkipped: false, conflictCheckReason: null };
        }
        if (
          baseIdx === -1 &&
          myIdx === 0 &&
          workingPending.baseRevisionId !== workingPending.uploadedRevisionId
        ) {
          conflictCheckSkipped = true;
          conflictCheckReason = 'base_revision_not_found';
        }
      } else if (alreadyMerged.size > 0) {
        return { recovered: true, conflictCheckSkipped: false, conflictCheckReason: null };
      } else {
        conflictCheckSkipped = true;
        conflictCheckReason = unavailableReason ?? 'uploaded_revision_not_found';
      }
    } else if (alreadyMerged.size > 0) {
      return { recovered: true, conflictCheckSkipped: false, conflictCheckReason: null };
    } else {
      conflictCheckSkipped = true;
      conflictCheckReason = 'missing_head_revision_id';
    }

    return { recovered: false, conflictCheckSkipped, conflictCheckReason };
  }

  /** @returns {Promise<any>} */
  async bootstrapFromRemote({ force = false } = {}) {
    return this.#enqueue(async () => {
      if (this.#vault.exists()) {
        return { bootstrapped: false, reason: 'local_exists' };
      }
      if (!force && this.#vault.hasBootstrapPending?.()) {
        return { bootstrapped: false, reason: 'bootstrap_pending' };
      }
      const syncLock = await acquireFileLock(`${this.#vault.path}.sync.lock`, {
        timeoutMs: this.#syncLockTimeoutMs,
        staleMs: this.#syncLockStaleMs,
      });
      const deadlineMs = this.#now() + this.#totalSyncDeadlineMs;
      const bootstrapPath = this.#vault.bootstrapPath ?? `${this.#vault.path}.bootstrap`;
      try {
        if (this.#vault.exists()) {
          return { bootstrapped: false, reason: 'local_exists' };
        }
        if (!force && this.#vault.hasBootstrapPending?.()) {
          return { bootstrapped: false, reason: 'bootstrap_pending' };
        }
        const meta = await this.#fetchMetadata(deadlineMs);
        const { bytes, md5 } = await this.#downloadFileMedia(meta.md5Checksum, deadlineMs);

        const fileLock = await acquireFileLock(`${this.#vault.path}.lock`, {
          timeoutMs: this.#syncLockTimeoutMs,
          staleMs: this.#syncLockStaleMs,
        });
        try {
          if (this.#vault.exists()) {
            return { bootstrapped: false, reason: 'local_exists' };
          }
          if (!force && this.#vault.hasBootstrapPending?.()) {
            return { bootstrapped: false, reason: 'bootstrap_pending' };
          }
          writeFileAtomicSafe(bootstrapPath, bytes, {
            mode: 0o600,
            forbidGit: this.#forbidGit,
            workspaceDirs: this.#workspaceDirs,
          });
          try {
            unlinkSync(`${this.#vault.path}.editstate.json`);
          } catch (unlinkErr) {
            if (unlinkErr?.code !== 'ENOENT') {
              // Ignore cleanup errors on non-existent stale sidecar.
            }
          }
        } finally {
          fileLock.release();
        }

        const syncedAt = new Date(this.#now()).toISOString();
        this.#writeState({
          vaultRootUuid: null,
          lastHeadRevisionId: meta.headRevisionId,
          lastRemoteMd5: md5,
          lastLocalMd5: md5,
          lastSyncedAt: syncedAt,
          lastError: null,
          conflictDetectionDegraded: false,
          conflictDetectionReason: null,
        });
        return {
          bootstrapped: true,
          quarantined: true,
          headRevisionId: meta.headRevisionId,
          md5,
          syncedAt,
        };
      } catch (err) {
        throw this.#wrapSanitizedError(err);
      } finally {
        syncLock.release();
      }
    });
  }

  /** @returns {Promise<any>} */
  async sync() {
    return this.#enqueue(async () => {
      if (!this.#vault.isUnlocked()) {
        const err = new Error('vault is locked');
        err.status = 423;
        throw err;
      }

      const syncLock = await acquireFileLock(`${this.#vault.path}.sync.lock`, {
        timeoutMs: this.#syncLockTimeoutMs,
        staleMs: this.#syncLockStaleMs,
      });
      const deadlineMs = this.#now() + this.#totalSyncDeadlineMs;
      let pulled = false;
      let merged = false;
      let recoveredConflict = false;

      try {
        let resumedDegraded = { conflictCheckSkipped: false, conflictCheckReason: null };
        for (let attempt = 0; attempt <= this.#maxConflictRetries; attempt++) {
          this.#remainingMs(deadlineMs);
          let state = this.#readState();
          const currentVaultId = this.#vault.status()?.vaultId ?? null;
          if (state.vaultRootUuid && currentVaultId && state.vaultRootUuid !== currentVaultId) {
            const mismatchErr = new Error(
              'local KDBX vault root UUID does not match synced Drive vault; refusing to overwrite remote',
            );
            mismatchErr.status = 409;
            throw mismatchErr;
          }

          if (state.pendingVerification) {
            const resumed = await this.#verifyAndRecoverUpload({
              pending: state.pendingVerification,
              deadlineMs,
              state,
              currentVaultId,
            });
            if (resumed.recovered) {
              pulled = true;
              merged = true;
              recoveredConflict = true;
              state = this.#writeState({
                ...state,
                vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
                lastHeadRevisionId: state.pendingVerification.uploadedRevisionId ?? state.lastHeadRevisionId,
                lastRemoteMd5: state.pendingVerification.uploadedMd5 ?? state.lastRemoteMd5,
                lastLocalMd5: null,
                lastError: null,
                conflictDetectionDegraded: false,
                conflictDetectionReason: null,
                pendingVerification: null,
              });
              if (attempt < this.#maxConflictRetries) {
                continue;
              }
              const conflictErr = new Error('simultaneous remote Drive revision detected and exceeded merge retries');
              conflictErr.status = 409;
              throw conflictErr;
            }
            if (resumed.conflictCheckSkipped) {
              resumedDegraded = {
                conflictCheckSkipped: true,
                conflictCheckReason: resumed.conflictCheckReason,
              };
              this.#onSecurityAlert?.({
                type: 'gdrive-conflict-check-degraded',
                text: `Google Drive upload succeeded, but lost-update verification could not confirm predecessor (${resumed.conflictCheckReason}); verify Drive revision history.`,
              });
            }
            state = this.#writeState({
              ...state,
              vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
              lastHeadRevisionId: state.pendingVerification.uploadedRevisionId ?? state.lastHeadRevisionId,
              lastRemoteMd5: state.pendingVerification.uploadedMd5 ?? state.lastRemoteMd5,
              lastError: null,
              conflictDetectionDegraded: resumed.conflictCheckSkipped,
              conflictDetectionReason: resumed.conflictCheckReason,
              pendingVerification: null,
            });
          }

          const localSnap = await this.#vault.readCurrentSnapshot();
          const meta = await this.#fetchMetadata(deadlineMs);

          if (meta.md5Checksum && meta.md5Checksum === localSnap.md5) {
            const syncedAt = new Date(this.#now()).toISOString();
            this.#writeState({
              vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
              lastHeadRevisionId: meta.headRevisionId ?? state.lastHeadRevisionId,
              lastRemoteMd5: meta.md5Checksum,
              lastLocalMd5: localSnap.md5,
              lastSyncedAt: syncedAt,
              lastError: null,
              conflictDetectionDegraded: resumedDegraded.conflictCheckSkipped,
              conflictDetectionReason: resumedDegraded.conflictCheckReason,
              pendingVerification: null,
            });
            await this.#vault.clearLocalEditState(localSnap.sha256);
            return {
              ok: true,
              action: recoveredConflict ? 'merged' : 'noop',
              pulled,
              pushed: recoveredConflict,
              merged: merged || recoveredConflict,
              recoveredConflict,
              conflictCheckSkipped: resumedDegraded.conflictCheckSkipped,
              ...(resumedDegraded.conflictCheckReason ? { conflictCheckReason: resumedDegraded.conflictCheckReason } : {}),
              headRevisionId: meta.headRevisionId,
              md5: localSnap.md5,
              entryCount: localSnap.entryCount,
              syncedAt,
            };
          }

          const remoteChanged =
            !state.vaultRootUuid ||
            !state.lastSyncedAt ||
            (meta.headRevisionId !== null && meta.headRevisionId !== state.lastHeadRevisionId) ||
            (meta.md5Checksum !== null && meta.md5Checksum !== state.lastRemoteMd5) ||
            meta.headRevisionId === null;
          const localChanged =
            !state.lastSyncedAt ||
            localSnap.md5 !== state.lastLocalMd5 ||
            localSnap.hasLocalEdits;

          let pushBytes = localSnap.bytes;
          let pushMd5 = localSnap.md5;
          let pushSha256 = localSnap.sha256;
          let entryCount = localSnap.entryCount;

          if (remoteChanged) {
            let downloaded;
            try {
              downloaded = await this.#downloadFileMedia(meta.md5Checksum, deadlineMs);
            } catch (dlErr) {
              if (dlErr?.md5Mismatch && attempt < this.#maxConflictRetries) {
                continue;
              }
              throw dlErr;
            }
            pulled = true;

            if (!localChanged && state.lastSyncedAt) {
              this.#remainingMs(deadlineMs);
              const adoptRes = await this.#runRemoteVaultOp(() => this.#vault.adoptRemoteBytes(downloaded.bytes));
              this.#remainingMs(deadlineMs);
              if (adoptRes.adopted) {
                const syncedAt = new Date(this.#now()).toISOString();
                const adoptedVaultId = this.#vault.status()?.vaultId ?? currentVaultId ?? state.vaultRootUuid;
                this.#writeState({
                  vaultRootUuid: adoptedVaultId,
                  lastHeadRevisionId: meta.headRevisionId,
                  lastRemoteMd5: downloaded.md5,
                  lastLocalMd5: adoptRes.md5,
                  lastSyncedAt: syncedAt,
                  lastError: null,
                  conflictDetectionDegraded: false,
                  conflictDetectionReason: null,
                  pendingVerification: null,
                });
                return {
                  ok: true,
                  action: 'pulled',
                  pulled: true,
                  pushed: false,
                  merged: false,
                  recoveredConflict,
                  conflictCheckSkipped: false,
                  headRevisionId: meta.headRevisionId,
                  md5: adoptRes.md5,
                  entryCount: adoptRes.entryCount,
                  syncedAt,
                };
              }
              merged = true;
              pushBytes = adoptRes.bytes;
              pushMd5 = adoptRes.md5;
              pushSha256 = adoptRes.sha256;
              entryCount = adoptRes.entryCount;
            } else {
              this.#remainingMs(deadlineMs);
              const mergeRes = await this.#runRemoteVaultOp(() => this.#vault.mergeRemoteBytes(downloaded.bytes));
              this.#remainingMs(deadlineMs);
              merged = true;
              pushBytes = mergeRes.bytes;
              pushMd5 = mergeRes.md5;
              pushSha256 = mergeRes.sha256;
              entryCount = mergeRes.entryCount;
            }
          }

          const uploadRes = await this.#uploadFileMedia(pushBytes, meta.etag, deadlineMs);
          if (uploadRes.conflict) {
            if (attempt < this.#maxConflictRetries) {
              continue;
            }
            const err = new Error('Drive upload conflicted repeatedly (412 Precondition Failed)');
            err.status = 409;
            throw err;
          }

          const pending = {
            baseRevisionId: meta.headRevisionId,
            baseMd5: meta.md5Checksum,
            baseModifiedTime: meta.modifiedTime,
            uploadedRevisionId: uploadRes.headRevisionId,
            uploadedMd5: uploadRes.md5Checksum ?? pushMd5,
            mergedRevisionIds: [],
          };
          state = this.#writeState({
            ...state,
            vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
            pendingVerification: pending,
            lastError: null,
          });

          const verified = await this.#verifyAndRecoverUpload({
            pending,
            deadlineMs,
            state,
            currentVaultId,
          });
          if (verified.recovered) {
            pulled = true;
            merged = true;
            recoveredConflict = true;
            if (attempt < this.#maxConflictRetries) {
              this.#writeState({
                vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
                lastHeadRevisionId: uploadRes.headRevisionId,
                lastRemoteMd5: uploadRes.md5Checksum,
                lastLocalMd5: null,
                lastSyncedAt: state.lastSyncedAt ?? new Date(this.#now()).toISOString(),
                lastError: null,
                conflictDetectionDegraded: false,
                conflictDetectionReason: null,
                pendingVerification: null,
              });
              continue;
            }
            this.#writeState({
              ...state,
              vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
              lastHeadRevisionId: uploadRes.headRevisionId,
              lastRemoteMd5: uploadRes.md5Checksum,
              lastLocalMd5: null,
              pendingVerification: null,
            });
            const conflictErr = new Error('simultaneous remote Drive revision detected and exceeded merge retries');
            conflictErr.status = 409;
            throw conflictErr;
          }

          const conflictCheckSkipped = verified.conflictCheckSkipped;
          const conflictCheckReason = verified.conflictCheckReason;

          if (conflictCheckSkipped) {
            this.#onSecurityAlert?.({
              type: 'gdrive-conflict-check-degraded',
              text: `Google Drive upload succeeded, but lost-update verification could not confirm predecessor (${conflictCheckReason}); verify Drive revision history.`,
            });
          }

          const syncedAt = new Date(this.#now()).toISOString();
          await this.#vault.clearLocalEditState(pushSha256);
          this.#writeState({
            vaultRootUuid: currentVaultId ?? state.vaultRootUuid,
            lastHeadRevisionId: uploadRes.headRevisionId ?? meta.headRevisionId,
            lastRemoteMd5: uploadRes.md5Checksum ?? pushMd5,
            lastLocalMd5: pushMd5,
            lastSyncedAt: syncedAt,
            lastError: null,
            conflictDetectionDegraded: conflictCheckSkipped,
            conflictDetectionReason: conflictCheckReason,
            pendingVerification: null,
          });
          return {
            ok: true,
            action: pulled || merged ? 'merged' : 'pushed',
            pulled,
            pushed: true,
            merged: pulled || merged,
            recoveredConflict,
            conflictCheckSkipped,
            ...(conflictCheckReason ? { conflictCheckReason } : {}),
            headRevisionId: uploadRes.headRevisionId ?? null,
            md5: uploadRes.md5Checksum ?? pushMd5,
            entryCount,
            syncedAt,
          };
        }

        const exhaustedErr = new Error('Google Drive sync exceeded maximum conflict retries');
        exhaustedErr.status = 409;
        throw exhaustedErr;
      } catch (err) {
        throw this.#wrapSanitizedError(err);
      } finally {
        syncLock.release();
      }
    });
  }
}
