import { randomBytes } from 'node:crypto';
import { existsSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { readFileSafe, writeFileAtomicSafe } from '../security/fs-safe.mjs';
import { toSecretBuffer, zeroBuffer } from './vault.mjs';

export class UnlockManager {
  #vault;
  #mode;
  #keyfilePath;
  #autoRelockMs;
  #allowCreate;
  /** The end of the error for a missing file: how to make one, where no terminal command can. */
  #missingVaultHelp;
  #setTimeoutFn;
  #clearTimeoutFn;
  #allowedOwnerUids;
  #forbidGit;
  #workspaceDirs;
  #onLock;
  #relockTimer = null;
  #notifiedLocked = false;
  #lockCount = 0;

  /** @param {Record<string, any>} opts0 */
  constructor({
    vault,
    keyProvider,
    mode = 'unattended',
    keyfilePath,
    autoRelockMinutes = 0,
    allowCreate = true,
    missingVaultHelp = '',
    onLock = null,
    setTimeoutFn = setTimeout,
    clearTimeoutFn = clearTimeout,
    allowedOwnerUids,
    forbidGit = true,
    workspaceDirs = [],
  }) {
    if (!vault) throw new Error('vault is required');
    if (keyProvider !== undefined && keyProvider !== null) {
      // The Mode A Keychain unlock is a separate, owner opt-in step (src/plugin/keychain-unlock.mjs).
      throw new Error('keyProvider is not supported');
    }
    if (mode !== 'unattended' && mode !== 'sealed') {
      throw new Error(`invalid unlock mode: ${String(mode)}`);
    }
    this.#vault = vault;
    this.#mode = mode;
    this.#keyfilePath = keyfilePath;
    this.#autoRelockMs = autoRelockMinutes > 0 ? autoRelockMinutes * 60_000 : 0;
    // A read-only vault is never created (nor its unattended keyfile).
    this.#allowCreate = allowCreate !== false && vault?.readOnly !== true;
    this.#missingVaultHelp = missingVaultHelp;
    this.#onLock = typeof onLock === 'function' ? onLock : null;
    this.#setTimeoutFn = setTimeoutFn;
    this.#clearTimeoutFn = clearTimeoutFn;
    this.#allowedOwnerUids = allowedOwnerUids;
    this.#forbidGit = forbidGit;
    this.#workspaceDirs = workspaceDirs;
  }

  get mode() {
    return this.#mode;
  }

  /** Grows with each lock(), so a slow unlock can tell that a lock came meanwhile. */
  get lockCount() {
    return this.#lockCount;
  }

  isUnlocked() {
    return this.#vault.isUnlocked();
  }

  ensureKeyfile() {
    if (!this.#keyfilePath) {
      throw new Error('keyfilePath is required for unattended unlock');
    }
    if (existsSync(this.#keyfilePath)) {
      return this.#keyfilePath;
    }
    const keyHex = Buffer.from(randomBytes(32).toString('hex') + '\n', 'utf8');
    try {
      // Exclusive create: if another process made the keyfile after the
      // check above, keep that one and never replace it.
      writeFileAtomicSafe(this.#keyfilePath, keyHex, {
        mode: 0o600,
        forbidGit: this.#forbidGit,
        workspaceDirs: this.#workspaceDirs,
        exclusive: true,
      });
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
    } finally {
      zeroBuffer(keyHex);
    }
    return this.#keyfilePath;
  }

  #hasVaultOrBootstrap() {
    return existsSync(this.#vault.path) || Boolean(this.#vault.hasBootstrapPending?.());
  }

  async initOrStart({ createIfMissing = true } = {}) {
    if (this.#mode === 'sealed') {
      this.#vault.lock();
      return { unlocked: false, mode: 'sealed' };
    }
    if (!this.#keyfilePath) {
      throw new Error('unattended unlock requires vault.keyfile');
    }
    const vaultPresent = this.#hasVaultOrBootstrap();
    if (!existsSync(this.#keyfilePath)) {
      if (vaultPresent) {
        throw new Error(`existing vault ${this.#vault.path} requires existing keyfile ${this.#keyfilePath}`);
      }
      if (createIfMissing && this.#allowCreate) {
        this.ensureKeyfile();
      }
    }
    const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
    const { bytes } = readFileSafe(this.#keyfilePath, {
      maxBytes: 4096,
      allowedOwnerUids: this.#allowedOwnerUids ?? defaultUids,
      requireSingleLink: true,
      rejectGroupAccess: true,
      rejectWorldAccess: true,
    });
    const trimmed = Buffer.from(bytes.toString('utf8').replace(/\r?\n$/, ''), 'utf8');
    zeroBuffer(bytes);
    try {
      if (trimmed.length === 0) {
        throw new Error(`keyfile is empty: ${this.#keyfilePath}`);
      }
      if (this.#hasVaultOrBootstrap()) {
        await this.#vault.open(trimmed);
      } else if (createIfMissing && this.#allowCreate) {
        await this.#vault.create(trimmed);
      } else {
        const err = new Error(`vault file does not exist: ${this.#vault.path}`);
        err.status = 409;
        throw err;
      }
      this.#notifiedLocked = false;
      this.#armRelockTimer();
      return { unlocked: true, mode: 'unattended' };
    } finally {
      zeroBuffer(trimmed);
    }
  }

  /**
   * Opens the vault. A missing file is an error, never a new empty vault: the path can be wrong, or its disk not there.
   * @param {any} passphraseInput @param {{ create?: boolean }} [opts] create: the owner asked for a new vault by name
   */
  async unlock(passphraseInput, { create = false } = {}) {
    const passBuf = toSecretBuffer(passphraseInput, 'passphrase');
    try {
      const present = this.#hasVaultOrBootstrap();
      if (present) {
        if (create) throw Object.assign(new Error(`there is already a vault at ${this.#vault.path}; it was not changed`), { status: 409 });
        await this.#vault.open(passBuf);
      } else if (create && this.#allowCreate) {
        await this.#vault.create(passBuf);
      } else {
        const text = this.#vault?.readOnly === true
          ? `read-only vault file does not exist (${this.#vault.path}); a read-only vault is never created`
          : !this.#allowCreate
            ? `vault file does not exist and auto-creation is disabled for synced vaults (${this.#vault.path}); run rebootstrap or restore remote vault`
            : `vault file does not exist: ${this.#vault.path}. Nothing was created. Check vault.path in the policy, and that its disk is there${this.#missingVaultHelp}`;
        throw Object.assign(new Error(text), { status: 409, vaultMissing: true });
      }
      this.#notifiedLocked = false;
      this.#armRelockTimer();
      return { unlocked: true, mode: this.#mode, ...(present ? {} : { created: true }) };
    } finally {
      zeroBuffer(passBuf);
    }
  }

  touch() {
    if (!this.#vault.isUnlocked()) return;
    this.#armRelockTimer();
  }

  lock() {
    this.#lockCount += 1;
    this.#clearTimer();
    this.#vault.lock();
    this.#onLock?.();
  }

  shouldNotifyLocked() {
    if (this.#vault.isUnlocked()) return false;
    if (this.#notifiedLocked) return false;
    this.#notifiedLocked = true;
    return true;
  }

  #clearTimer() {
    if (this.#relockTimer !== null) {
      this.#clearTimeoutFn(this.#relockTimer);
      this.#relockTimer = null;
    }
  }

  #armRelockTimer() {
    this.#clearTimer();
    if (this.#autoRelockMs <= 0) return;
    this.#relockTimer = this.#setTimeoutFn(() => {
      this.#relockTimer = null;
      this.#vault.lock();
      this.#onLock?.();
    }, this.#autoRelockMs);
    if (this.#relockTimer && typeof this.#relockTimer.unref === 'function') {
      this.#relockTimer.unref();
    }
  }
}

export async function initVaultWithUnattendedRecovery({
  policy,
  policyPath = '<policy>',
  stateDir = '<stateDir>',
  unlockManager,
  syncAdapter = null,
}) {
  const hasRealStateDir = typeof stateDir === 'string' && stateDir !== '<stateDir>' && stateDir.startsWith('/');
  const failedMarkerPath = hasRealStateDir ? join(stateDir, 'bootstrap-recovery-failed.json') : null;
  const clearMarker = () => {
    if (!failedMarkerPath) return;
    try {
      unlinkSync(failedMarkerPath);
    } catch {
      // Ignore missing or unreadable marker during cleanup.
    }
  };
  const writeMarker = (reason) => {
    if (!failedMarkerPath || !existsSync(stateDir)) return;
    try {
      writeFileAtomicSafe(
        failedMarkerPath,
        Buffer.from(JSON.stringify({ ts: new Date().toISOString(), reason: String(reason || '').slice(0, 200) }) + '\n', 'utf8'),
        { mode: 0o600, forbidGit: false },
      );
    } catch {
      // Best-effort crash-loop marker.
    }
  };

  const unlockCreateIfMissing =
    policy?.vault?.unlock === 'unattended' && policy?.vault?.sync?.kind !== 'gdrive';
  try {
    const res = await unlockManager.initOrStart({ createIfMissing: unlockCreateIfMissing });
    clearMarker();
    return { ...res, recoveredBootstrap: false };
  } catch (err) {
    if (syncAdapter && policy?.vault?.unlock === 'unattended' && err?.unverifiedBootstrap === true) {
      if (failedMarkerPath && existsSync(failedMarkerPath)) {
        const origMsg = err?.message || String(err);
        throw new Error(
          `${origMsg}; previous automatic unattended .bootstrap re-fetch failed (marker present) — run angelia-secrets-admin rebootstrap --offline --policy ${policyPath} --state-dir ${stateDir}`,
        );
      }
      try {
        await syncAdapter.bootstrapFromRemote({ force: true });
      } catch (bootErr) {
        const origMsg = err?.message || String(err);
        const bootMsg = bootErr?.message || String(bootErr);
        writeMarker(bootMsg);
        throw new Error(
          `${origMsg}; automatic unattended .bootstrap re-fetch failed (${bootMsg}) — inspect passphrase/Drive and run angelia-secrets-admin rebootstrap --offline --policy ${policyPath} --state-dir ${stateDir}`,
        );
      }
      try {
        const retryRes = await unlockManager.initOrStart({ createIfMissing: false });
        clearMarker();
        return { ...retryRes, recoveredBootstrap: true };
      } catch (retryErr) {
        const msg = retryErr?.message || String(retryErr);
        writeMarker(msg);
        throw new Error(
          `${msg}; automatic unattended .bootstrap re-fetch succeeded, but unlock still failed — inspect passphrase/Drive and run angelia-secrets-admin rebootstrap --offline --policy ${policyPath} --state-dir ${stateDir}`,
        );
      }
    }
    throw err;
  }
}
