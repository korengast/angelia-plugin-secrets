import { argon2 as argon2Async, createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { promisify } from 'node:util';
import {
  acquireFileLock,
  assertAbsoluteSafePath,
  assertNotInGitOrWorkspace,
  readFileSafe,
  writeFileAtomicSafeAsync,
} from '../security/fs-safe.mjs';
import { assertValidSecretName, toSecretBuffer, vaultIsThere, zeroBuffer } from './vault.mjs';

const deriveArgon2 = promisify(argon2Async);

const FORMAT_VERSION = 1;
const DEFAULT_KDF = Object.freeze({
  memory: 65536,
  passes: 3,
  parallelism: 1,
  tagLength: 32,
});
const MIN_KDF = Object.freeze({
  memory: 8192,
  passes: 1,
  parallelism: 1,
  tagLength: 32,
});

function validateKdf(kdf) {
  const memory = kdf?.memory ?? DEFAULT_KDF.memory;
  const passes = kdf?.passes ?? DEFAULT_KDF.passes;
  const parallelism = kdf?.parallelism ?? DEFAULT_KDF.parallelism;
  const tagLength = kdf?.tagLength ?? DEFAULT_KDF.tagLength;
  if (!Number.isInteger(memory) || memory < MIN_KDF.memory || memory > 1024 * 1024) {
    throw new Error(`invalid Argon2 memory: ${memory}`);
  }
  if (!Number.isInteger(passes) || passes < MIN_KDF.passes || passes > 64) {
    throw new Error(`invalid Argon2 passes: ${passes}`);
  }
  if (!Number.isInteger(parallelism) || parallelism < MIN_KDF.parallelism || parallelism > 16) {
    throw new Error(`invalid Argon2 parallelism: ${parallelism}`);
  }
  if (tagLength !== 32) {
    throw new Error(`invalid Argon2 tagLength: ${tagLength}`);
  }
  return { memory, passes, parallelism, tagLength };
}

function buildAad(vaultId, formatVersion) {
  return Buffer.from(`angelia-secrets:v${formatVersion}:${vaultId}`, 'utf8');
}

export class LocalAesVault {
  #path;
  #kdf;
  #forbidGit;
  #workspaceDirs;
  #allowedOwnerUids;
  #unlocked = false;
  #vaultId = null;
  #salt = null;
  #derivedKey = null;
  #entries = new Map();

  constructor(vaultPath, opts = {}) {
    assertAbsoluteSafePath(vaultPath, 'vaultPath');
    this.#path = vaultPath;
    this.#forbidGit = opts.forbidGit !== false;
    this.#workspaceDirs = opts.workspaceDirs ?? [];
    this.#allowedOwnerUids = opts.allowedOwnerUids;
    if (this.#forbidGit) {
      assertNotInGitOrWorkspace(this.#path, this.#workspaceDirs);
    }
    this.#kdf = validateKdf(opts.kdf);
  }

  get path() {
    return this.#path;
  }

  isUnlocked() {
    return this.#unlocked;
  }

  status() {
    return {
      backend: 'local-aes',
      path: this.#path,
      unlocked: this.#unlocked,
      entryCount: this.#unlocked ? this.#entries.size : null,
      ...(this.#vaultId ? { vaultId: this.#vaultId } : {}),
    };
  }

  async create(passphraseInput) {
    const passBuf = toSecretBuffer(passphraseInput, 'passphrase');
    if (passBuf.length === 0) {
      zeroBuffer(passBuf);
      throw new Error('passphrase must not be empty');
    }
    const salt = randomBytes(16);
    const vaultId = randomUUID();
    let key = null;
    try {
      key = await deriveArgon2('argon2id', {
        message: passBuf,
        nonce: salt,
        memory: this.#kdf.memory,
        passes: this.#kdf.passes,
        parallelism: this.#kdf.parallelism,
        tagLength: this.#kdf.tagLength,
      });
      this.lock();
      this.#vaultId = vaultId;
      this.#salt = salt;
      this.#derivedKey = key;
      key = null;
      this.#unlocked = true;
      try {
        await this.#write({ exclusive: true });
      } catch (err) {
        this.lock();
        throw vaultIsThere(err, this.#path);
      }
    } finally {
      zeroBuffer(passBuf);
      zeroBuffer(key);
    }
  }

  async open(passphraseInput) {
    const passBuf = toSecretBuffer(passphraseInput, 'passphrase');
    if (passBuf.length === 0) {
      zeroBuffer(passBuf);
      throw new Error('passphrase must not be empty');
    }
    let key = null;
    let plaintext = null;
    try {
      const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
      const { bytes } = readFileSafe(this.#path, {
        maxBytes: 16 * 1024 * 1024,
        allowedOwnerUids: this.#allowedOwnerUids ?? defaultUids,
        requireSingleLink: true,
        rejectGroupAccess: true,
        rejectWorldAccess: true,
      });
      const env = JSON.parse(bytes.toString('utf8'));
      if (!env || typeof env !== 'object' || env.formatVersion !== FORMAT_VERSION) {
        throw new Error('unsupported local vault format version');
      }
      if (env.cipher !== 'aes-256-gcm' || env.kdf?.algorithm !== 'argon2id') {
        throw new Error('unsupported local vault cipher or KDF');
      }
      if (typeof env.vaultId !== 'string' || !env.vaultId) {
        throw new Error('missing vaultId in vault header');
      }
      const kdfParams = validateKdf(env.kdf);
      const salt = Buffer.from(String(env.kdf.salt), 'base64');
      const iv = Buffer.from(String(env.iv), 'base64');
      const tag = Buffer.from(String(env.tag), 'base64');
      const ciphertext = Buffer.from(String(env.ciphertext), 'base64');
      if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) {
        throw new Error('malformed local vault envelope');
      }

      key = await deriveArgon2('argon2id', {
        message: passBuf,
        nonce: salt,
        memory: kdfParams.memory,
        passes: kdfParams.passes,
        parallelism: kdfParams.parallelism,
        tagLength: kdfParams.tagLength,
      });

      const decipher = createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAAD(buildAad(env.vaultId, FORMAT_VERSION));
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
      const payload = JSON.parse(plaintext.toString('utf8'));
      if (!payload || typeof payload !== 'object' || payload.vaultId !== env.vaultId || !Array.isArray(payload.entries)) {
        throw new Error('corrupted vault payload');
      }

      this.lock();
      this.#vaultId = env.vaultId;
      this.#salt = salt;
      this.#kdf = kdfParams;
      this.#derivedKey = key;
      key = null;

      for (const item of payload.entries) {
        if (!item || typeof item !== 'object') continue;
        const name = assertValidSecretName(item.name, 'vault entry name');
        const valBuf = Buffer.from(String(item.valueB64 ?? ''), 'base64');
        this.#entries.set(name, {
          value: valBuf,
          createdAt: typeof item.createdAt === 'string' ? item.createdAt : new Date().toISOString(),
          updatedAt: typeof item.updatedAt === 'string' ? item.updatedAt : new Date().toISOString(),
          ...(typeof item.notes === 'string' ? { notes: item.notes } : {}),
        });
      }
      this.#unlocked = true;
    } finally {
      zeroBuffer(passBuf);
      zeroBuffer(key);
      zeroBuffer(plaintext);
    }
  }

  lock() {
    for (const entry of this.#entries.values()) {
      zeroBuffer(entry.value);
    }
    this.#entries.clear();
    zeroBuffer(this.#derivedKey);
    zeroBuffer(this.#salt);
    this.#derivedKey = null;
    this.#salt = null;
    this.#vaultId = null;
    this.#unlocked = false;
  }

  #assertUnlocked() {
    if (!this.#unlocked || !this.#derivedKey || !this.#salt || !this.#vaultId) {
      throw new Error('vault is locked');
    }
  }

  list() {
    this.#assertUnlocked();
    const out = [];
    for (const [name, entry] of this.#entries.entries()) {
      out.push({
        name,
        createdAt: entry.createdAt,
        updatedAt: entry.updatedAt,
        ...(entry.notes !== undefined ? { notes: entry.notes } : {}),
      });
    }
    return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  has(name) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    return this.#entries.has(name);
  }

  getEntryInfo(name) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    const entry = this.#entries.get(name);
    if (!entry) throw new Error(`secret not found: ${name}`);
    const fieldNames = [];
    const allFieldNames = ['Password'];
    if (entry.notes !== undefined) {
      fieldNames.push('Notes');
      allFieldNames.push('Notes');
    }
    return {
      name,
      createdAt: entry.createdAt,
      updatedAt: entry.updatedAt,
      ...(entry.notes !== undefined ? { notes: entry.notes } : {}),
      hasPassword: true,
      hasOtp: false,
      fieldNames,
      allFieldNames,
    };
  }

  getSecretFieldBuffer(name, fieldName = 'Password') {
    this.#assertUnlocked();
    assertValidSecretName(name);
    if (typeof fieldName !== 'string' || !fieldName) {
      throw new Error('fieldName must be a non-empty string');
    }
    if (fieldName === 'Password') {
      return this.getSecretBuffer(name);
    }
    const entry = this.#entries.get(name);
    if (!entry) throw new Error(`secret not found: ${name}`);
    if (fieldName === 'Notes' && entry.notes !== undefined) {
      return Buffer.from(entry.notes, 'utf8');
    }
    throw new Error(`field "${fieldName}" not found on secret "${name}"`);
  }

  getSecretBuffer(name) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    const entry = this.#entries.get(name);
    if (!entry) throw new Error(`secret not found: ${name}`);
    return Buffer.from(entry.value);
  }

  async set(name, valueInput, meta = {}) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    if (meta.userName !== undefined || meta.url !== undefined || meta.otpBuf !== undefined) {
      throw new Error('local-aes vault stores only Password and Notes; login fields (UserName, URL, otp) need the kdbx backend');
    }
    const nextVal = toSecretBuffer(valueInput, 'secret value');
    const prev = this.#entries.get(name);
    const nowIso = new Date().toISOString();
    const nextEntry = {
      value: nextVal,
      createdAt: prev ? prev.createdAt : nowIso,
      updatedAt: nowIso,
      ...(meta.notes !== undefined ? { notes: String(meta.notes) } : prev?.notes !== undefined ? { notes: prev.notes } : {}),
    };
    this.#entries.set(name, nextEntry);
    try {
      await this.save();
    } catch (err) {
      zeroBuffer(nextVal);
      if (prev) this.#entries.set(name, prev);
      else this.#entries.delete(name);
      throw err;
    }
    if (prev) zeroBuffer(prev.value);
  }

  async delete(name) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    const prev = this.#entries.get(name);
    if (!prev) return false;
    this.#entries.delete(name);
    try {
      await this.save();
    } catch (err) {
      this.#entries.set(name, prev);
      throw err;
    }
    zeroBuffer(prev.value);
    return true;
  }

  async save() {
    await this.#write();
  }

  async #write({ exclusive = false } = {}) {
    this.#assertUnlocked();
    const lock = await acquireFileLock(`${this.#path}.lock`);
    let plaintext = null;
    try {
      const iv = randomBytes(12);
      const serializedEntries = [];
      for (const [name, entry] of this.#entries.entries()) {
        serializedEntries.push({
          name,
          valueB64: entry.value.toString('base64'),
          createdAt: entry.createdAt,
          updatedAt: entry.updatedAt,
          ...(entry.notes !== undefined ? { notes: entry.notes } : {}),
        });
      }
      plaintext = Buffer.from(
        JSON.stringify({
          vaultId: this.#vaultId,
          entries: serializedEntries,
        }),
        'utf8',
      );
      const cipher = createCipheriv('aes-256-gcm', this.#derivedKey, iv);
      cipher.setAAD(buildAad(this.#vaultId, FORMAT_VERSION));
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();

      const envelope = JSON.stringify({
        formatVersion: FORMAT_VERSION,
        vaultId: this.#vaultId,
        cipher: 'aes-256-gcm',
        kdf: {
          algorithm: 'argon2id',
          salt: this.#salt.toString('base64'),
          memory: this.#kdf.memory,
          passes: this.#kdf.passes,
          parallelism: this.#kdf.parallelism,
          tagLength: this.#kdf.tagLength,
        },
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      });
      await writeFileAtomicSafeAsync(this.#path, Buffer.from(envelope + '\n', 'utf8'), {
        mode: 0o600,
        forbidGit: this.#forbidGit,
        workspaceDirs: this.#workspaceDirs,
        exclusive,
      });
    } finally {
      zeroBuffer(plaintext);
      lock.release();
    }
  }

  exists() {
    return existsSync(this.#path);
  }
}
