import { argon2 as argon2Async, createHash } from 'node:crypto';
import { existsSync, lstatSync, renameSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { promisify } from 'node:util';
import * as kdbxweb from '../../../vendor/kdbxweb.mjs';
import {
  acquireFileLock,
  assertAbsoluteSafePath,
  assertNotInGitOrWorkspace,
  readFileSafe,
  verifyParentDirSafe,
  writeFileAtomicSafeAsync,
} from '../security/fs-safe.mjs';
import { assertValidSecretName, toSecretBuffer, vaultIsThere, zeroBuffer } from './vault.mjs';
import { assertValidEntryTitle } from '../policy.mjs';

const deriveArgon2 = promisify(argon2Async);

export const KDBX_MAGIC = Buffer.from([0x03, 0xd9, 0xa2, 0x9a]);
const KDBX_SIG2 = Buffer.from([0x67, 0xfb, 0x4b, 0xb5]);
const MAX_VAULT_BYTES = 16 * 1024 * 1024;
const MAX_KEYFILE_BYTES = 64 * 1024;
const MAX_EDITSTATE_BYTES = 1024 * 1024;
const MAX_ARGON2_MEMORY_KIB = 256 * 1024;
const MIN_ARGON2_MEMORY_KIB = 64;
const MAX_ARGON2_ITERATIONS = 64;
const MAX_ARGON2_PARALLELISM = 16;
// Caps memory_kib * iterations (e.g. allows 256 MiB * 16 passes or 16 MiB * 64 passes while blocking DoS).
const MAX_ARGON2_COST_PRODUCT = 256 * 1024 * 16;
const MIN_REMOTE_FLOOR_MEMORY_KIB = 8192;
const MAX_OUTER_HEADER_BYTES = 64 * 1024;
const MAX_OUTER_HEADER_FIELDS = 64;
const MAX_VARDICT_BYTES = 32 * 1024;
const MAX_VARDICT_ITEMS = 64;
const ALLOWED_EDITSTATE_META_KEYS = new Set([
  'nameChanged',
  'descChanged',
  'defaultUserChanged',
  'keyChanged',
  'settingsChanged',
  'recycleBinChanged',
  'entryTemplatesGroupChanged',
  'historyMaxItemsChanged',
  'historyMaxSizeChanged',
  'keyChangeRecChanged',
  'keyChangeForceChanged',
  'mntncHistoryDaysChanged',
  'colorChanged',
  'memoryProtection',
  'customData',
  'customIcons',
]);

export function normalizeArgon2Limits(limits = null) {
  const clamp = (val, min, max, fallback) => {
    if (val === undefined || val === null) return fallback;
    const n = Number(val);
    if (!Number.isInteger(n)) {
      throw new Error(`invalid KDBX Argon2 limit: ${String(val)}`);
    }
    return Math.min(max, Math.max(min, n));
  };
  return {
    maxMemoryKib: clamp(limits?.maxMemoryKib, MIN_ARGON2_MEMORY_KIB, MAX_ARGON2_MEMORY_KIB, MAX_ARGON2_MEMORY_KIB),
    maxIterations: clamp(limits?.maxIterations, 1, MAX_ARGON2_ITERATIONS, MAX_ARGON2_ITERATIONS),
    maxParallelism: clamp(limits?.maxParallelism, 1, MAX_ARGON2_PARALLELISM, MAX_ARGON2_PARALLELISM),
    maxCostProduct: clamp(
      limits?.maxCostProduct,
      MIN_ARGON2_MEMORY_KIB,
      MAX_ARGON2_COST_PRODUCT,
      MAX_ARGON2_COST_PRODUCT,
    ),
  };
}

function assertVarDictionaryBinarySafe(dictBuf, label = 'KDBX VarDictionary') {
  if (dictBuf.length > MAX_VARDICT_BYTES) {
    throw new Error(`${label} exceeds maximum VarDictionary size of ${MAX_VARDICT_BYTES} bytes`);
  }
  if (dictBuf.length < 2) {
    throw new Error(`${label} VarDictionary is truncated`);
  }
  const dictVersionMajor = dictBuf.readUInt8(1);
  if (dictVersionMajor !== 1) {
    throw new Error(`${label} VarDictionary has unsupported version ${String(dictVersionMajor)}`);
  }
  let off = 2;
  let items = 0;
  while (off < dictBuf.length) {
    const itemType = dictBuf.readUInt8(off);
    off += 1;
    if (itemType === 0) {
      if (off !== dictBuf.length) {
        throw new Error(`${label} VarDictionary has trailing bytes after terminator`);
      }
      return;
    }
    items += 1;
    if (items > MAX_VARDICT_ITEMS) {
      throw new Error(`${label} exceeds maximum VarDictionary item count (${MAX_VARDICT_ITEMS})`);
    }
    if (off + 4 > dictBuf.length) {
      throw new Error(`${label} VarDictionary item key length truncated`);
    }
    const keyLen = dictBuf.readInt32LE(off);
    off += 4;
    if (keyLen <= 0 || keyLen > dictBuf.length - off) {
      throw new Error(`${label} VarDictionary has invalid key length`);
    }
    off += keyLen;
    if (off + 4 > dictBuf.length) {
      throw new Error(`${label} VarDictionary item value length truncated`);
    }
    const valLen = dictBuf.readInt32LE(off);
    off += 4;
    if (valLen < 0 || valLen > dictBuf.length - off) {
      throw new Error(`${label} VarDictionary has invalid value length`);
    }
    off += valLen;
  }
  throw new Error(`${label} VarDictionary missing terminator`);
}

export function assertKdbxOuterHeaderBinarySafe(bytes, label = 'KDBX file') {
  assertKdbxMagic(bytes, label);
  const buf = Buffer.isBuffer(bytes)
    ? bytes
    : Buffer.from(bytes.buffer, bytes.byteOffset ?? 0, bytes.byteLength ?? bytes.length);
  const versionMajor = buf.readUInt16LE(10);
  if (versionMajor !== 4) {
    throw new Error(`${label} uses unsupported KDBX version ${String(versionMajor)} (only KDBX 4 is supported)`);
  }
  const maxEnd = Math.min(buf.length, 12 + MAX_OUTER_HEADER_BYTES);
  let off = 12;
  let fieldCount = 0;
  const seenDictFields = new Set();
  while (off < maxEnd) {
    if (off + 5 > maxEnd) {
      throw new Error(`${label} outer header exceeds ${MAX_OUTER_HEADER_BYTES} bytes or is truncated`);
    }
    const fieldId = buf.readUInt8(off);
    const size = buf.readUInt32LE(off + 1);
    off += 5;
    if (size > maxEnd - off) {
      throw new Error(`${label} outer header field exceeds safe bounds (${MAX_OUTER_HEADER_BYTES} bytes)`);
    }
    fieldCount += 1;
    if (fieldCount > MAX_OUTER_HEADER_FIELDS) {
      throw new Error(`${label} exceeds maximum KDBX outer header field count (${MAX_OUTER_HEADER_FIELDS})`);
    }
    if (fieldId === 11 || fieldId === 12) {
      const dictLabel = fieldId === 11 ? `${label} KdfParameters` : `${label} PublicCustomData`;
      if (seenDictFields.has(fieldId)) {
        throw new Error(`${dictLabel} duplicate outer header field ${fieldId}`);
      }
      seenDictFields.add(fieldId);
      assertVarDictionaryBinarySafe(buf.subarray(off, off + size), dictLabel);
    }
    off += size;
    if (fieldId === 0) {
      return { headerEndPos: off, fieldCount };
    }
  }
  throw new Error(`${label} outer header exceeds ${MAX_OUTER_HEADER_BYTES} bytes or lacks EndOfHeader`);
}

const DEFAULT_CREATE_KDF = Object.freeze({
  algorithm: 'argon2id',
  memory: 65536,
  passes: 3,
  parallelism: 1,
});

const SECRET_PROTECTED_FIELDS = new Set(['Password', 'otp', 'TimeOtp-Secret-Base32']);

let argon2Wired = false;

export function toArrayBuffer(buf) {
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

function readKdfUint64(val) {
  if (val && typeof val === 'object' && typeof val.lo === 'number' && typeof val.hi === 'number') {
    if (!Number.isInteger(val.lo) || !Number.isInteger(val.hi) || val.hi < 0 || val.lo < 0) {
      return null;
    }
    return (BigInt(val.hi >>> 0) << 32n) | BigInt(val.lo >>> 0);
  }
  if (typeof val === 'number' && Number.isSafeInteger(val) && val >= 0) {
    return BigInt(val);
  }
  return null;
}

export function ensureKdbxArgon2Wired() {
  if (argon2Wired) return;
  kdbxweb.CryptoEngine.setArgon2Impl((password, salt, memory, iterations, length, parallelism, type) => {
    let algo;
    if (type === kdbxweb.CryptoEngine.Argon2TypeArgon2d) {
      algo = 'argon2d';
    } else if (type === kdbxweb.CryptoEngine.Argon2TypeArgon2id) {
      algo = 'argon2id';
    } else {
      return Promise.reject(new Error(`unsupported KDBX Argon2 variant: ${String(type)}`));
    }

    if (!Number.isInteger(memory) || memory < MIN_ARGON2_MEMORY_KIB || memory > MAX_ARGON2_MEMORY_KIB) {
      return Promise.reject(
        new Error(
          `KDBX Argon2 memory out of safe bounds: ${String(memory)} KiB (allowed ${MIN_ARGON2_MEMORY_KIB}..${MAX_ARGON2_MEMORY_KIB})`,
        ),
      );
    }
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ARGON2_ITERATIONS) {
      return Promise.reject(
        new Error(`KDBX Argon2 iterations out of safe bounds: ${String(iterations)} (allowed 1..${MAX_ARGON2_ITERATIONS})`),
      );
    }
    if (!Number.isInteger(parallelism) || parallelism < 1 || parallelism > MAX_ARGON2_PARALLELISM) {
      return Promise.reject(
        new Error(`KDBX Argon2 parallelism out of safe bounds: ${String(parallelism)} (allowed 1..${MAX_ARGON2_PARALLELISM})`),
      );
    }
    if (!Number.isSafeInteger(memory * iterations) || memory * iterations > MAX_ARGON2_COST_PRODUCT) {
      return Promise.reject(
        new Error(`KDBX Argon2 cost product ${memory * iterations} exceeds safe bound of ${MAX_ARGON2_COST_PRODUCT}`),
      );
    }
    if (!Number.isInteger(length) || length < 16 || length > 64) {
      return Promise.reject(new Error(`KDBX Argon2 length out of safe bounds: ${String(length)}`));
    }

    const pwBuf = Buffer.from(new Uint8Array(password));
    const saltBuf = Buffer.from(new Uint8Array(salt));
    let derived = null;
    return deriveArgon2(algo, {
      message: pwBuf,
      nonce: saltBuf,
      memory,
      passes: iterations,
      tagLength: length,
      parallelism,
    })
      .then((res) => {
        derived = res;
        return toArrayBuffer(res);
      })
      .finally(() => {
        zeroBuffer(pwBuf);
        zeroBuffer(saltBuf);
        zeroBuffer(derived);
      });
  });
  argon2Wired = true;
}

ensureKdbxArgon2Wired();

export function assertKdbxMagic(bytes, label = 'KDBX file') {
  if (!bytes || typeof bytes.length !== 'number') {
    throw new Error(`${label} must be a Buffer or Uint8Array`);
  }
  const buf = Buffer.isBuffer(bytes)
    ? bytes
    : Buffer.from(bytes.buffer, bytes.byteOffset ?? 0, bytes.byteLength ?? bytes.length);
  if (
    buf.length < 12 ||
    !buf.subarray(0, 4).equals(KDBX_MAGIC) ||
    !buf.subarray(4, 8).equals(KDBX_SIG2)
  ) {
    throw new Error(`${label} has invalid KDBX header magic`);
  }
}

export function assertKdbxHeaderSafe(bytes, label = 'KDBX file', limits = null) {
  assertKdbxOuterHeaderBinarySafe(bytes, label);
  const effectiveLimits = normalizeArgon2Limits(limits);
  const buf = Buffer.isBuffer(bytes)
    ? bytes
    : Buffer.from(bytes.buffer, bytes.byteOffset ?? 0, bytes.byteLength ?? bytes.length);
  if (buf.length > MAX_VAULT_BYTES) {
    throw new Error(`${label} exceeds maximum size of ${MAX_VAULT_BYTES} bytes`);
  }

  let header;
  try {
    header = kdbxweb.KdbxHeader.read(new kdbxweb.BinaryStream(toArrayBuffer(buf)));
  } catch (err) {
    throw new Error(`${label} has invalid or malformed KDBX header: ${err?.message || 'parse error'}`);
  }

  if (header.versionMajor !== 4) {
    throw new Error(`${label} uses unsupported KDBX version ${String(header.versionMajor)} (only KDBX 4 is supported)`);
  }

  const kdfUuidRaw = header.kdfParameters?.get('$UUID');
  let kdfUuid = null;
  if (kdfUuidRaw) {
    try {
      kdfUuid = new kdbxweb.KdbxUuid(kdfUuidRaw).id;
    } catch {
      kdfUuid = null;
    }
  }
  if (kdfUuid !== kdbxweb.Consts.KdfId.Argon2d && kdfUuid !== kdbxweb.Consts.KdfId.Argon2id) {
    throw new Error(`${label} uses unsupported KDF algorithm (only KDBX 4 Argon2d/Argon2id is supported)`);
  }

  const throwKdfOverLimit = (msg) => {
    const err = new Error(msg);
    err.kdfOverLimit = true;
    throw err;
  };

  const memBytes = readKdfUint64(header.kdfParameters.get('M'));
  if (
    memBytes === null ||
    memBytes < BigInt(MIN_ARGON2_MEMORY_KIB) * 1024n ||
    memBytes > BigInt(effectiveLimits.maxMemoryKib) * 1024n ||
    memBytes % 1024n !== 0n
  ) {
    throwKdfOverLimit(`${label} has KDBX Argon2 memory out of safe bounds (limit ${effectiveLimits.maxMemoryKib} KiB)`);
  }
  const memoryKib = Number(memBytes / 1024n);

  const iterBig = readKdfUint64(header.kdfParameters.get('I'));
  if (iterBig === null || iterBig < 1n || iterBig > BigInt(effectiveLimits.maxIterations)) {
    throwKdfOverLimit(`${label} has KDBX Argon2 iterations out of safe bounds (limit ${effectiveLimits.maxIterations})`);
  }
  const iterations = Number(iterBig);

  const parallelism = header.kdfParameters.get('P');
  if (!Number.isInteger(parallelism) || parallelism < 1 || parallelism > effectiveLimits.maxParallelism) {
    throwKdfOverLimit(
      `${label} has KDBX Argon2 parallelism out of safe bounds (limit ${effectiveLimits.maxParallelism})`,
    );
  }

  if (!Number.isSafeInteger(memoryKib * iterations) || memoryKib * iterations > effectiveLimits.maxCostProduct) {
    throwKdfOverLimit(
      `${label} exceeds safe KDBX Argon2 cost product (limit ${effectiveLimits.maxCostProduct})`,
    );
  }

  const salt = header.kdfParameters.get('S');
  const saltLen = salt?.byteLength ?? salt?.length ?? 0;
  if (saltLen < 8 || saltLen > 128) {
    throw new Error(`${label} has invalid KDBX Argon2 salt length`);
  }

  const version = header.kdfParameters.get('V');
  if (version !== undefined && version !== 0x10 && version !== 0x13) {
    throw new Error(`${label} has unsupported KDBX Argon2 version ${String(version)}`);
  }

  return {
    versionMajor: header.versionMajor,
    kdfUuid,
    memoryKib,
    iterations,
    parallelism,
  };
}

function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function md5Hex(buf) {
  return createHash('md5').update(buf).digest('hex');
}

function validateCreateKdf(kdf) {
  if (typeof kdf === 'string') {
    if (kdf !== 'argon2id' && kdf !== 'argon2d') {
      throw new Error(`invalid KDBX KDF algorithm: ${String(kdf)}`);
    }
    return { ...DEFAULT_CREATE_KDF, algorithm: kdf };
  }
  const algorithm = kdf?.algorithm ?? DEFAULT_CREATE_KDF.algorithm;
  if (algorithm !== 'argon2id' && algorithm !== 'argon2d') {
    throw new Error(`invalid KDBX KDF algorithm: ${String(algorithm)}`);
  }
  const memory = kdf?.memory ?? DEFAULT_CREATE_KDF.memory;
  const passes = kdf?.passes ?? kdf?.iterations ?? DEFAULT_CREATE_KDF.passes;
  const parallelism = kdf?.parallelism ?? DEFAULT_CREATE_KDF.parallelism;
  if (!Number.isInteger(memory) || memory < 8192 || memory > MAX_ARGON2_MEMORY_KIB) {
    throw new Error(`invalid KDBX Argon2 memory: ${String(memory)}`);
  }
  if (!Number.isInteger(passes) || passes < 1 || passes > MAX_ARGON2_ITERATIONS) {
    throw new Error(`invalid KDBX Argon2 passes: ${String(passes)}`);
  }
  if (!Number.isInteger(parallelism) || parallelism < 1 || parallelism > MAX_ARGON2_PARALLELISM) {
    throw new Error(`invalid KDBX Argon2 parallelism: ${String(parallelism)}`);
  }
  if (!Number.isSafeInteger(memory * passes) || memory * passes > MAX_ARGON2_COST_PRODUCT) {
    throw new Error(`invalid KDBX Argon2 cost product: ${String(memory * passes)}`);
  }
  return { algorithm, memory, passes, parallelism };
}

function normalizeCipher(rawCipher) {
  if (rawCipher === undefined || rawCipher === null || rawCipher === 'aes-256' || rawCipher === 'aes256') {
    return 'aes-256';
  }
  if (rawCipher === 'chacha20') {
    return 'chacha20';
  }
  throw new Error(`invalid KDBX cipher: ${String(rawCipher)} (expected "aes-256" or "chacha20")`);
}

function validateGroupPath(rawGroup) {
  if (rawGroup === undefined || rawGroup === null) return null;
  if (typeof rawGroup !== 'string' || !rawGroup.length || rawGroup.length > 128) {
    throw new Error('groupPath must be a non-empty string up to 128 characters');
  }
  if (rawGroup.includes('\0') || rawGroup.includes('\r') || rawGroup.includes('\n')) {
    throw new Error('groupPath contains forbidden control characters');
  }
  const segments = rawGroup.split('/');
  for (const seg of segments) {
    if (!seg || !seg.trim() || seg === '.' || seg === '..') {
      throw new Error(`invalid groupPath segment in "${rawGroup}"`);
    }
  }
  return rawGroup;
}

function plainFieldText(val) {
  if (val === undefined || val === null) return '';
  if (val instanceof kdbxweb.ProtectedValue) return val.getText();
  return String(val);
}

function isExcludedGroup(group, meta) {
  if (!group?.uuid) return false;
  if (meta?.recycleBinUuid && group.uuid.equals(meta.recycleBinUuid)) return true;
  if (meta?.entryTemplatesGroup && group.uuid.equals(meta.entryTemplatesGroup)) return true;
  return false;
}

function zeroAnyBuffer(val) {
  if (!val) return;
  if (ArrayBuffer.isView(val)) {
    new Uint8Array(val.buffer, val.byteOffset, val.byteLength).fill(0);
    return;
  }
  if (val instanceof ArrayBuffer) {
    new Uint8Array(val).fill(0);
  }
}

export function scrubProtectedValue(pv) {
  if (!pv || typeof pv !== 'object') return;
  zeroAnyBuffer(pv.value);
  zeroAnyBuffer(pv.salt);
}

function protectedValueFromBuffer(buf) {
  const copy = new Uint8Array(buf);
  try {
    return kdbxweb.ProtectedValue.fromBinary(copy);
  } finally {
    copy.fill(0);
  }
}

function scrubBinaryEntry(bin) {
  if (!bin) return;
  if (bin instanceof kdbxweb.ProtectedValue) {
    scrubProtectedValue(bin);
    return;
  }
  if (typeof bin === 'object' && bin.value !== undefined) {
    if (bin.value instanceof kdbxweb.ProtectedValue) {
      scrubProtectedValue(bin.value);
    } else {
      zeroAnyBuffer(bin.value);
    }
    return;
  }
  zeroAnyBuffer(bin);
}

export function scrubEntryProtectedValues(entry, { scrubBinaries = true } = {}) {
  if (!entry) return;
  if (entry.fields instanceof Map) {
    for (const v of entry.fields.values()) {
      if (v instanceof kdbxweb.ProtectedValue) scrubProtectedValue(v);
    }
  }
  if (scrubBinaries && entry.binaries instanceof Map) {
    for (const b of entry.binaries.values()) {
      scrubBinaryEntry(b);
    }
  }
  if (Array.isArray(entry.history)) {
    for (const hist of entry.history) {
      scrubEntryProtectedValues(hist, { scrubBinaries });
    }
  }
}

function toKdbxSecond(dt) {
  return dt && typeof dt.getTime === 'function' ? Math.floor(dt.getTime() / 1000) : 0;
}

function protectedValuesEqual(a, b) {
  if (a === b) return true;
  if (!(a instanceof kdbxweb.ProtectedValue) || !(b instanceof kdbxweb.ProtectedValue)) return false;
  const binA = a.getBinary();
  const binB = b.getBinary();
  try {
    return Buffer.from(binA).equals(Buffer.from(binB));
  } finally {
    binA.fill(0);
    binB.fill(0);
  }
}

function entryFieldsEqual(fieldsA, fieldsB) {
  const sizeA = fieldsA instanceof Map ? fieldsA.size : 0;
  const sizeB = fieldsB instanceof Map ? fieldsB.size : 0;
  if (sizeA !== sizeB) return false;
  if (!fieldsA || !fieldsB) return true;
  for (const [key, valA] of fieldsA.entries()) {
    if (!fieldsB.has(key)) return false;
    const valB = fieldsB.get(key);
    if (valA instanceof kdbxweb.ProtectedValue || valB instanceof kdbxweb.ProtectedValue) {
      if (valA instanceof kdbxweb.ProtectedValue && valB instanceof kdbxweb.ProtectedValue) {
        if (!protectedValuesEqual(valA, valB)) return false;
      } else {
        return false;
      }
    } else if (String(valA ?? '') !== String(valB ?? '')) {
      return false;
    }
  }
  return true;
}

function isEditStateNonEmpty(editState) {
  if (!editState || typeof editState !== 'object') return false;
  if (editState.entries && Object.keys(editState.entries).length > 0) return true;
  if (editState.meta && Object.keys(editState.meta).length > 0) return true;
  return false;
}

function reviveEditStateDates(editState) {
  if (!editState || typeof editState !== 'object' || Array.isArray(editState)) return null;
  const out = Object.create(null);
  out.entries = Object.create(null);
  if (editState.entries && typeof editState.entries === 'object' && !Array.isArray(editState.entries)) {
    for (const [uuid, val] of Object.entries(editState.entries)) {
      if (uuid === '__proto__' || uuid === 'constructor' || uuid === 'prototype') continue;
      if (!val || typeof val !== 'object') continue;
      out.entries[uuid] = {
        added: Array.isArray(val.added) ? val.added.filter((n) => typeof n === 'number' && Number.isFinite(n)) : [],
        deleted: Array.isArray(val.deleted) ? val.deleted.filter((n) => typeof n === 'number' && Number.isFinite(n)) : [],
      };
    }
  }
  if (editState.meta && typeof editState.meta === 'object' && !Array.isArray(editState.meta)) {
    const metaOut = Object.create(null);
    for (const [k, v] of Object.entries(editState.meta)) {
      if (!ALLOWED_EDITSTATE_META_KEYS.has(k)) continue;
      if (typeof v === 'string') {
        const dt = new Date(v);
        if (!Number.isNaN(dt.getTime())) {
          metaOut[k] = dt;
        }
      } else if (v instanceof Date && !Number.isNaN(v.getTime())) {
        metaOut[k] = v;
      } else if (typeof v === 'boolean') {
        metaOut[k] = v;
      }
    }
    if (Object.keys(metaOut).length > 0) {
      out.meta = metaOut;
    }
  }
  return out;
}

export class KdbxVault {
  #path;
  #bootstrapPath;
  #editStatePath;
  #kdbxKeyfilePath;
  #groupPath;
  #kdf;
  #cipher;
  #forbidGit;
  #workspaceDirs;
  #allowedOwnerUids;
  #unlocked = false;
  #db = null;
  #credentials = null;
  #vaultId = null;
  #lastDiskSha256 = null;
  #lastDiskMd5 = null;
  #dirtySinceSync = false;
  #lockGeneration = 0;
  #opQueue = Promise.resolve();
  #argon2Limits;
  #remoteCostMultiplier;
  #onWarning;
  #sidecarWarned = false;
  #kdfDowngradeWarned = false;
  #localKdfCost = null;
  #readOnly = false;

  constructor(vaultPath, opts = {}) {
    assertAbsoluteSafePath(vaultPath, 'vaultPath');
    this.#path = vaultPath;
    this.#bootstrapPath = `${vaultPath}.bootstrap`;
    this.#editStatePath = `${vaultPath}.editstate.json`;
    this.#forbidGit = opts.forbidGit !== false;
    this.#workspaceDirs = opts.workspaceDirs ?? [];
    this.#allowedOwnerUids = opts.allowedOwnerUids;
    this.#argon2Limits = normalizeArgon2Limits(opts.argon2Limits);
    const mult = opts.remoteCostMultiplier === undefined ? 4 : Number(opts.remoteCostMultiplier);
    if (!Number.isInteger(mult) || mult < 1 || mult > 8) {
      throw new Error(`remoteCostMultiplier must be an integer between 1 and 8 (got ${String(opts.remoteCostMultiplier)})`);
    }
    this.#remoteCostMultiplier = mult;
    this.#onWarning = typeof opts.onWarning === 'function' ? opts.onWarning : null;
    if (this.#forbidGit) {
      assertNotInGitOrWorkspace(this.#path, this.#workspaceDirs);
    }

    if (opts.kdbxKeyfilePath !== undefined && opts.kdbxKeyfilePath !== null) {
      assertAbsoluteSafePath(opts.kdbxKeyfilePath, 'kdbxKeyfilePath');
      if (this.#forbidGit) {
        assertNotInGitOrWorkspace(opts.kdbxKeyfilePath, this.#workspaceDirs);
      }
      this.#kdbxKeyfilePath = opts.kdbxKeyfilePath;
    } else {
      this.#kdbxKeyfilePath = null;
    }

    this.#groupPath = validateGroupPath(opts.groupPath);
    this.#kdf = validateCreateKdf(opts.kdf);
    this.#cipher = normalizeCipher(opts.cipher);
    if (opts.readOnly !== undefined && typeof opts.readOnly !== 'boolean') {
      throw new Error('readOnly must be boolean');
    }
    this.#readOnly = opts.readOnly === true;
  }

  get readOnly() {
    return this.#readOnly;
  }

  #assertWritable(op) {
    if (this.#readOnly) {
      const err = new Error(`vault is read-only (policy vault.read_only); ${op} refused`);
      err.readOnly = true;
      err.status = 403;
      throw err;
    }
  }

  getRemoteHeaderLimits() {
    if (!this.#localKdfCost) {
      return { ...this.#argon2Limits };
    }
    const mult = this.#remoteCostMultiplier;
    const cfg = this.#argon2Limits;
    const floorMem = Math.min(cfg.maxMemoryKib, Math.max(this.#localKdfCost.memoryKib, MIN_REMOTE_FLOOR_MEMORY_KIB));
    const floorCost = Math.min(cfg.maxCostProduct, Math.max(this.#localKdfCost.costProduct, MIN_REMOTE_FLOOR_MEMORY_KIB));
    return {
      maxMemoryKib: Math.min(cfg.maxMemoryKib, Math.max(MIN_ARGON2_MEMORY_KIB, floorMem * mult)),
      maxIterations: Math.min(cfg.maxIterations, Math.max(4, this.#localKdfCost.iterations * mult)),
      maxParallelism: Math.min(cfg.maxParallelism, Math.max(2, this.#localKdfCost.parallelism * mult)),
      maxCostProduct: Math.min(cfg.maxCostProduct, Math.max(MIN_ARGON2_MEMORY_KIB, floorCost * mult)),
    };
  }

  #setLocalKdfCost(headerInfo) {
    if (!headerInfo) return;
    this.#localKdfCost = {
      kdfUuid: headerInfo.kdfUuid ?? null,
      memoryKib: headerInfo.memoryKib,
      iterations: headerInfo.iterations,
      parallelism: headerInfo.parallelism,
      costProduct: headerInfo.memoryKib * headerInfo.iterations,
    };
  }

  #isKdfWeakerThanLocal(remoteHeaderInfo) {
    if (!this.#localKdfCost || !remoteHeaderInfo) return false;
    const remoteCost = remoteHeaderInfo.memoryKib * remoteHeaderInfo.iterations;
    const algoDowngrade =
      this.#localKdfCost.kdfUuid === kdbxweb.Consts.KdfId.Argon2id &&
      remoteHeaderInfo.kdfUuid === kdbxweb.Consts.KdfId.Argon2d;
    return (
      algoDowngrade ||
      remoteHeaderInfo.memoryKib < this.#localKdfCost.memoryKib ||
      remoteCost < this.#localKdfCost.costProduct ||
      remoteHeaderInfo.parallelism < this.#localKdfCost.parallelism ||
      remoteHeaderInfo.memoryKib < MIN_REMOTE_FLOOR_MEMORY_KIB
    );
  }

  #emitKdfDowngradeWarning() {
    if (this.#kdfDowngradeWarned) return;
    this.#kdfDowngradeWarned = true;
    try {
      this.#onWarning?.({
        type: 'kdbx-kdf-downgrade-refused',
        text: 'Refused weaker remote KDBX KDF parameters; keeping stronger local KDF settings.',
      });
    } catch {
      // Best-effort warning callback.
    }
  }

  get path() {
    return this.#path;
  }

  get bootstrapPath() {
    return this.#bootstrapPath;
  }

  hasBootstrapPending() {
    return !existsSync(this.#path) && existsSync(this.#bootstrapPath);
  }

  get kdbxKeyfilePath() {
    return this.#kdbxKeyfilePath;
  }

  get groupPath() {
    return this.#groupPath;
  }

  isUnlocked() {
    return this.#unlocked && this.#db !== null && this.#credentials !== null;
  }

  exists() {
    return existsSync(this.#path);
  }

  hasLocalEdits() {
    if (!this.isUnlocked()) return false;
    if (this.#dirtySinceSync) return true;
    const state = this.#db.getLocalEditState();
    return isEditStateNonEmpty(state);
  }

  status() {
    const entryCount = this.isUnlocked() ? this.#walkActiveEntries(this.#db).length : null;
    return {
      backend: 'kdbx',
      path: this.#path,
      unlocked: this.isUnlocked(),
      entryCount,
      ...(this.#vaultId ? { vaultId: this.#vaultId } : {}),
      ...(this.hasBootstrapPending() ? { bootstrapPending: true } : {}),
      ...(this.#kdbxKeyfilePath ? { hasKeyfile: true } : {}),
      ...(this.#groupPath ? { group: this.#groupPath } : {}),
    };
  }

  #enqueue(fn) {
    const run = this.#opQueue.then(fn, fn);
    this.#opQueue = run.catch(() => {});
    return run;
  }

  #assertUnlocked(expectedGen = null) {
    if (!this.#unlocked || !this.#db || !this.#credentials) {
      throw new Error('vault is locked');
    }
    if (expectedGen !== null && expectedGen !== this.#lockGeneration) {
      throw new Error('vault was locked during operation');
    }
  }

  async #buildCredentials(passphraseInput) {
    const passBuf = toSecretBuffer(passphraseInput, 'passphrase');
    if (passBuf.length === 0) {
      zeroBuffer(passBuf);
      const err = new Error('passphrase must not be empty');
      err.invalidPassphrase = true;
      throw err;
    }

    let keyfileBytes = null;
    let keyfileAb = null;
    let protectedPw = null;
    try {
      protectedPw = protectedValueFromBuffer(passBuf);
      if (this.#kdbxKeyfilePath) {
        const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
        const { bytes } = readFileSafe(this.#kdbxKeyfilePath, {
          maxBytes: MAX_KEYFILE_BYTES,
          allowedOwnerUids: this.#allowedOwnerUids ?? defaultUids,
          requireSingleLink: true,
          rejectGroupAccess: true,
          rejectWorldAccess: true,
        });
        keyfileBytes = bytes;
        keyfileAb = toArrayBuffer(bytes);
      }
      const creds = new kdbxweb.KdbxCredentials(protectedPw, keyfileAb ?? undefined);
      await creds.ready;
      return creds;
    } finally {
      scrubProtectedValue(protectedPw);
      zeroBuffer(passBuf);
      zeroBuffer(keyfileBytes);
      zeroAnyBuffer(keyfileAb);
    }
  }

  async #loadKdbxFromBytes(
    bytes,
    creds,
    label = 'KDBX file',
    limits = this.#argon2Limits,
    { skipHeaderCheck = false } = {},
  ) {
    if (!skipHeaderCheck) {
      assertKdbxHeaderSafe(bytes, label, limits);
    }
    try {
      return await kdbxweb.Kdbx.load(toArrayBuffer(bytes), creds);
    } catch (err) {
      const msg = String(err?.message || '');
      const isInvalidKey =
        err?.code === kdbxweb.Consts.ErrorCodes.InvalidKey ||
        /InvalidKey/i.test(msg);
      if (isInvalidKey) {
        const out = new Error(
          this.#kdbxKeyfilePath
            ? 'invalid KDBX master passphrase or keyfile'
            : 'invalid KDBX master passphrase',
        );
        out.invalidPassphrase = true;
        out.code = err?.code;
        throw out;
      }
      throw err;
    }
  }

  #readVaultBytesFrom(filePath, label = 'KDBX file', limits = this.#argon2Limits) {
    const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
    const { bytes, stat } = readFileSafe(filePath, {
      maxBytes: MAX_VAULT_BYTES,
      allowedOwnerUids: this.#allowedOwnerUids ?? defaultUids,
      requireSingleLink: true,
      rejectGroupAccess: true,
      rejectWorldAccess: true,
    });
    const headerInfo = assertKdbxHeaderSafe(bytes, label, limits);
    return { bytes, stat, headerInfo };
  }

  #readDiskVaultBytes() {
    return this.#readVaultBytesFrom(this.#path).bytes;
  }

  #emitSidecarWarning(type, text) {
    if (this.#sidecarWarned) return;
    this.#sidecarWarned = true;
    try {
      this.#onWarning?.({ type, text });
    } catch {
      // Best-effort warning callback must not break storage operations.
    }
  }

  #loadSidecarEditState(db, expectedVaultSha256 = null) {
    try {
      lstatSync(this.#editStatePath);
    } catch (err) {
      if (err?.code === 'ENOENT') return { dirty: false };
      throw err;
    }
    const defaultUids = typeof process.getuid === 'function' ? [process.getuid()] : undefined;
    const { bytes } = readFileSafe(this.#editStatePath, {
      maxBytes: MAX_EDITSTATE_BYTES,
      allowedOwnerUids: this.#allowedOwnerUids ?? defaultUids,
      requireSingleLink: true,
      rejectGroupAccess: true,
      rejectWorldAccess: true,
    });
    let parsed;
    try {
      parsed = JSON.parse(bytes.toString('utf8'));
    } catch {
      return { dirty: true, corruptedSidecar: true };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { dirty: true, corruptedSidecar: true };
    }
    if (
      expectedVaultSha256 &&
      (typeof parsed.vaultSha256 !== 'string' || parsed.vaultSha256 !== expectedVaultSha256)
    ) {
      this.#emitSidecarWarning(
        'kdbx-sidecar-mismatch',
        'KDBX edit-state sidecar vaultSha256 was missing or did not match vault file on disk; discarding stale edit state and forcing conservative merge on next sync.',
      );
      return { dirty: true, shaMismatch: true };
    }
    if (parsed.editState) {
      const revived = reviveEditStateDates(parsed.editState);
      if (revived) {
        db.setLocalEditState(revived);
      }
    }
    return { dirty: Boolean(parsed.dirty) };
  }

  async #persistSidecarEditState(db, dirty, { bestEffort = false } = {}) {
    if (this.#readOnly) return false;
    if (!this.#lastDiskSha256) {
      if (bestEffort) return false;
      throw new Error('cannot persist KDBX edit-state sidecar without vault disk sha256');
    }
    try {
      const editState = db.getLocalEditState();
      const payload = {
        version: 1,
        vaultSha256: this.#lastDiskSha256,
        dirty: Boolean(dirty),
        editState,
      };
      await writeFileAtomicSafeAsync(this.#editStatePath, Buffer.from(JSON.stringify(payload) + '\n', 'utf8'), {
        mode: 0o600,
        forbidGit: this.#forbidGit,
        workspaceDirs: this.#workspaceDirs,
      });
      this.#sidecarWarned = false;
      return true;
    } catch (err) {
      if (bestEffort) {
        this.#emitSidecarWarning(
          'kdbx-sidecar-warning',
          `Failed to persist KDBX edit-state sidecar (${err?.message || 'write failed'}); next sync will run a conservative merge.`,
        );
        return false;
      }
      throw err;
    }
  }

  #resolveSearchRootGroup(db) {
    const root = db?.getDefaultGroup?.();
    if (!root) return null;
    if (!this.#groupPath) return root;
    const segments = this.#groupPath.split('/');
    let cur = root;
    for (const seg of segments) {
      const next = (cur.groups ?? []).find((g) => !isExcludedGroup(g, db.meta) && g.name === seg);
      if (!next) return null;
      cur = next;
    }
    return cur;
  }

  #ensureTargetGroup(db) {
    const root = db.getDefaultGroup();
    if (!this.#groupPath) return { group: root, createdGroups: [] };
    const segments = this.#groupPath.split('/');
    let cur = root;
    const createdGroups = [];
    for (const seg of segments) {
      let next = (cur.groups ?? []).find((g) => !isExcludedGroup(g, db.meta) && g.name === seg);
      if (!next) {
        next = db.createGroup(cur, seg);
        createdGroups.push({ parent: cur, group: next });
      }
      cur = next;
    }
    return { group: cur, createdGroups };
  }

  #walkActiveEntries(db) {
    const startGroup = this.#resolveSearchRootGroup(db);
    if (!startGroup || isExcludedGroup(startGroup, db.meta)) return [];
    const results = [];
    const visit = (group, pathParts) => {
      if (!group || isExcludedGroup(group, db.meta)) return;
      for (const entry of group.entries ?? []) {
        results.push({ entry, group, groupPath: pathParts.join('/') });
      }
      for (const sub of group.groups ?? []) {
        if (!isExcludedGroup(sub, db.meta)) {
          visit(sub, [...pathParts, sub.name || '']);
        }
      }
    };
    const baseParts = this.#groupPath ? this.#groupPath.split('/') : [];
    visit(startGroup, baseParts);
    return results;
  }

  #findActiveEntriesByTitle(db, title) {
    const matches = [];
    for (const item of this.#walkActiveEntries(db)) {
      const t = plainFieldText(item.entry.fields.get('Title'));
      if (t === title) {
        matches.push(item);
      }
    }
    return matches;
  }

  #findActiveEntriesByTitleNfc(db, title) {
    const want = title.normalize('NFC');
    const matches = [];
    for (const item of this.#walkActiveEntries(db)) {
      const t = plainFieldText(item.entry.fields.get('Title'));
      if (typeof t === 'string' && t.normalize('NFC') === want) matches.push(item);
    }
    return matches;
  }

  async create(passphraseInput) {
    this.#assertWritable('create');
    return this.#enqueue(async () => {
      const creds = await this.#buildCredentials(passphraseInput);
      const genAtStart = this.#lockGeneration;
      const db = kdbxweb.Kdbx.create(creds, 'Angelia Secrets');
      db.setVersion(4);
      db.setKdf(
        this.#kdf.algorithm === 'argon2d' ? kdbxweb.Consts.KdfId.Argon2d : kdbxweb.Consts.KdfId.Argon2id,
      );
      const { ValueType } = kdbxweb.VarDictionary;
      db.header.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(this.#kdf.memory * 1024));
      db.header.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(this.#kdf.passes));
      db.header.kdfParameters.set('P', ValueType.UInt32, this.#kdf.parallelism);
      db.header.dataCipherUuid = new kdbxweb.KdbxUuid(
        this.#cipher === 'chacha20' ? kdbxweb.Consts.CipherId.ChaCha20 : kdbxweb.Consts.CipherId.Aes,
      );

      if (genAtStart !== this.#lockGeneration) {
        this.#scrubCredentials(creds);
        throw new Error('vault was locked during create');
      }

      const prevDb = this.#db;
      const prevCreds = this.#credentials;
      const prevUnlocked = this.#unlocked;
      const prevVaultId = this.#vaultId;
      const prevSha = this.#lastDiskSha256;
      const prevMd5 = this.#lastDiskMd5;
      const prevDirty = this.#dirtySinceSync;
      const prevLocalCost = this.#localKdfCost;

      this.#db = db;
      this.#credentials = creds;
      this.#unlocked = true;
      this.#vaultId = db.getDefaultGroup().uuid.id;
      this.#lastDiskSha256 = null;
      this.#lastDiskMd5 = null;
      this.#dirtySinceSync = false;
      this.#localKdfCost = {
        kdfUuid:
          this.#kdf.algorithm === 'argon2d'
            ? kdbxweb.Consts.KdfId.Argon2d
            : kdbxweb.Consts.KdfId.Argon2id,
        memoryKib: this.#kdf.memory,
        iterations: this.#kdf.passes,
        parallelism: this.#kdf.parallelism,
        costProduct: this.#kdf.memory * this.#kdf.passes,
      };

      try {
        await this.#saveUnlocked({ mergeDisk: false, markDirty: false, expectedGen: genAtStart, exclusive: true });
      } catch (err) {
        this.#scrubVaultObjects(db, creds);
        this.#db = prevDb;
        this.#credentials = prevCreds;
        this.#unlocked = prevUnlocked;
        this.#vaultId = prevVaultId;
        this.#lastDiskSha256 = prevSha;
        this.#lastDiskMd5 = prevMd5;
        this.#dirtySinceSync = prevDirty;
        this.#localKdfCost = prevLocalCost;
        throw vaultIsThere(err, this.#path);
      }
      this.#scrubVaultObjects(prevDb, prevCreds);
    });
  }

  async open(passphraseInput) {
    return this.#enqueue(async () => {
      const creds = await this.#buildCredentials(passphraseInput);
      const genAtStart = this.#lockGeneration;
      let db = null;
      let fromBootstrap = false;
      let readingOrLoadingBootstrap = false;
      try {
        let bytes;
        let headerInfo;
        let bootstrapStat = null;
        // Read-only: no lock file next to a vault another app owns (Strongbox), and no
        // bootstrap promotion (a rename). The read is a single open + fstat-checked read.
        const lock = this.#readOnly ? { release() {} } : await acquireFileLock(`${this.#path}.lock`);
        try {
          if (this.#readOnly) {
            // acquireFileLock checked the parent folder; do the same check without the lock file.
            verifyParentDirSafe(dirname(this.#path), { rejectGroupOrWorldWritable: true });
          }
          fromBootstrap = !this.#readOnly && !existsSync(this.#path) && existsSync(this.#bootstrapPath);
          readingOrLoadingBootstrap = fromBootstrap;
          const sourcePath = fromBootstrap ? this.#bootstrapPath : this.#path;
          let readRes = this.#readVaultBytesFrom(
            sourcePath,
            fromBootstrap ? 'quarantined bootstrap KDBX file' : 'KDBX file',
          );
          if (this.#readOnly) {
            // No lock against the vault app: a save during the read gives torn bytes. Retry once
            // when the file changed, then refuse (not counted as a wrong passphrase).
            const changed = (st) => {
              const now = lstatSync(sourcePath);
              return now.size !== st.size || now.mtimeMs !== st.mtimeMs || now.ino !== st.ino;
            };
            if (changed(readRes.stat)) {
              readRes = this.#readVaultBytesFrom(sourcePath, 'KDBX file');
              if (changed(readRes.stat)) {
                const err = new Error('vault file changed during read; try the unlock again');
                err.status = 409;
                err.vaultChanging = true;
                throw err;
              }
            }
          }
          bytes = readRes.bytes;
          headerInfo = readRes.headerInfo;
          bootstrapStat = fromBootstrap ? readRes.stat : null;
        } finally {
          lock.release();
        }

        db = await this.#loadKdbxFromBytes(
          bytes,
          creds,
          fromBootstrap ? 'quarantined bootstrap KDBX file' : 'KDBX file',
          this.#argon2Limits,
          { skipHeaderCheck: true },
        );
        readingOrLoadingBootstrap = false;

        if (genAtStart !== this.#lockGeneration) {
          throw new Error('vault was locked during open');
        }

        const rootGroup = db.getDefaultGroup();
        if (!rootGroup) {
          throw new Error('corrupted KDBX database: missing default root group');
        }

        const diskSha = sha256Hex(bytes);
        let dirty = false;
        if (fromBootstrap) {
          this.#assertWritable('bootstrap promotion');
          const promoteLock = await acquireFileLock(`${this.#path}.lock`);
          try {
            if (genAtStart !== this.#lockGeneration) {
              throw new Error('vault was locked during open');
            }
            if (existsSync(this.#path)) {
              throw new Error('cannot promote bootstrapped KDBX vault: live vault appeared concurrently');
            }
            const curBoot = lstatSync(this.#bootstrapPath);
            if (
              curBoot.isSymbolicLink() ||
              !bootstrapStat ||
              curBoot.dev !== bootstrapStat.dev ||
              curBoot.ino !== bootstrapStat.ino
            ) {
              throw new Error('quarantined bootstrap KDBX file changed before promotion');
            }
            renameSync(this.#bootstrapPath, this.#path);
            try {
              unlinkSync(this.#editStatePath);
            } catch (unlinkErr) {
              if (unlinkErr?.code !== 'ENOENT') {
                // Best-effort cleanup of stale sidecar on fresh bootstrap promotion.
              }
            }
          } finally {
            promoteLock.release();
          }
          db.removeLocalEditState();
        } else if (!this.#readOnly) {
          const sidecar = this.#loadSidecarEditState(db, diskSha);
          dirty = sidecar.dirty;
        }

        this.#scrubVaultObjects(this.#db, this.#credentials);
        this.#db = db;
        this.#credentials = creds;
        this.#unlocked = true;
        this.#vaultId = rootGroup.uuid.id;
        this.#lastDiskSha256 = diskSha;
        this.#lastDiskMd5 = md5Hex(bytes);
        this.#dirtySinceSync = dirty || isEditStateNonEmpty(db.getLocalEditState());
        this.#setLocalKdfCost(headerInfo);
        this.#sidecarWarned = false;
        this.#kdfDowngradeWarned = false;
        return { promotedBootstrap: fromBootstrap };
      } catch (err) {
        if (fromBootstrap && (err?.invalidPassphrase === true || readingOrLoadingBootstrap)) {
          err.unverifiedBootstrap = true;
        }
        this.#scrubVaultObjects(db, creds);
        throw err;
      }
    });
  }

  #scrubCredentials(creds) {
    if (!creds) return;
    scrubProtectedValue(creds.passwordHash);
    scrubProtectedValue(creds.keyFileHash);
    creds.passwordHash = undefined;
    creds.keyFileHash = undefined;
  }

  #scrubVaultObjects(db, creds, { preserveSharedBinaries = false } = {}) {
    if (db) {
      const root = db.getDefaultGroup?.();
      if (root) {
        for (const entry of root.allEntries()) {
          scrubEntryProtectedValues(entry, { scrubBinaries: !preserveSharedBinaries });
        }
      }
      if (!preserveSharedBinaries) {
        if (typeof db.binaries?.getAll === 'function') {
          for (const item of db.binaries.getAll()) {
            scrubBinaryEntry(item?.value ?? item);
          }
        }
        zeroAnyBuffer(db.header?.protectedStreamKey);
        zeroAnyBuffer(db.header?.masterSeed);
      }
    }
    this.#scrubCredentials(creds);
  }

  lock() {
    this.#lockGeneration += 1;
    this.#scrubVaultObjects(this.#db, this.#credentials);
    this.#db = null;
    this.#credentials = null;
    this.#vaultId = null;
    this.#unlocked = false;
    this.#lastDiskSha256 = null;
    this.#lastDiskMd5 = null;
    this.#dirtySinceSync = false;
    this.#localKdfCost = null;
    this.#sidecarWarned = false;
    this.#kdfDowngradeWarned = false;
  }

  list() {
    this.#assertUnlocked();
    const out = [];
    for (const { entry } of this.#walkActiveEntries(this.#db)) {
      const name = plainFieldText(entry.fields.get('Title'));
      if (!name) continue;
      const createdAt = entry.times?.creationTime ? entry.times.creationTime.toISOString() : new Date(0).toISOString();
      const updatedAt = entry.times?.lastModTime ? entry.times.lastModTime.toISOString() : createdAt;
      out.push({
        name,
        createdAt,
        updatedAt,
      });
    }
    return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  has(name) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    return this.#findActiveEntriesByTitle(this.#db, name).length > 0;
  }

  getEntryInfo(name) {
    this.#assertUnlocked();
    assertValidSecretName(name);
    const matches = this.#findActiveEntriesByTitle(this.#db, name);
    if (matches.length === 0) throw new Error(`secret not found: ${name}`);
    if (matches.length > 1) {
      throw new Error(`ambiguous KDBX vault entry: ${matches.length} active entries share title "${name}"`);
    }
    const { entry, groupPath } = matches[0];
    const fieldNames = [];
    for (const k of entry.fields.keys()) {
      fieldNames.push(k);
    }
    const userNameRaw = entry.fields.get('UserName');
    const urlRaw = entry.fields.get('URL');
    const notesRaw = entry.fields.get('Notes');
    const notesProtected = notesRaw instanceof kdbxweb.ProtectedValue;
    return {
      name,
      uuid: entry.uuid.id,
      groupPath,
      createdAt: entry.times?.creationTime ? entry.times.creationTime.toISOString() : null,
      updatedAt: entry.times?.lastModTime ? entry.times.lastModTime.toISOString() : null,
      ...(userNameRaw !== undefined ? { userName: plainFieldText(userNameRaw) } : {}),
      ...(urlRaw !== undefined ? { url: plainFieldText(urlRaw) } : {}),
      ...(notesRaw !== undefined && !notesProtected ? { notes: plainFieldText(notesRaw) } : {}),
      ...(notesProtected ? { hasProtectedNotes: true } : {}),
      hasPassword: entry.fields.has('Password'),
      hasOtp: entry.fields.has('otp') || entry.fields.has('TimeOtp-Secret-Base32'),
      fieldNames: fieldNames.filter((f) => !SECRET_PROTECTED_FIELDS.has(f)),
      allFieldNames: fieldNames,
    };
  }

  getSecretFieldBuffer(name, fieldName = 'Password') {
    this.#assertUnlocked();
    assertValidSecretName(name);
    if (typeof fieldName !== 'string' || !fieldName) {
      throw new Error('fieldName must be a non-empty string');
    }
    const matches = this.#findActiveEntriesByTitle(this.#db, name);
    if (matches.length === 0) throw new Error(`secret not found: ${name}`);
    if (matches.length > 1) {
      throw new Error(`ambiguous KDBX vault entry: ${matches.length} active entries share title "${name}"`);
    }
    const val = matches[0].entry.fields.get(fieldName);
    if (val === undefined || val === null) {
      if (fieldName === 'Password') return Buffer.alloc(0);
      throw new Error(`field "${fieldName}" not found on secret "${name}"`);
    }
    if (val instanceof kdbxweb.ProtectedValue) {
      const rawBin = val.getBinary();
      const out = Buffer.from(rawBin);
      rawBin.fill(0);
      return out;
    }
    return Buffer.from(String(val), 'utf8');
  }

  getSecretBuffer(name) {
    return this.getSecretFieldBuffer(name, 'Password');
  }

  /**
   * Entry-parametric actions: look up an entry by its exact title (NFC), which may hold spaces
   * or other printable characters that secret names do not allow, in one walk of the vault, and
   * read every requested field. A missing or empty optional field gives null. Errors never carry
   * a field value; on error no buffer is returned.
   */
  getEntryFieldBuffersByTitle(title, fields) {
    this.#assertUnlocked();
    assertValidEntryTitle(title);
    if (!Array.isArray(fields) || fields.length === 0) throw new Error('fields must be a non-empty list');
    const matches = this.#findActiveEntriesByTitleNfc(this.#db, title);
    const fail = (code, msg) => {
      const err = new Error(msg);
      err.code = code;
      return err;
    };
    if (matches.length === 0) throw fail('ENTRY_NOT_FOUND', 'vault entry not found');
    if (matches.length > 1) throw fail('ENTRY_AMBIGUOUS', `ambiguous vault entry: ${matches.length} active entries share this title`);
    return this.#readEntryFields(matches[0].entry, fields, fail);
  }

  #readEntryFields(entry, fields, fail) {
    if (!Array.isArray(fields) || fields.length === 0) throw new Error('fields must be a non-empty list');
    const out = [];
    let missing = null;
    for (const { fieldName, optional } of fields) {
      if (typeof fieldName !== 'string' || !fieldName) throw new Error('fieldName must be a non-empty string');
      const val = entry.fields.get(fieldName);
      let buf = null;
      if (val instanceof kdbxweb.ProtectedValue) {
        const rawBin = val.getBinary();
        buf = Buffer.from(rawBin);
        rawBin.fill(0);
      } else if (val !== undefined && val !== null) {
        buf = Buffer.from(String(val), 'utf8');
      }
      if (buf && buf.length === 0) buf = null;
      // KeePass apps keep empty standard fields: empty counts as missing.
      if (!buf && !optional && missing === null) missing = fieldName;
      out.push(buf);
    }
    if (missing !== null) {
      for (const b of out) if (b) zeroBuffer(b);
      throw fail('ENTRY_FIELD_MISSING', `field "${missing}" not found on the vault entry`);
    }
    return out;
  }

  /**
   * Metadata of active entries for entry selection: title, user name, URL, AngeliaHosts, group
   * path, tags and uuid. Never a protected value (a protected UserName/URL/AngeliaHosts reads as "").
   * `title` (NFC) narrows to that title; without it every titled entry is returned.
   */
  listEntryCandidates({ title = null } = {}) {
    this.#assertUnlocked();
    const want = typeof title === 'string' ? title.normalize('NFC') : null;
    const plain = (v) => (v === undefined || v === null || v instanceof kdbxweb.ProtectedValue ? '' : String(v));
    const out = [];
    for (const { entry, groupPath } of this.#walkActiveEntries(this.#db)) {
      const t = plainFieldText(entry.fields.get('Title'));
      if (typeof t !== 'string' || !t) continue;
      if (want !== null && t.normalize('NFC') !== want) continue;
      out.push({
        uuid: entry.uuid.id,
        title: t,
        userName: plain(entry.fields.get('UserName')),
        url: plain(entry.fields.get('URL')),
        angeliaHosts: plain(entry.fields.get('AngeliaHosts')),
        groupPath,
        tags: Array.isArray(entry.tags) ? entry.tags.map(String) : [],
      });
    }
    return out;
  }

  /** As getEntryFieldBuffersByTitle, for the one active entry with this uuid. */
  getEntryFieldBuffersByUuid(uuid, fields) {
    this.#assertUnlocked();
    if (typeof uuid !== 'string' || !uuid) throw new Error('uuid is required');
    const fail = (code, msg) => {
      const err = new Error(msg);
      err.code = code;
      return err;
    };
    const match = this.#walkActiveEntries(this.#db).find(({ entry }) => entry.uuid.id === uuid);
    if (!match) throw fail('ENTRY_NOT_FOUND', 'vault entry not found');
    return this.#readEntryFields(match.entry, fields, fail);
  }

  getEntryFieldBufferByTitle(title, fieldName = 'Password', { optional = false } = {}) {
    return this.getEntryFieldBuffersByTitle(title, [{ fieldName, optional }])[0];
  }

  async set(name, valueInput, meta = {}) {
    this.#assertWritable('set');
    assertValidSecretName(name);
    const nextVal = toSecretBuffer(valueInput, 'secret value');
    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      try {
        this.#assertUnlocked(gen);
        const matches = this.#findActiveEntriesByTitle(this.#db, name);
        if (matches.length > 1) {
          throw new Error(`ambiguous KDBX vault entry: ${matches.length} active entries share title "${name}"`);
        }

        const existing = matches[0]?.entry ?? null;
        let rollback = null;
        let pendingProtectedPw = null;
        let pendingProtectedOtp = null;
        let replacedProtectedPw = null;
        let replacedProtectedOtp = null;
        if (existing) {
          const prevFields = new Map(existing.fields.entries());
          const prevPwVal = prevFields.get('Password');
          if (prevPwVal instanceof kdbxweb.ProtectedValue) {
            replacedProtectedPw = prevPwVal;
          }
          const prevTimes = existing.times.clone();
          const prevHistoryLen = existing.history.length;
          const prevEditState = existing._editState ? structuredClone(existing._editState) : undefined;
          const prevDirty = this.#dirtySinceSync;
          const prevMetaEdit = this.#db.meta._editState ? structuredClone(this.#db.meta._editState) : undefined;
          rollback = () => {
            if (!this.#db || gen !== this.#lockGeneration) return;
            existing.fields = prevFields;
            existing.times = prevTimes;
            existing.history.length = prevHistoryLen;
            existing._editState = prevEditState;
            this.#db.meta._editState = prevMetaEdit;
            this.#dirtySinceSync = prevDirty;
            scrubProtectedValue(pendingProtectedPw);
            scrubProtectedValue(pendingProtectedOtp);
          };

          existing.pushHistory();
          pendingProtectedPw = protectedValueFromBuffer(nextVal);
          existing.fields.set('Password', pendingProtectedPw);
          if (meta.notes !== undefined) {
            existing.fields.set('Notes', String(meta.notes));
          }
          if (meta.userName !== undefined) {
            existing.fields.set('UserName', String(meta.userName));
          }
          if (meta.url !== undefined) {
            existing.fields.set('URL', String(meta.url));
          }
          const prevOtp = prevFields.get('otp');
          if (prevOtp instanceof kdbxweb.ProtectedValue) replacedProtectedOtp = prevOtp;
          if (meta.otpBuf !== undefined) {
            pendingProtectedOtp = protectedValueFromBuffer(meta.otpBuf);
            existing.fields.set('otp', pendingProtectedOtp);
          }
          if (meta.loginReplace === true) {
            // A login drop writes the whole login: a field left empty on the page is removed, so a new
            // password never sits beside an old URL or TOTP seed.
            if (meta.userName === undefined) existing.fields.delete('UserName');
            if (meta.url === undefined) existing.fields.delete('URL');
            if (meta.otpBuf === undefined) existing.fields.delete('otp');
            if (meta.notes === undefined) existing.fields.delete('Notes');
          } else {
            replacedProtectedOtp = meta.otpBuf !== undefined ? replacedProtectedOtp : null;
          }
          const prevModSec = toKdbxSecond(prevTimes.lastModTime);
          const nowSecMs = Math.max(Math.floor(Date.now() / 1000) * 1000, prevModSec ? (prevModSec + 1) * 1000 : 0);
          const nowDate = new Date(nowSecMs);
          existing.times.lastModTime = nowDate;
          existing.times.lastAccessTime = nowDate;
        } else {
          const { group: targetGroup, createdGroups } = this.#ensureTargetGroup(this.#db);
          const created = this.#db.createEntry(targetGroup);
          const nowDate = new Date(Math.floor(Date.now() / 1000) * 1000);
          created.times.creationTime = nowDate;
          created.times.lastModTime = nowDate;
          created.times.lastAccessTime = nowDate;
          created.fields.set('Title', name);
          pendingProtectedPw = protectedValueFromBuffer(nextVal);
          created.fields.set('Password', pendingProtectedPw);
          if (meta.notes !== undefined) {
            created.fields.set('Notes', String(meta.notes));
          }
          if (meta.userName !== undefined) {
            created.fields.set('UserName', String(meta.userName));
          }
          if (meta.url !== undefined) {
            created.fields.set('URL', String(meta.url));
          }
          if (meta.otpBuf !== undefined) {
            pendingProtectedOtp = protectedValueFromBuffer(meta.otpBuf);
            created.fields.set('otp', pendingProtectedOtp);
          }
          const prevDirty = this.#dirtySinceSync;
          rollback = () => {
            if (!this.#db || gen !== this.#lockGeneration) return;
            const idx = targetGroup.entries.indexOf(created);
            if (idx >= 0) targetGroup.entries.splice(idx, 1);
            for (let i = createdGroups.length - 1; i >= 0; i--) {
              const { parent, group } = createdGroups[i];
              const gIdx = parent.groups.indexOf(group);
              if (gIdx >= 0 && group.entries.length === 0 && group.groups.length === 0) {
                parent.groups.splice(gIdx, 1);
              }
            }
            this.#dirtySinceSync = prevDirty;
            scrubProtectedValue(pendingProtectedPw);
            scrubProtectedValue(pendingProtectedOtp);
          };
        }

        const saveState = { diskMerged: false, diskCommitted: false };
        try {
          await this.#saveUnlocked({ mergeDisk: true, markDirty: true, expectedGen: gen, saveState });
          if (replacedProtectedPw && replacedProtectedPw !== pendingProtectedPw) {
            scrubProtectedValue(replacedProtectedPw);
          }
          if (replacedProtectedOtp && replacedProtectedOtp !== pendingProtectedOtp) {
            scrubProtectedValue(replacedProtectedOtp);
          }
        } catch (err) {
          if (!saveState.diskCommitted && gen === this.#lockGeneration && this.#db) {
            if (saveState.diskMerged) {
              await this.#reloadCleanFromDisk(gen);
            } else {
              rollback();
            }
          }
          throw err;
        }
      } finally {
        zeroBuffer(nextVal);
      }
    });
  }

  /** Sets one plain custom field of an existing entry; an empty value removes it. The caller limits which fields. */
  async setLoginField(name, field, value) {
    this.#assertWritable('set');
    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      const matches = this.#findActiveEntriesByTitle(this.#db, name);
      if (matches.length !== 1) throw new Error(matches.length === 0 ? `no vault entry "${name}"` : `ambiguous KDBX vault entry: ${matches.length} active entries share title "${name}"`);
      const { entry } = matches[0];
      const before = { fields: new Map(entry.fields.entries()), times: entry.times.clone(), history: entry.history.length, edit: entry._editState ? structuredClone(entry._editState) : undefined, dirty: this.#dirtySinceSync };
      entry.pushHistory();
      if (value) entry.fields.set(field, value);
      else entry.fields.delete(field);
      const last = toKdbxSecond(before.times.lastModTime);
      entry.times.lastModTime = new Date(Math.max(Math.floor(Date.now() / 1000) * 1000, last ? (last + 1) * 1000 : 0));
      entry.times.lastAccessTime = entry.times.lastModTime;
      const saveState = { diskMerged: false, diskCommitted: false };
      try {
        await this.#saveUnlocked({ mergeDisk: true, markDirty: true, expectedGen: gen, saveState });
      } catch (err) {
        if (!saveState.diskCommitted && gen === this.#lockGeneration && this.#db) {
          if (saveState.diskMerged) {
            await this.#reloadCleanFromDisk(gen);
          } else {
            entry.fields = before.fields;
            entry.times = before.times;
            entry.history.length = before.history;
            entry._editState = before.edit;
            this.#dirtySinceSync = before.dirty;
          }
        }
        throw err;
      }
    });
  }

  async delete(name) {
    this.#assertWritable('delete');
    assertValidSecretName(name);
    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      const matches = this.#findActiveEntriesByTitle(this.#db, name);
      if (matches.length === 0) return false;
      if (matches.length > 1) {
        throw new Error(`ambiguous KDBX vault entry: ${matches.length} active entries share title "${name}"`);
      }
      const { entry, group } = matches[0];
      const origIndex = group.entries.indexOf(entry);
      const prevDeletedLen = this.#db.deletedObjects.length;
      const prevLocChanged = entry.times.locationChanged;
      const prevParentGroup = entry.parentGroup;
      const prevPreviousParentGroup = entry.previousParentGroup;
      const prevDirty = this.#dirtySinceSync;

      // Permanent remove emits a KdbxDeletedObject tombstone so CRDT merge never resurrects deleted keys.
      this.#db.move(entry, undefined);
      const saveState = { diskMerged: false, diskCommitted: false };
      try {
        await this.#saveUnlocked({ mergeDisk: true, markDirty: true, expectedGen: gen, saveState });
        scrubEntryProtectedValues(entry);
        return true;
      } catch (err) {
        if (!saveState.diskCommitted && gen === this.#lockGeneration && this.#db) {
          if (saveState.diskMerged) {
            await this.#reloadCleanFromDisk(gen);
          } else {
            this.#db.deletedObjects.length = prevDeletedLen;
            entry.parentGroup = prevParentGroup;
            entry.previousParentGroup = prevPreviousParentGroup;
            entry.times.locationChanged = prevLocChanged;
            if (origIndex >= 0 && !group.entries.includes(entry)) {
              group.entries.splice(origIndex, 0, entry);
            }
            this.#dirtySinceSync = prevDirty;
          }
        }
        throw err;
      }
    });
  }

  async #reloadCleanFromDisk(gen) {
    try {
      if (gen !== this.#lockGeneration || !this.#credentials || !existsSync(this.#path)) {
        this.lock();
        return;
      }
      const bytes = this.#readDiskVaultBytes();
      const reloadedDb = await this.#loadKdbxFromBytes(bytes, this.#credentials);
      if (gen !== this.#lockGeneration) {
        this.#scrubVaultObjects(reloadedDb, null);
        return;
      }
      const diskSha = sha256Hex(bytes);
      const { dirty } = this.#loadSidecarEditState(reloadedDb, diskSha);
      this.#scrubVaultObjects(this.#db, null);
      this.#db = reloadedDb;
      this.#lastDiskSha256 = diskSha;
      this.#lastDiskMd5 = md5Hex(bytes);
      this.#dirtySinceSync = dirty || isEditStateNonEmpty(reloadedDb.getLocalEditState());
    } catch {
      this.lock();
    }
  }

  async save() {
    this.#assertWritable('save');
    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      await this.#saveUnlocked({ mergeDisk: true, markDirty: this.#dirtySinceSync, expectedGen: gen });
    });
  }

  async #saveUnlocked({ mergeDisk = true, markDirty = true, expectedGen, saveState = null, exclusive = false }) {
    this.#assertWritable('save');
    this.#assertUnlocked(expectedGen);
    const lock = await acquireFileLock(`${this.#path}.lock`);
    try {
      this.#assertUnlocked(expectedGen);
      if (mergeDisk && existsSync(this.#path)) {
        const diskBytes = this.#readDiskVaultBytes();
        const diskSha = sha256Hex(diskBytes);
        if (this.#lastDiskSha256 && diskSha !== this.#lastDiskSha256) {
          const diskDb = await this.#loadKdbxFromBytes(diskBytes, this.#credentials);
          this.#assertUnlocked(expectedGen);
          const localRoot = this.#db.getDefaultGroup();
          const diskRoot = diskDb.getDefaultGroup();
          if (!localRoot || !diskRoot || !localRoot.uuid.equals(diskRoot.uuid)) {
            this.#scrubVaultObjects(diskDb, null);
            throw new kdbxweb.KdbxError(
              kdbxweb.Consts.ErrorCodes.MergeError,
              'cannot merge KDBX vault: on-disk root group UUID does not match unlocked vault',
            );
          }
          if (saveState) saveState.diskMerged = true;
          this.#db.merge(diskDb);
          this.#scrubVaultObjects(diskDb, null, { preserveSharedBinaries: true });
        }
      }

      const savedAb = await this.#db.save();
      this.#assertUnlocked(expectedGen);
      const savedBuf = Buffer.from(savedAb);
      await writeFileAtomicSafeAsync(this.#path, savedBuf, {
        mode: 0o600,
        forbidGit: this.#forbidGit,
        workspaceDirs: this.#workspaceDirs,
        exclusive,
      });
      if (saveState) saveState.diskCommitted = true;
      // lock() can run during the awaited write: touch no vault state after it.
      this.#assertUnlocked(expectedGen);
      this.#lastDiskSha256 = sha256Hex(savedBuf);
      this.#lastDiskMd5 = md5Hex(savedBuf);
      this.#dirtySinceSync = markDirty || isEditStateNonEmpty(this.#db.getLocalEditState());
      await this.#persistSidecarEditState(this.#db, this.#dirtySinceSync, { bestEffort: true });
      this.#assertUnlocked(expectedGen);
      return { bytes: savedBuf, sha256: this.#lastDiskSha256, md5: this.#lastDiskMd5 };
    } finally {
      lock.release();
    }
  }

  async readCurrentSnapshot() {
    this.#assertWritable('sync snapshot');
    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      const lock = await acquireFileLock(`${this.#path}.lock`);
      try {
        this.#assertUnlocked(gen);
        const { bytes, headerInfo } = this.#readVaultBytesFrom(this.#path);
        const sha = sha256Hex(bytes);
        const md5 = md5Hex(bytes);
        if (this.#lastDiskSha256 && sha !== this.#lastDiskSha256) {
          const diskDb = await this.#loadKdbxFromBytes(
            bytes,
            this.#credentials,
            'KDBX file',
            this.#argon2Limits,
            { skipHeaderCheck: true },
          );
          this.#assertUnlocked(gen);
          const localRoot = this.#db.getDefaultGroup();
          const diskRoot = diskDb.getDefaultGroup();
          if (!localRoot || !diskRoot || !localRoot.uuid.equals(diskRoot.uuid)) {
            this.#scrubVaultObjects(diskDb, null);
            throw new kdbxweb.KdbxError(
              kdbxweb.Consts.ErrorCodes.MergeError,
              'on-disk KDBX vault root group UUID does not match unlocked vault',
            );
          }
          const needsMerge =
            this.#dirtySinceSync ||
            isEditStateNonEmpty(this.#db.getLocalEditState()) ||
            !this.#remoteDominatesLocal(diskDb, this.#db);
          if (needsMerge) {
            this.#db.merge(diskDb);
            this.#scrubVaultObjects(diskDb, null, { preserveSharedBinaries: true });
            const savedAb = await this.#db.save();
            this.#assertUnlocked(gen);
            const savedBuf = Buffer.from(savedAb);
            await writeFileAtomicSafeAsync(this.#path, savedBuf, {
              mode: 0o600,
              forbidGit: this.#forbidGit,
              workspaceDirs: this.#workspaceDirs,
            });
            // lock() can run during the awaited write: touch no vault state after it.
            this.#assertUnlocked(gen);
            const nextSha = sha256Hex(savedBuf);
            const nextMd5 = md5Hex(savedBuf);
            this.#lastDiskSha256 = nextSha;
            this.#lastDiskMd5 = nextMd5;
            this.#dirtySinceSync = true;
            await this.#persistSidecarEditState(this.#db, true, { bestEffort: true });
            this.#assertUnlocked(gen);
            return {
              bytes: savedBuf,
              sha256: nextSha,
              md5: nextMd5,
              size: savedBuf.length,
              hasLocalEdits: true,
              entryCount: this.#walkActiveEntries(this.#db).length,
            };
          }
          this.#scrubVaultObjects(this.#db, null);
          this.#db = diskDb;
          this.#lastDiskSha256 = sha;
          this.#lastDiskMd5 = md5;
          this.#setLocalKdfCost(headerInfo);
          this.#dirtySinceSync = true;
          await this.#persistSidecarEditState(this.#db, true, { bestEffort: true });
          this.#assertUnlocked(gen);
        }
        return {
          bytes,
          sha256: sha,
          md5,
          size: bytes.length,
          hasLocalEdits: this.hasLocalEdits(),
          entryCount: this.#walkActiveEntries(this.#db).length,
        };
      } finally {
        lock.release();
      }
    });
  }

  #remoteDominatesLocal(remoteDb, localDb) {
    const remoteRoot = remoteDb.getDefaultGroup();
    const localRoot = localDb.getDefaultGroup();
    if (!remoteRoot || !localRoot || !localRoot.uuid.equals(remoteRoot.uuid)) {
      return false;
    }

    const remoteDeleted = new Set();
    for (const del of remoteDb.deletedObjects ?? []) {
      if (del?.uuid?.id) remoteDeleted.add(del.uuid.id);
    }

    // Every local deletion tombstone must still exist remotely so stale replays cannot resurrect deleted secrets.
    for (const del of localDb.deletedObjects ?? []) {
      if (del?.uuid?.id && !remoteDeleted.has(del.uuid.id)) {
        return false;
      }
    }

    const remoteGroupsByUuid = new Map();
    for (const g of remoteRoot.allGroups()) {
      if (g?.uuid?.id) remoteGroupsByUuid.set(g.uuid.id, g);
    }
    for (const localGroup of localRoot.allGroups()) {
      const gu = localGroup?.uuid?.id;
      if (!gu) continue;
      if (remoteDeleted.has(gu)) continue;
      const remoteGroup = remoteGroupsByUuid.get(gu);
      if (!remoteGroup) return false;
      const lMod = toKdbxSecond(localGroup.times?.lastModTime);
      const rMod = toKdbxSecond(remoteGroup.times?.lastModTime);
      const lLoc = toKdbxSecond(localGroup.times?.locationChanged);
      const rLoc = toKdbxSecond(remoteGroup.times?.locationChanged);
      if (rMod < lMod || rLoc < lLoc) return false;
    }

    const remoteEntriesByUuid = new Map();
    for (const e of remoteRoot.allEntries()) {
      if (e?.uuid?.id) remoteEntriesByUuid.set(e.uuid.id, e);
    }
    for (const localEntry of localRoot.allEntries()) {
      const eu = localEntry?.uuid?.id;
      if (!eu) continue;
      if (remoteDeleted.has(eu)) continue;
      const remoteEntry = remoteEntriesByUuid.get(eu);
      if (!remoteEntry) return false;

      const lMod = toKdbxSecond(localEntry.times?.lastModTime);
      const rMod = toKdbxSecond(remoteEntry.times?.lastModTime);
      const lLoc = toKdbxSecond(localEntry.times?.locationChanged);
      const rLoc = toKdbxSecond(remoteEntry.times?.locationChanged);
      if (rMod < lMod || rLoc < lLoc) return false;
      if ((remoteEntry.history?.length ?? 0) < (localEntry.history?.length ?? 0)) return false;

      if (rMod === lMod) {
        const lParent = localEntry.parentGroup?.uuid?.id ?? null;
        const rParent = remoteEntry.parentGroup?.uuid?.id ?? null;
        if (lParent !== rParent) return false;
        const lTags = Array.isArray(localEntry.tags) ? localEntry.tags.join('\0') : '';
        const rTags = Array.isArray(remoteEntry.tags) ? remoteEntry.tags.join('\0') : '';
        if (lTags !== rTags) return false;
        if (!entryFieldsEqual(localEntry.fields, remoteEntry.fields)) return false;
      }
    }

    return true;
  }

  #adoptNewerHeaderIfSafe(remoteDb, remoteHeaderInfo, localChangedBeforeMerge = this.#db?.meta?.settingsChanged) {
    if (!remoteDb?.header || !this.#db?.header || !this.#db?.meta) return false;
    const remoteChanged = remoteDb.meta?.settingsChanged;
    if (!(remoteChanged instanceof Date) || !Number.isFinite(remoteChanged.getTime())) {
      return false;
    }
    if (localChangedBeforeMerge instanceof Date && Number.isFinite(localChangedBeforeMerge.getTime())) {
      if (remoteChanged.getTime() <= localChangedBeforeMerge.getTime()) {
        return false;
      }
    }
    const cipherId = remoteDb.header.dataCipherUuid?.id;
    if (cipherId !== kdbxweb.Consts.CipherId.Aes && cipherId !== kdbxweb.Consts.CipherId.ChaCha20) {
      return false;
    }
    if (!remoteDb.header.kdfParameters) {
      return false;
    }
    if (this.#isKdfWeakerThanLocal(remoteHeaderInfo)) {
      this.#emitKdfDowngradeWarning();
      return false;
    }
    const kdfStm = new kdbxweb.BinaryStream();
    remoteDb.header.kdfParameters.write(kdfStm);
    const clonedKdfParams = kdbxweb.VarDictionary.read(new kdbxweb.BinaryStream(kdfStm.getWrittenBytes()));
    this.#db.header.dataCipherUuid = new kdbxweb.KdbxUuid(remoteDb.header.dataCipherUuid.bytes.slice(0));
    this.#db.header.kdfParameters = clonedKdfParams;
    this.#db.meta.settingsChanged = new Date(remoteChanged.getTime());
    this.#setLocalKdfCost(remoteHeaderInfo);
    return true;
  }

  async adoptRemoteBytes(remoteBytes) {
    this.#assertWritable('adoptRemoteBytes');
    const buf = Buffer.isBuffer(remoteBytes)
      ? remoteBytes
      : Buffer.from(remoteBytes.buffer, remoteBytes.byteOffset ?? 0, remoteBytes.byteLength ?? remoteBytes.length);
    const remoteLimits = this.getRemoteHeaderLimits();
    const remoteHeaderInfo = assertKdbxHeaderSafe(buf, 'remote KDBX vault', remoteLimits);

    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      const lock = await acquireFileLock(`${this.#path}.lock`);
      let remoteDb = null;
      try {
        this.#assertUnlocked(gen);
        remoteDb = await this.#loadKdbxFromBytes(buf, this.#credentials, 'remote KDBX vault', remoteLimits);
        this.#assertUnlocked(gen);
        const localRoot = this.#db.getDefaultGroup();
        const remoteRoot = remoteDb.getDefaultGroup();
        if (!localRoot || !remoteRoot || !localRoot.uuid.equals(remoteRoot.uuid)) {
          throw new kdbxweb.KdbxError(
            kdbxweb.Consts.ErrorCodes.MergeError,
            'remote KDBX vault root group UUID does not match local vault',
          );
        }

        let diskChanged = false;
        if (existsSync(this.#path)) {
          const diskBytes = this.#readDiskVaultBytes();
          const diskSha = sha256Hex(diskBytes);
          if (this.#lastDiskSha256 && diskSha !== this.#lastDiskSha256) {
            diskChanged = true;
            const diskDb = await this.#loadKdbxFromBytes(diskBytes, this.#credentials);
            this.#assertUnlocked(gen);
            const diskRoot = diskDb.getDefaultGroup();
            if (!diskRoot || !localRoot.uuid.equals(diskRoot.uuid)) {
              this.#scrubVaultObjects(diskDb, null);
              throw new kdbxweb.KdbxError(
                kdbxweb.Consts.ErrorCodes.MergeError,
                'on-disk KDBX vault root group UUID does not match unlocked vault',
              );
            }
            this.#db.merge(diskDb);
            this.#scrubVaultObjects(diskDb, null, { preserveSharedBinaries: true });
          }
        }

        const weakerRemoteKdf = this.#isKdfWeakerThanLocal(remoteHeaderInfo);
        if (weakerRemoteKdf) {
          this.#emitKdfDowngradeWarning();
        }
        const remoteDominates =
          !diskChanged &&
          !this.hasLocalEdits() &&
          !weakerRemoteKdf &&
          this.#remoteDominatesLocal(remoteDb, this.#db);

        if (!remoteDominates) {
          const localSettingsChangedBeforeMerge = this.#db.meta?.settingsChanged ?? null;
          this.#db.merge(remoteDb);
          this.#adoptNewerHeaderIfSafe(remoteDb, remoteHeaderInfo, localSettingsChangedBeforeMerge);
          this.#scrubVaultObjects(remoteDb, null, { preserveSharedBinaries: true });
          remoteDb = null;
          const savedAb = await this.#db.save();
          this.#assertUnlocked(gen);
          const savedBuf = Buffer.from(savedAb);
          await writeFileAtomicSafeAsync(this.#path, savedBuf, {
            mode: 0o600,
            forbidGit: this.#forbidGit,
            workspaceDirs: this.#workspaceDirs,
          });
          // lock() can run during the awaited write: touch no vault state after it.
          this.#assertUnlocked(gen);
          const nextSha = sha256Hex(savedBuf);
          const nextMd5 = md5Hex(savedBuf);
          this.#lastDiskSha256 = nextSha;
          this.#lastDiskMd5 = nextMd5;
          this.#dirtySinceSync = true;
          await this.#persistSidecarEditState(this.#db, true, { bestEffort: true });
          this.#assertUnlocked(gen);
          return {
            adopted: false,
            merged: true,
            bytes: savedBuf,
            sha256: nextSha,
            md5: nextMd5,
            entryCount: this.#walkActiveEntries(this.#db).length,
          };
        }

        await writeFileAtomicSafeAsync(this.#path, buf, {
          mode: 0o600,
          forbidGit: this.#forbidGit,
          workspaceDirs: this.#workspaceDirs,
        });
        // lock() can run during the awaited write: touch no vault state after it.
        this.#assertUnlocked(gen);
        this.#scrubVaultObjects(this.#db, null);
        remoteDb.removeLocalEditState();
        this.#db = remoteDb;
        remoteDb = null;
        const remoteSha = sha256Hex(buf);
        const remoteMd5 = md5Hex(buf);
        this.#lastDiskSha256 = remoteSha;
        this.#lastDiskMd5 = remoteMd5;
        this.#dirtySinceSync = false;
        this.#setLocalKdfCost(remoteHeaderInfo);
        await this.#persistSidecarEditState(this.#db, false, { bestEffort: true });
        this.#assertUnlocked(gen);
        return {
          adopted: true,
          merged: false,
          bytes: buf,
          sha256: remoteSha,
          md5: remoteMd5,
          entryCount: this.#walkActiveEntries(this.#db).length,
        };
      } catch (err) {
        this.#scrubVaultObjects(remoteDb, null);
        throw err;
      } finally {
        lock.release();
      }
    });
  }

  async mergeRemoteBytes(remoteBytes) {
    this.#assertWritable('mergeRemoteBytes');
    const buf = Buffer.isBuffer(remoteBytes)
      ? remoteBytes
      : Buffer.from(remoteBytes.buffer, remoteBytes.byteOffset ?? 0, remoteBytes.byteLength ?? remoteBytes.length);
    const remoteLimits = this.getRemoteHeaderLimits();
    const remoteHeaderInfo = assertKdbxHeaderSafe(buf, 'remote KDBX vault', remoteLimits);

    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      const lock = await acquireFileLock(`${this.#path}.lock`);
      let remoteDb = null;
      try {
        this.#assertUnlocked(gen);
        remoteDb = await this.#loadKdbxFromBytes(buf, this.#credentials, 'remote KDBX vault', remoteLimits);
        this.#assertUnlocked(gen);
        const localRoot = this.#db.getDefaultGroup();
        const remoteRoot = remoteDb.getDefaultGroup();
        if (!localRoot || !remoteRoot || !localRoot.uuid.equals(remoteRoot.uuid)) {
          throw new kdbxweb.KdbxError(
            kdbxweb.Consts.ErrorCodes.MergeError,
            'remote KDBX vault root group UUID does not match local vault',
          );
        }

        if (existsSync(this.#path)) {
          const diskBytes = this.#readDiskVaultBytes();
          const diskSha = sha256Hex(diskBytes);
          if (this.#lastDiskSha256 && diskSha !== this.#lastDiskSha256) {
            const diskDb = await this.#loadKdbxFromBytes(diskBytes, this.#credentials);
            this.#assertUnlocked(gen);
            const diskRoot = diskDb.getDefaultGroup();
            if (!diskRoot || !localRoot.uuid.equals(diskRoot.uuid)) {
              this.#scrubVaultObjects(diskDb, null);
              throw new kdbxweb.KdbxError(
                kdbxweb.Consts.ErrorCodes.MergeError,
                'on-disk KDBX vault root group UUID does not match unlocked vault',
              );
            }
            this.#db.merge(diskDb);
            this.#scrubVaultObjects(diskDb, null, { preserveSharedBinaries: true });
          }
        }

        const localSettingsChangedBeforeMerge = this.#db.meta?.settingsChanged ?? null;
        this.#db.merge(remoteDb);
        this.#adoptNewerHeaderIfSafe(remoteDb, remoteHeaderInfo, localSettingsChangedBeforeMerge);
        this.#scrubVaultObjects(remoteDb, null, { preserveSharedBinaries: true });
        remoteDb = null;

        const savedAb = await this.#db.save();
        this.#assertUnlocked(gen);
        const savedBuf = Buffer.from(savedAb);
        await writeFileAtomicSafeAsync(this.#path, savedBuf, {
          mode: 0o600,
          forbidGit: this.#forbidGit,
          workspaceDirs: this.#workspaceDirs,
        });
        // lock() can run during the awaited write: touch no vault state after it.
        this.#assertUnlocked(gen);
        const nextSha = sha256Hex(savedBuf);
        const nextMd5 = md5Hex(savedBuf);
        this.#lastDiskSha256 = nextSha;
        this.#lastDiskMd5 = nextMd5;
        this.#dirtySinceSync = true;
        await this.#persistSidecarEditState(this.#db, true, { bestEffort: true });
        this.#assertUnlocked(gen);
        return {
          ok: true,
          merged: true,
          bytes: savedBuf,
          sha256: nextSha,
          md5: nextMd5,
          entryCount: this.#walkActiveEntries(this.#db).length,
        };
      } catch (err) {
        this.#scrubVaultObjects(remoteDb, null);
        throw err;
      } finally {
        lock.release();
      }
    });
  }

  async clearLocalEditState(expectedDiskSha256 = null) {
    this.#assertWritable('clearLocalEditState');
    return this.#enqueue(async () => {
      const gen = this.#lockGeneration;
      this.#assertUnlocked(gen);
      if (expectedDiskSha256 !== null && this.#lastDiskSha256 !== expectedDiskSha256) {
        return { cleared: false, reason: 'vault_modified_during_sync' };
      }
      this.#db.removeLocalEditState();
      this.#dirtySinceSync = false;
      await this.#persistSidecarEditState(this.#db, false, { bestEffort: true });
      this.#assertUnlocked(gen);
      return { cleared: true };
    });
  }
}
