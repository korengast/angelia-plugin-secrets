import { assertValidSecretName } from '../policy.mjs';

export { assertValidSecretName };

export function toSecretBuffer(input, label = 'secret') {
  if (Buffer.isBuffer(input)) {
    return Buffer.from(input);
  }
  if (typeof input === 'string') {
    return Buffer.from(input, 'utf8');
  }
  throw new Error(`${label} must be a Buffer or string`);
}

export function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}

/**
 * Storage adapter contract implemented by LocalAesVault and KdbxVault:
 * - async create(passphraseBuffer)
 * - async open(passphraseBuffer)
 * - lock()
 * - isUnlocked() -> boolean
 * - list() -> Array<{ name, createdAt, updatedAt, notes? }>
 * - has(name) -> boolean
 * - getSecretBuffer(name) -> Buffer (caller owns and must zero)
 * - async set(name, valueBuffer, meta?)
 * - async delete(name) -> boolean
 * - async save()
 * - status() -> { backend, path, unlocked, entryCount, vaultId? }
 */
export const VAULT_STORAGE_METHODS = Object.freeze([
  'create',
  'open',
  'lock',
  'isUnlocked',
  'list',
  'has',
  'getSecretBuffer',
  'set',
  'delete',
  'save',
  'status',
]);
