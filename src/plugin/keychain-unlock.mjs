// Automatic vault unlock at start from one login-Keychain item (macOS Mode A, owner opt-in
// policy.vault.keychain_readable_by_same_user). One try per start. Every failure leaves the vault
// locked with a fixed reason; the password never reaches argv, env, a log, an error or an audit row.

import { zeroBuffer } from '../broker/storage/vault.mjs';
import { KEYCHAIN_REASONS, failReason, passwordCandidates, runSecurity } from '../shared/keychain.mjs';

const READ_TIMEOUT_MS = 5_000;

const REASONS = {
  ...KEYCHAIN_REASONS,
  'wrong-password': 'the password in the Keychain does not open the vault',
  'vault-missing': 'the vault file is missing',
  'vault-error': 'the vault file could not be opened',
};

/**
 * Try once. Returns { ok: true }, { ok: false, reason, text, exitCode? }, or null when there is nothing to
 * report (already unlocked, or the owner locked the vault meanwhile: that lock wins).
 * @param {{ vault: any, unlockManager: any, service: string, account: string, run?: typeof runSecurity }} opts
 */
export async function autoUnlockFromKeychain({ vault, unlockManager, service, account, run = runSecurity }) {
  const fail = (reason) => ({ ok: false, reason, text: REASONS[reason] });
  if (unlockManager.isUnlocked()) return null;
  // Never create a vault from here.
  if (!vault.exists()) return fail('vault-missing');
  const lockCount = unlockManager.lockCount;
  let candidates = [];
  try {
    let res;
    try {
      res = await run(['find-generic-password', '-s', service, '-a', account, '-w'], { timeoutMs: READ_TIMEOUT_MS });
    } catch {
      return fail('read-failed');
    }
    try {
      const reason = failReason(res);
      if (reason) return { ...fail(reason), ...(res.timedOut ? {} : { exitCode: res.code }) };
      candidates = passwordCandidates(res.stdout);
    } finally {
      zeroBuffer(res.stdout);
    }
    if (candidates.length === 0) return fail('read-failed');
    for (const pw of candidates) {
      if (unlockManager.lockCount !== lockCount || unlockManager.isUnlocked()) return null;
      try {
        await unlockManager.unlock(pw);
      } catch (err) {
        if (unlockManager.lockCount !== lockCount) return null;
        if (err?.invalidPassphrase === true) continue;
        return fail('vault-error');
      }
      if (unlockManager.lockCount !== lockCount) {
        unlockManager.lock();
        return null;
      }
      return { ok: true };
    }
    return fail('wrong-password');
  } finally {
    for (const pw of candidates) zeroBuffer(pw);
  }
}
