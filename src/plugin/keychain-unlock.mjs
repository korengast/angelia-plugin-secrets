// Automatic vault unlock at start from one login-Keychain item (macOS Mode A, owner opt-in
// policy.vault.keychain_readable_by_same_user). One try per start. Every failure leaves the vault
// locked with a fixed reason; the password never reaches argv, env, a log, an error or an audit row.

import { spawn } from 'node:child_process';
import { userInfo } from 'node:os';
import { zeroBuffer } from '../broker/storage/vault.mjs';

const SECURITY = '/usr/bin/security';
const READ_TIMEOUT_MS = 5_000;
const MAX_OUTPUT_BYTES = 8 * 1024;

const REASONS = {
  'item-missing': 'the Keychain item was not found',
  'keychain-locked': 'the login Keychain is locked, or wants a click on the Mac',
  denied: 'macOS refused access to the Keychain item',
  timeout: 'the Keychain did not answer in time (it may show a dialog on the Mac)',
  'read-failed': 'the Keychain item could not be read (the login Keychain may be locked)',
  'wrong-password': 'the password in the Keychain does not open the vault',
  'vault-missing': 'the vault file is missing',
  'vault-error': 'the vault file could not be opened',
};

// `security` exits with the low byte of the OSStatus.
const EXIT_REASONS = {
  44: 'item-missing', // errSecItemNotFound
  36: 'keychain-locked', // errSecInteractionNotAllowed
  29: 'keychain-locked', // errSecInteractionRequired
  152: 'keychain-locked', // seen on a locked Keychain
  51: 'denied', // errSecAuthFailed
  128: 'denied', // the user pressed Deny
};

/**
 * Real runner: stdout only (stderr is dropped, stdin is closed), clean environment, SIGKILL on timeout.
 * @returns {Promise<{ code: number | null, stdout: Buffer, timedOut: boolean }>}
 */
export function runSecurity(args, { timeoutMs = READ_TIMEOUT_MS, bin = SECURITY } = {}) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let timedOut = false;
    let settled = false;
    const finish = (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const stdout = Buffer.concat(chunks);
      for (const c of chunks) zeroBuffer(c);
      resolve({ code, stdout, timedOut });
    };
    const child = spawn(bin, args, {
      stdio: ['ignore', 'pipe', 'ignore'],
      env: { PATH: '/usr/bin:/bin', HOME: userInfo().homedir },
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
      finish(null);
    }, timeoutMs);
    child.stdout.on('data', (c) => {
      size += c.length;
      if (settled || size > MAX_OUTPUT_BYTES) {
        zeroBuffer(c);
        if (!settled) child.kill('SIGKILL');
      } else {
        chunks.push(c);
      }
    });
    child.on('error', () => finish(null));
    child.on('close', (code) => finish(size > MAX_OUTPUT_BYTES ? null : code));
  });
}

/**
 * Passwords to try, from `find-generic-password -w` output. The tool ends it with one newline, and
 * prints a password with any non-ASCII or control byte as lowercase hex. A password that is itself
 * such hex text looks the same, so then both readings are candidates.
 */
export function passwordCandidates(stdout) {
  const end = stdout.at(-1) === 0x0a ? stdout.length - 1 : stdout.length;
  const literal = Buffer.from(stdout.subarray(0, end));
  if (literal.length === 0) return [];
  const isHex = literal.length % 2 === 0 && literal.every((b) => (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66));
  if (!isHex) return [literal];
  const decoded = Buffer.alloc(literal.length / 2);
  const nibble = (b) => (b <= 0x39 ? b - 0x30 : b - 0x57);
  for (let i = 0; i < decoded.length; i++) decoded[i] = (nibble(literal[2 * i]) << 4) | nibble(literal[2 * i + 1]);
  if (decoded.some((b) => b < 0x20 || b > 0x7e)) return [decoded, literal];
  zeroBuffer(decoded);
  return [literal];
}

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
      if (res.timedOut) return fail('timeout');
      if (res.code !== 0) return { ...fail(EXIT_REASONS[res.code] ?? 'read-failed'), exitCode: res.code };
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
