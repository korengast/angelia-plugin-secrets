// The one login-Keychain item that opens the vault after a restart of a Mac (the owner's choice). All use of
// /usr/bin/security is here: the setup, the start of the plugin and /secret auto-unlock share it. The password
// never reaches argv, env, a log or an error.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { userInfo } from 'node:os';
import { zeroBuffer } from '../broker/storage/vault.mjs';

const SECURITY = '/usr/bin/security';
const TIMEOUT_MS = 5_000;
const MAX_OUTPUT_BYTES = 8 * 1024;
// `security -i` reads lines of at most 4096 bytes, and the password goes in as hex.
const MAX_PASSWORD_BYTES = 1024;

export const KEYCHAIN_SERVICE = 'angelia-secrets';

export const KEYCHAIN_REASONS = {
  'item-missing': 'the Keychain item was not found',
  'keychain-locked': 'the login Keychain is locked, or wants a click on the Mac',
  denied: 'macOS refused access to the Keychain item',
  timeout: 'the Keychain did not answer in time (it may show a dialog on the Mac)',
  'read-failed': 'the Keychain item could not be read (the login Keychain may be locked)',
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

/** Why a call of `security` failed, as a key of KEYCHAIN_REASONS; null when it did not. */
export function failReason(res) {
  if (res.timedOut) return 'timeout';
  return res.code === 0 ? null : EXIT_REASONS[res.code] ?? 'read-failed';
}

/**
 * Real runner: stdout only (stderr is dropped, stdin is closed unless there is an input), clean environment,
 * SIGKILL on timeout. A password goes in through `input`, never through `args`.
 * @param {string[]} args @param {{ timeoutMs?: number, bin?: string, input?: Buffer }} [opts]
 * @returns {Promise<{ code: number | null, stdout: Buffer, timedOut: boolean }>}
 */
export function runSecurity(args, { timeoutMs = TIMEOUT_MS, bin = SECURITY, input } = {}) {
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
      stdio: [input ? 'pipe' : 'ignore', 'pipe', 'ignore'],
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
    if (input) {
      child.stdin.on('error', () => {}); // it can end before it reads its input
      child.stdin.end(input);
    }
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

/** UTF-8 without control characters. */
export function isPlainText(bytes) {
  const s = bytes.toString('utf8');
  return Buffer.from(s, 'utf8').equals(bytes) && !/\p{Cc}/u.test(s);
}

/**
 * The item that /secret auto-unlock makes for a vault. The same name each time, so "off" finds it also when a
 * power cut came before the policy named it.
 */
export const chatItem = (vaultPath) => ({ service: KEYCHAIN_SERVICE, account: `vault-${createHash('sha256').update(vaultPath).digest('hex').slice(0, 16)}` });

export const sameItem = (a, b) => a?.service === b?.service && a?.account === b?.account;

/** A name as `security -i` reads it. Null: it has a character that this line cannot carry. */
function lineWord(s) {
  if (/^[A-Za-z0-9._@-]+$/.test(s)) return s;
  return /["\\]/.test(s) ? null : `"${s}"`;
}

/** Why this item cannot hold this password, or null. */
export function storeProblem({ service, account }, password) {
  if (!isPlainText(password)) return 'the password has control characters';
  if (password.length > MAX_PASSWORD_BYTES) return `the password is longer than ${MAX_PASSWORD_BYTES} bytes`;
  if (!lineWord(service) || !lineWord(account)) return 'the name of the Keychain item in the policy has a " or a \\';
  return null;
}

/** @param {{ run?: typeof runSecurity, timeoutMs?: number }} [opts] */
export function createKeychain({ run = runSecurity, timeoutMs = TIMEOUT_MS } = {}) {
  const call = async (args, input) => {
    try {
      return await run(args, { timeoutMs, ...(input ? { input } : {}) });
    } catch {
      return { code: null, stdout: Buffer.alloc(0), timedOut: false };
    }
  };
  const nameArgs = ({ service, account }) => ['-s', service, '-a', account];
  const stateOf = (reason) => ({ state: reason === null ? 'found' : reason === 'item-missing' ? 'missing' : 'unknown', text: KEYCHAIN_REASONS[reason] ?? '' });

  /** Is the item there? Its password is not read. */
  async function has(item) {
    const r = await call(['find-generic-password', ...nameArgs(item)]);
    zeroBuffer(r.stdout);
    return stateOf(failReason(r));
  }

  /** The caller zeroes the candidates. */
  async function read(item) {
    const r = await call(['find-generic-password', ...nameArgs(item), '-w']);
    const reason = failReason(r);
    const candidates = reason === null ? passwordCandidates(r.stdout) : [];
    zeroBuffer(r.stdout);
    return { ...stateOf(reason), candidates };
  }

  /** Adds the item, which must not be there, and reads it back. After a failure it can be there: remove it. */
  async function store(item, password) {
    const problem = storeProblem(item, password);
    if (problem) return { ok: false, text: problem };
    // Through stdin (`security -i`), as hex: the password is never an argument, and needs no quoting.
    const hex = Buffer.alloc(password.length * 2);
    for (let i = 0; i < password.length; i++) hex.write(password[i].toString(16).padStart(2, '0'), 2 * i, 'latin1');
    const line = Buffer.concat([
      Buffer.from(`add-generic-password -s ${lineWord(item.service)} -a ${lineWord(item.account)} -T /usr/bin/security -X `), hex, Buffer.from('\n'),
    ]);
    try {
      const r = await call(['-i'], line);
      zeroBuffer(r.stdout);
      const reason = failReason(r);
      if (reason) return { ok: false, text: reason === 'read-failed' ? `the Keychain did not take the password (code ${r.code})` : KEYCHAIN_REASONS[reason] };
    } finally {
      zeroBuffer(hex);
      zeroBuffer(line);
    }
    // `security -i` can answer 0 for a line that failed, so read it back, as the plugin does at each start.
    const back = await read(item);
    const same = back.candidates.some((c) => c.equals(password));
    for (const c of back.candidates) zeroBuffer(c);
    return same ? { ok: true, text: '' } : { ok: false, text: 'the Keychain did not give the password back' };
  }

  /** Until it is not found any more: more than one Keychain can have the item. `seen`: it was there. */
  async function remove(item) {
    let seen = false;
    for (let n = 0; n < 4; n++) {
      const now = await has(item);
      if (now.state === 'missing') return { gone: true, seen, text: '' };
      if (now.state === 'unknown') return { gone: false, seen, text: now.text };
      seen = true;
      const r = await call(['delete-generic-password', ...nameArgs(item)]);
      zeroBuffer(r.stdout);
      const reason = failReason(r);
      if (reason && reason !== 'item-missing') return { gone: false, seen, text: reason === 'read-failed' ? `macOS did not delete it (code ${r.code})` : KEYCHAIN_REASONS[reason] };
    }
    return { gone: false, seen, text: 'it is still there after it was deleted' };
  }

  return { has, read, store, remove };
}
