// Does an entry action fill a Chrome page without the exact page check? Decided by the pinned
// script's content, so a copy of chrome_login.py under another name is seen too.

import { createHash } from 'node:crypto';
import { basename } from 'node:path';
import { readFileSafe } from './security/fs-safe.mjs';

/** Every version of chrome_login.py says this in its first lines. */
export const isChromeLoginText = (text) => text.includes('Pinned action: fill a login (or its TOTP code)');
/** Best effort: a script that hides the name is not found. */
export const drivesChrome = (text) => isChromeLoginText(text) || /chrome/i.test(text);

/** sha256 of pinned bytes -> whether they drive Chrome. The bytes behind a hash never change. */
const seen = new Map();

/**
 * 'checked' (tab_arg is set, or the builtin login), 'unchecked' (it drives Chrome without tab_arg), 'none' (not such an
 * action), or 'unknown' (the pinned bytes cannot be read now, so nobody can tell).
 */
export function pageCheckState(action) {
  if ((action?.entry_arg ?? null) === null) return 'none';
  if (action.builtin || (action.tab_arg ?? null) !== null) return 'checked';
  if (basename(String(action.script)) === 'chrome_login.py') return 'unchecked';
  if (!seen.has(action.sha256)) {
    try {
      const { bytes } = readFileSafe(action.script);
      if (createHash('sha256').update(bytes).digest('hex') !== action.sha256) return 'unknown';
      if (seen.size >= 256) seen.clear();
      seen.set(action.sha256, drivesChrome(bytes.toString('utf8')));
    } catch {
      return 'unknown';
    }
  }
  return seen.get(action.sha256) ? 'unchecked' : 'none';
}
