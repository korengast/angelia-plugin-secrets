// A policy from before website logins keeps its vault in the older format (local-aes). An upgrade never changes
// a policy or a vault, so the owner has to hear it. The installer and the setup say the same line.

import { existsSync, readFileSync } from 'node:fs';
import { parseYamlLite } from '../broker/yaml-lite.mjs';

/**
 * One line with what to add; null when the policy has another vault, or cannot be read (its own errors say that).
 * @param {{ file: string, shown?: string, newVault: string, builtin?: boolean }} o file: the policy; shown: its path for the owner;
 *   builtin: this system signs in with the action web-login
 */
export function oldVaultNote({ file, shown = file, newVault, builtin = false }) {
  /** @type {any} */
  let doc;
  try {
    if (!existsSync(file)) return null;
    doc = parseYamlLite(readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
  if (doc?.vault?.backend !== 'local-aes') return null;
  const action = builtin && !Object.values(doc.actions ?? {}).some((a) => a?.builtin === 'login-browser')
    ? ', and add the action "web-login: { builtin: login-browser, approval: [ask] }" under "actions:"' : '';
  return `NOTE: your policy keeps its old vault (backend: local-aes), and website logins do not work with it. To use them, set "backend: kdbx" and "path: ${newVault}" under "vault:" in ${shown}${action}, then restart. `
    + `That starts a new, empty vault: your old one stays in ${String(doc.vault.path)}, and its entries are not copied.`;
}
