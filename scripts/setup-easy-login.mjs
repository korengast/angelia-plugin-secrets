#!/usr/bin/env node
// Owner's one-time setup of easy logins in a Mode A policy (macOS): automatic vault unlock from one
// login-Keychain item, host aliases, and the current chrome_login.py with its new pin and the exact
// page check (tab_arg). The two Keychain names may be left out when the policy already has them.
// Checks that the Keychain item exists (its attributes, never its password). Never opens the vault,
// and prints no policy content. Safe to run again.
//
//   node scripts/setup-easy-login.mjs --keychain-service <name> --keychain-account <name> \
//     --keychain-readable-by-same-user [--alias "<entry title>=<domain>,<domain>"]... [--policy <path>]
//
// Without --policy: the policy that the setup (bin/angelia-secrets-setup.mjs) made.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { parseAndValidatePolicy, loadPolicy } from '../src/broker/policy.mjs';
import { drivesChrome, isChromeLoginText } from '../src/broker/login-script.mjs';
import { serializePolicyDoc } from '../src/broker/policy-edit.mjs';
import { assertSafeObjectKey, readFileSafe, writeFileAtomicSafe } from '../src/broker/security/fs-safe.mjs';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { BROKER_REFS, buildChromeLogin } from '../src/setup/chrome-login.mjs';

export { buildChromeLogin };

/** Where the setup puts the policy, and where earlier versions of this script looked (used only when the first is not there). */
const POLICY_PLACES = ['.angelia/secrets/policy.yaml', '.angelia/secrets-modeA/policy.yaml'];

const sha256 = (b) => createHash('sha256').update(b).digest('hex');
const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** Exit code of a lookup without -w: attributes only, all output dropped. */
function findKeychainItem(service, account) {
  return spawnSync('/usr/bin/security', ['find-generic-password', '-s', service, '-a', account], {
    stdio: 'ignore', timeout: 5_000, env: { PATH: '/usr/bin:/bin', HOME: userInfo().homedir },
  }).status;
}

function parseAlias(raw) {
  const k = raw.lastIndexOf('=');
  const title = k > 0 ? raw.slice(0, k).trim() : '';
  const domains = raw.slice(k + 1).split(',').map((d) => d.trim()).filter(Boolean);
  if (!title || domains.length === 0) throw new Error(`--alias needs "<entry title>=<domain>,<domain>" (got ${JSON.stringify(raw)})`);
  assertSafeObjectKey(title, 'alias title');
  return [title, domains];
}

/** Applies the setup. Returns the one result line. Throws before any change when something is unexpected. */
export function setupEasyLogin(argv, { platform = process.platform, findItem = findKeychainItem, now = () => new Date(), home = homedir() } = {}) {
  if (platform !== 'darwin') throw new Error('this setup is for macOS only');
  const { values } = parseArgs({
    args: argv,
    options: {
      policy: { type: 'string' },
      'keychain-service': { type: 'string' },
      'keychain-account': { type: 'string' },
      'keychain-readable-by-same-user': { type: 'boolean', default: false },
      alias: { type: 'string', multiple: true, default: [] },
    },
  });
  const aliases = values.alias.map(parseAlias);

  const policyPath = values.policy ?? POLICY_PLACES.map((p) => join(home, p)).find((p) => existsSync(p));
  if (!policyPath) throw new Error(`there is no policy at ${join(home, POLICY_PLACES[0])}. Name yours with --policy <path>: it is "policy_path" of the secrets plugin in the routing table`);
  loadPolicy(policyPath, { enforceOwnership: false });
  const before = readFileSafe(policyPath, { maxBytes: 256 * 1024 }).bytes;
  /** @type {any} */
  const doc = parseYamlLite(before.toString('utf8'));
  /** @type {any} */
  const original = parseYamlLite(before.toString('utf8'));

  // Names and consent from an earlier setup stay good; new names need the consent again.
  const had = doc.vault.keychain_readable_by_same_user === true ? doc.vault : {};
  const service = values['keychain-service'] ?? had.keychain_service;
  const account = values['keychain-account'] ?? had.keychain_account;
  if (!service || !account) throw new Error('--keychain-service and --keychain-account are required');
  const sameItem = service === had.keychain_service && account === had.keychain_account;
  if (!values['keychain-readable-by-same-user'] && !sameItem) {
    throw new Error('add --keychain-readable-by-same-user to accept that every program of this macOS user can read that Keychain item');
  }

  // The shape this setup knows: a sealed kdbx vault without sync, and chrome_login.py actions.
  const v = doc.vault;
  if (v.backend !== 'kdbx' || v.unlock !== 'sealed' || (v.sync?.kind ?? 'none') !== 'none' || v.keyfile) {
    throw new Error('unexpected policy: the vault must be backend kdbx, unlock sealed, no sync, no keyfile');
  }
  // By name or by content: a copy of chrome_login.py under another name is updated too.
  const textOf = (a) => {
    try {
      return readFileSafe(String(a?.script)).bytes.toString('utf8');
    } catch {
      return '';
    }
  };
  const all = Object.entries(isMap(doc.actions) ? doc.actions : {});
  const isLogin = (a) => basename(String(a?.script)) === 'chrome_login.py' || isChromeLoginText(textOf(a));
  const login = all.filter(([, a]) => isLogin(a));
  const ownScripts = all.filter(([, a]) => !isLogin(a) && Number.isInteger(a?.entry_arg) && !Number.isInteger(a.tab_arg) && drivesChrome(textOf(a)))
    .map(([name]) => `"${name}"`);
  const ownNote = ownScripts.length > 0
    ? ` NOT updated: ${ownScripts.join(', ')} (another script that drives Chrome): it does not check the exact page, so it asks every time.` : '';
  if (login.length === 0) throw new Error('unexpected policy: no action uses chrome_login.py (apply the recommended policy first)');
  for (const [name, a] of login) {
    if (!Number.isInteger(a.entry_arg) || !Number.isInteger(a.host_arg)) {
      throw new Error(`action "${name}" uses chrome_login.py without host_arg, so the broker cannot check the page host; add host_arg: 2 to it (apply the recommended policy first) or remove the action`);
    }
  }

  const newScript = buildChromeLogin();
  const newSha = sha256(newScript);
  /** @type {Map<string, { bytes: Buffer, mode: number }>} */
  const scripts = new Map();
  for (const [name, a] of login) {
    const bytes = readFileSafe(a.script).bytes;
    // The pinned file, or the new one when an earlier run stopped halfway.
    if (sha256(bytes) !== a.sha256 && sha256(bytes) !== newSha) throw new Error(`the script of action "${name}" does not match its pin; look at it first`);
    scripts.set(a.script, { bytes, mode: lstatSync(a.script).mode & 0o777 });
    a.secrets = [...a.secrets, ...BROKER_REFS.filter((r) => !a.secrets.includes(r))];
    a.tab_arg = 1; // where chrome_login.py takes the tab id
  }
  for (const a of Object.values(doc.actions)) if (scripts.has(a?.script)) a.sha256 = newSha;

  v.keychain_service = service;
  v.keychain_account = account;
  v.keychain_readable_by_same_user = true;
  const relockRemoved = (v.auto_relock_minutes ?? 0) !== 0;
  delete v.auto_relock_minutes;
  if (aliases.length > 0) {
    doc.host_aliases = isMap(doc.host_aliases) ? doc.host_aliases : {};
    for (const [title, domains] of aliases) doc.host_aliases[title] = domains;
  }

  const text = serializePolicyDoc(doc);
  const validated = parseAndValidatePolicy(text);
  const aliasCount = Object.keys(validated.host_aliases ?? {}).length;
  if (findItem(service, account) === 44) throw new Error('there is no such item in the Keychain; check --keychain-service and --keychain-account');

  const staleScripts = [...scripts].filter(([, s]) => sha256(s.bytes) !== newSha);
  if (isDeepStrictEqual(JSON.parse(JSON.stringify(doc)), JSON.parse(JSON.stringify(original))) && staleScripts.length === 0) {
    return `OK: already set up, nothing changed.${ownNote}`;
  }

  const stamp = `.before-easy-login-${now().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')}`;
  const targets = [policyPath, ...staleScripts.map(([path]) => path)];
  let suffix = stamp;
  for (let n = 2; targets.some((p) => existsSync(`${p}${suffix}`)); n++) suffix = `${stamp}-${n}`;
  const safe = { forbidGit: false };
  /** @type {string[]} */
  const made = [];
  const backUp = (path, bytes, mode) => {
    writeFileAtomicSafe(`${path}${suffix}`, bytes, { ...safe, mode, exclusive: true });
    made.push(`${path}${suffix}`);
  };
  try {
    backUp(policyPath, before, 0o600);
    for (const [path, s] of staleScripts) backUp(path, s.bytes, s.mode);
    for (const [path, s] of staleScripts) writeFileAtomicSafe(path, newScript, { ...safe, mode: s.mode });
    if (!readFileSafe(policyPath, { maxBytes: 256 * 1024 }).bytes.equals(before)) throw new Error('the policy file changed during the setup; run it again');
    writeFileAtomicSafe(policyPath, text, { ...safe, mode: 0o600 });
  } catch (err) {
    for (const [path, s] of staleScripts) writeFileAtomicSafe(path, s.bytes, { ...safe, mode: s.mode });
    // All is as before, so this run's own backups are not needed. (If a restore fails, they stay.)
    if (!readFileSync(policyPath).equals(Buffer.from(text))) for (const path of made) rmSync(path, { force: true });
    throw err;
  }
  const replaced = staleScripts.map(([path]) => `${basename(path)} (backup ${basename(path)}${suffix})`);
  return `OK: automatic unlock is on, ${aliasCount} host alias(es) in the policy, each new login page asks first (${login.map(([name]) => name).join(', ')})${relockRemoved ? ', auto_relock_minutes removed' : ''}. ` +
    `Backup: ${basename(policyPath)}${suffix}.${replaced.length > 0 ? ` Replaced: ${replaced.join(', ')}.` : ''}${ownNote} Logins do not work until /restart: send it now.`;
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    console.log(setupEasyLogin(process.argv.slice(2)));
  } catch (err) {
    console.error(`Nothing is set up: ${err?.message || String(err)}`);
    process.exitCode = 1;
  }
}
