import { AUTO_ENTRY, DEFAULT_MONEY_TAGS, normAliasDomain, parseApprovalLevel } from './entry-select.mjs';
import { dirname } from 'node:path';
import {
  assertAbsoluteSafePath,
  assertNotInGitOrWorkspace,
  assertSafeObjectKey,
  readFileSafe,
  verifyParentDirSafe,
} from './security/fs-safe.mjs';
import { LOGIN_ACTION, LOGIN_BUILTIN } from './login-action.mjs';
import { parseYamlLite } from './yaml-lite.mjs';

const OWNER_RE = /^(whatsapp|telegram):[^\s:]+$/;
const USER_SERVER = Object.freeze({ whatsapp: 's.whatsapp.net' });

export function listedOwner(owners, platform, sender) {
  if (!Array.isArray(owners) || owners.length === 0 || typeof sender !== 'string' || !sender) {
    return false;
  }
  const at = sender.indexOf('@');
  const bare = at < 0 ? sender : sender.slice(0, at);
  const server = at < 0 ? '' : sender.slice(at + 1);
  const bareOk = server === '' || server === USER_SERVER[platform];
  return owners.some((o) => o === `${platform}:${sender}` || (bareOk && o === `${platform}:${bare}`));
}

export function isListedOwnerId(owners, ownerId) {
  if (typeof ownerId !== 'string') return false;
  const colon = ownerId.indexOf(':');
  if (colon <= 0) return false;
  const platform = ownerId.slice(0, colon);
  const sender = ownerId.slice(colon + 1);
  return listedOwner(owners, platform, sender);
}
const SECRET_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
const FIELD_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
// Entry-parametric actions (entry_arg): `$ENTRY` or `$ENTRY#Field`, optional with a trailing `?`.
const ENTRY_REF_RE = /^\$ENTRY(?:#([A-Za-z][A-Za-z0-9_-]{0,63}))?(\?)?$/;
// A vault entry title passed as an action argument: printable, 1..128 chars, no `#` or `$` at the
// start, no control, format (bidi, zero-width) or line/paragraph separator characters, no
// leading or trailing space. Titles are looked up exactly; they never reach a path, env or argv
// of anything but the pinned script.
const ENTRY_TITLE_FORBIDDEN_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}\p{Cs}#]|(?! )\p{Zs}/u;
const POSIX_ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ACTION_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const TARGET_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const PROFILE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const CHAT_KEY_RE = /^(whatsapp|telegram):[^\s]+$/;
const GDRIVE_FILE_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
// Shared with deploy/install-broker.sh; a test keeps the two equal.
export const UNIX_USER_RE = /^[a-z_][a-z0-9_-]{0,31}$/;
const NESTED_QUANTIFIER_RE = /\([^)]*(?:[+*]|\{\d+,\s*\d*\})[^)]*\)(?:[+*?]|\{\d+)/;

// A systemd unit name for `systemctl show`: no leading "-" (it would read as a flag).
export const SYSTEMD_UNIT_RE = /^[A-Za-z0-9@_.:][A-Za-z0-9@_.:-]{0,254}$/;

// A {n,m} with m above this counts as unbounded for the ReDoS guard.
const MAX_BOUNDED_REPEAT = 16;

// The quantifier at pat[i], if any: its length and whether it is unbounded
// ("*", "+", "{n,}" or "{n,m}" with m > MAX_BOUNDED_REPEAT). "?" and small
// "{n}" / "{n,m}" are bounded. A trailing lazy "?" is part of the quantifier.
function quantifierAt(pat, i) {
  const ch = pat[i];
  let len = 0;
  let unbounded = false;
  if (ch === '*' || ch === '+') {
    len = 1;
    unbounded = true;
  } else if (ch === '?') {
    len = 1;
  } else if (ch === '{') {
    const m = /^\{(\d+)(?:(,)(\d*))?\}/.exec(pat.slice(i));
    if (!m) return null;
    len = m[0].length;
    if (m[2] === ',') unbounded = m[3] === '' || Number(m[3]) > MAX_BOUNDED_REPEAT;
  } else {
    return null;
  }
  if (pat[i + len] === '?') len++;
  return { len, unbounded };
}

/**
 * Refuse allow_args patterns that can backtrack badly (ReDoS). A group under
 * an unbounded quantifier ("*", "+", "{n,}", large "{n,m}") may hold neither
 * "|" nor another unbounded quantifier, so "(a|a)*", "(a+)+" and "(?:x|y){2,}"
 * are refused, while "(?:prod|staging)?", "(?:-\\d{2})?" and "[a-z]+" are
 * fine. Back references are refused too. Returns a reason string, or null.
 * Patterns without groups (such as "a*a*a*b") stay bounded by the run-time
 * budget in validateActionArgs (about 50 ms, then the arg is refused).
 */
export function unsafeRegexReason(pat) {
  const stack = [];
  let inClass = false;
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === '\\') {
      const next = pat[i + 1];
      if (!inClass && next !== undefined && /[1-9k]/.test(next)) return 'back references are not allowed';
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      if (pat[i + 1] === '^') i++;
      if (pat[i + 1] === ']') i++;
      continue;
    }
    if (ch === '(') {
      stack.push({ alt: false, quant: false });
      if (pat[i + 1] === '?') {
        // Group prefix: (?: (?= (?! (?<= (?<! (?<name>
        const m = /^\(\?(?:[:=!]|<[=!]|<[A-Za-z_$][\w$]*>)/.exec(pat.slice(i));
        if (m) i += m[0].length - 1;
      }
      continue;
    }
    if (ch === '|') {
      if (stack.length) stack[stack.length - 1].alt = true;
      continue;
    }
    if (ch === ')') {
      const group = stack.pop();
      if (!group) return 'unbalanced ")"';
      const q = quantifierAt(pat, i + 1);
      if (q?.unbounded && group.alt) return 'alternation inside a quantified group';
      if (q?.unbounded && group.quant) return 'nested quantifiers';
      if (stack.length) {
        const parent = stack[stack.length - 1];
        if (q?.unbounded || group.quant) parent.quant = true;
        if (group.alt) parent.alt = true;
      }
      if (q) i += q.len;
      continue;
    }
    const q = quantifierAt(pat, i);
    if (q) {
      if (q.unbounded && stack.length) stack[stack.length - 1].quant = true;
      i += q.len - 1;
    }
  }
  return null;
}
const FORBIDDEN_ENV_GROUPS = new Set(['angelia', 'root', 'wheel']);
export const DANGEROUS_ENV_NAME_RE =
  /^(?:PATH|HOME|TMPDIR|LANG|LC_.*|IFS|SHELL|ENV|BASH_ENV|CDPATH|LD_.*|DYLD_.*|NODE_OPTIONS|NODE_PATH|PYTHON.*|PERL.*|RUBY.*|CURL_HOME|GIT_.*|ANGELIA_.*)$/i;

const TOP_KEYS = new Set([
  'version',
  'owners',
  'angelia_user',
  'workspace_dirs',
  'vault',
  'runner',
  'transport',
  'actions',
  'env_targets',
  'profiles',
  'approval_levels',
  'host_aliases',
  'money_hosts',
]);
const VAULT_KEYS = new Set([
  'backend',
  'path',
  'unlock',
  'keyfile',
  'keychain_service',
  'keychain_account',
  'keychain_readable_by_same_user',
  'kdbx_keyfile',
  'kdbx_group',
  'kdbx_cipher',
  'kdbx_kdf',
  'kdbx_max_argon2_memory_kib',
  'kdbx_max_argon2_iterations',
  'kdbx_max_argon2_parallelism',
  'kdbx_max_argon2_cost_product',
  'kdbx_remote_cost_multiplier',
  'auto_relock_minutes',
  'require_2fa_for_new_set',
  'read_only',
  'sync',
]);
const SYNC_KEYS = new Set(['kind', 'file_id', 'credentials_path', 'auto_sync_on_write', 'scope']);
const GDRIVE_SCOPE_NAMES = new Set(['drive.file', 'drive']);
const RUNNER_KEYS = new Set(['uid_user', 'uid', 'gid', 'cgroup_dir']);
const PINNED_SCRIPT_KEYS = new Set(['path', 'sha256']);
const TRANSPORT_KEYS = new Set([
  'drop_default',
  'drop_ttl_seconds',
  'tailnet_2fa_port',
  'tailscale_drop_port',
  'tailscale_reset_all',
  'daemon_systemd_unit',
  'daemon_launchd_label',
  'turn_origin_socket',
  'tailnet_origin',
  'rp_id',
  'agent_group',
  'notice_script',
]);
const ACTION_KEYS = new Set([
  'script',
  'sha256',
  'secrets',
  'inject',
  'allow_args',
  'approval',
  'timeout_seconds',
  'max_output_bytes',
  'entry_arg',
  'host_arg',
  'tab_arg',
  'approval_ttl_seconds',
  'money_in_approval_chat',
]);
const BUILTIN_ACTION_KEYS = new Set(['builtin', 'approval']);
const APPROVAL_LEVEL_KEYS = new Set(['default', 'money', 'money_tags', 'actions', 'entries', 'groups']);
const ENV_TARGET_KEYS = new Set(['path', 'keys', 'mode', 'group']);
const PROFILE_KEYS = new Set([
  'allow_secrets',
  'allow_actions',
  'allow_request',
  'accept_edits_sandboxed',
  'chats',
  'approval_chat',
]);
const APPROVAL_MODES = new Set(['auto', 'ask', 'owner-turn', 'ask-2fa']);

function assertPlainObject(val, label) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new Error(`${label} must be a mapping object`);
  }
}

function assertAllowedKeys(obj, allowed, label) {
  assertPlainObject(obj, label);
  for (const k of Object.keys(obj)) {
    assertSafeObjectKey(k, `${label} key`);
    if (!allowed.has(k)) {
      throw new Error(`unknown key "${k}" in ${label}`);
    }
  }
}

const ttlNotForLogin = (label) => `${label}.approval_ttl_seconds is not for a login or another action on any vault entry: its approval ends after 5 minutes`;

const isBuiltinAction = (raw) => Boolean(raw) && typeof raw === 'object' && Object.hasOwn(raw, 'builtin');

/** `builtin: login-browser` (Linux website login): no script; everything but the approval is fixed in the broker. */
function parseBuiltinAction(raw, label, vault) {
  if (Object.hasOwn(raw, 'approval_ttl_seconds')) throw new Error(ttlNotForLogin(label));
  assertAllowedKeys(raw, BUILTIN_ACTION_KEYS, label);
  if (raw.builtin !== LOGIN_BUILTIN) throw new Error(`${label}.builtin must be "${LOGIN_BUILTIN}"`);
  if (vault.backend !== 'kdbx') throw new Error(`${label} needs the kdbx vault backend`);
  const approval = parseApproval(raw.approval, `${label}.approval`);
  if (!approval.includes('ask') && !approval.includes('ask-2fa')) {
    throw new Error(`${label} needs approval ask or ask-2fa (any vault entry; the owner must see which one on every run)`);
  }
  return { ...LOGIN_ACTION, secrets: [...LOGIN_ACTION.secrets], allow_args: [...LOGIN_ACTION.allow_args], approval };
}

function assertIntRange(val, min, max, label) {
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new Error(`${label} must be an integer between ${min} and ${max}`);
  }
  return val;
}

export function assertValidSecretName(name, label = 'secret name') {
  if (typeof name !== 'string' || !SECRET_NAME_RE.test(name)) {
    throw new Error(`invalid ${label}: ${String(name)}`);
  }
  assertSafeObjectKey(name, label);
  return name;
}

export function parseSecretRef(ref, label = 'secret ref') {
  if (typeof ref !== 'string' || !ref.length) {
    throw new Error(`invalid ${label}: ${String(ref)}`);
  }
  const hashIdx = ref.indexOf('#');
  if (hashIdx === -1) {
    const entryName = assertValidSecretName(ref, label);
    return { ref, entryName, fieldName: null };
  }
  const entryName = ref.slice(0, hashIdx);
  const fieldName = ref.slice(hashIdx + 1);
  if (!fieldName || fieldName.includes('#')) {
    throw new Error(`invalid ${label}: ${String(ref)}`);
  }
  assertValidSecretName(entryName, label);
  if (!FIELD_NAME_RE.test(fieldName)) {
    throw new Error(`invalid field selector in ${label}: ${String(ref)}`);
  }
  assertSafeObjectKey(fieldName, `${label} field`);
  return { ref, entryName, fieldName };
}

/** Not a vault field: the broker fills `$ENTRY#AngeliaAliases?` from policy.host_aliases. */
export const ENTRY_ALIASES_FIELD = 'AngeliaAliases';
/** Not a vault field: the broker fills `$ENTRY#AngeliaPage?` with the exact page URL it read from the tab. */
export const ENTRY_PAGE_FIELD = 'AngeliaPage';

export function parseEntryRef(ref) {
  if (typeof ref !== 'string') return null;
  const m = ENTRY_REF_RE.exec(ref);
  if (!m) return null;
  return { ref, fieldName: m[1] ?? 'Password', optional: m[2] === '?' };
}

export function isEntryRef(ref) {
  return parseEntryRef(ref) !== null;
}

export function assertValidEntryTitle(title, label = 'entry title') {
  if (
    typeof title !== 'string' ||
    title.length < 1 ||
    title.length > 128 ||
    title.startsWith('$') ||
    title !== title.trim() ||
    ENTRY_TITLE_FORBIDDEN_RE.test(title)
  ) {
    throw new Error(`invalid ${label}`);
  }
  return title;
}

export function assertValidSecretRef(ref, label = 'secret ref') {
  parseSecretRef(ref, label);
  return ref;
}

export function profileAllowsSecretRef(allowSecrets, ref) {
  if (!Array.isArray(allowSecrets)) return false;
  if (allowSecrets.includes(ref)) return true;
  const { entryName, fieldName } = parseSecretRef(ref);
  return fieldName === 'Password' && allowSecrets.includes(entryName);
}

function parseUniqueNameArray(raw, validator, label) {
  if (!Array.isArray(raw)) throw new Error(`${label} must be a list`);
  const seen = new Set();
  const out = [];
  for (const item of raw) {
    const clean = validator(item, label);
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function parseApproval(raw, label) {
  if (raw === undefined) return ['ask'];
  if (typeof raw === 'string') {
    if (!APPROVAL_MODES.has(raw)) {
      throw new Error(`invalid ${label}: ${raw}`);
    }
    return [raw];
  }
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error(`${label} must be a non-empty mode or list of modes`);
  }
  const seen = new Set();
  const out = [];
  for (const m of raw) {
    if (typeof m !== 'string' || !APPROVAL_MODES.has(m)) {
      throw new Error(`invalid ${label} item: ${String(m)}`);
    }
    if (!seen.has(m)) {
      seen.add(m);
      out.push(m);
    }
  }
  if (out.includes('auto') && out.length > 1) {
    throw new Error(`${label} cannot combine "auto" with other approval gates`);
  }
  return out;
}

function parseFileMode(raw, label, defaultMode = 0o600) {
  if (raw === undefined) return defaultMode;
  let mode;
  if (typeof raw === 'string' && /^0o?[0-7]{3,4}$/.test(raw)) {
    const digits = raw.startsWith('0o') ? raw.slice(2) : raw;
    mode = Number.parseInt(digits, 8);
  } else if (Number.isInteger(raw)) {
    mode = raw;
  } else {
    throw new Error(`${label} must be an octal file mode (e.g. 0o600)`);
  }
  if (mode < 0o400 || mode > 0o640 || (mode & 0o027) !== 0) {
    throw new Error(`${label} mode 0o${mode.toString(8)} is too permissive (must disallow group-write and world access)`);
  }
  return mode;
}

function parsePinnedExecutable(raw, label) {
  assertAllowedKeys(raw, PINNED_SCRIPT_KEYS, label);
  const path = assertAbsoluteSafePath(raw.path, `${label}.path`);
  if (typeof raw.sha256 !== 'string' || !SHA256_HEX_RE.test(raw.sha256)) {
    throw new Error(`${label}.sha256 must be 64 lowercase hex chars`);
  }
  return { path, sha256: raw.sha256 };
}

export function parseAndValidatePolicy(rawText, opts = {}) {
  const forbidGit = opts.forbidGit !== false;

  const doc = parseYamlLite(rawText);
  assertAllowedKeys(doc, TOP_KEYS, 'policy');

  if (doc.version !== 1) {
    throw new Error(`unsupported policy.version: ${String(doc.version)} (expected 1)`);
  }

  let angeliaUser = 'angelia';
  if (doc.angelia_user !== undefined) {
    if (typeof doc.angelia_user !== 'string' || !UNIX_USER_RE.test(doc.angelia_user) || doc.angelia_user === 'root') {
      throw new Error(`invalid policy.angelia_user: ${String(doc.angelia_user)}`);
    }
    angeliaUser = doc.angelia_user;
  }

  const policyWorkspaceDirs = [];
  if (doc.workspace_dirs !== undefined) {
    if (!Array.isArray(doc.workspace_dirs)) throw new Error('policy.workspace_dirs must be a list');
    for (const d of doc.workspace_dirs) {
      const cleanDir = assertAbsoluteSafePath(d, 'policy.workspace_dirs[]');
      if (!policyWorkspaceDirs.includes(cleanDir)) policyWorkspaceDirs.push(cleanDir);
    }
  }
  const workspaceDirs = Array.from(new Set([...(opts.workspaceDirs ?? []), ...policyWorkspaceDirs]));

  let owners = [];
  if (doc.owners !== undefined) {
    if (!Array.isArray(doc.owners)) throw new Error('policy.owners must be a list');
    const seen = new Set();
    for (const o of doc.owners) {
      if (typeof o !== 'string' || !OWNER_RE.test(o)) {
        throw new Error(`invalid policy.owners entry: ${String(o)}`);
      }
      if (!seen.has(o)) {
        seen.add(o);
        owners.push(o);
      }
    }
  }

  if (!doc.vault) throw new Error('policy.vault is required');
  assertAllowedKeys(doc.vault, VAULT_KEYS, 'policy.vault');
  if (doc.vault.backend !== 'local-aes' && doc.vault.backend !== 'kdbx') {
    throw new Error(`invalid policy.vault.backend: ${String(doc.vault.backend)}`);
  }
  const vaultPath = assertAbsoluteSafePath(doc.vault.path, 'policy.vault.path');
  assertNotInGitOrWorkspace(vaultPath, workspaceDirs, { forbidGit });

  if (doc.vault.unlock !== 'unattended' && doc.vault.unlock !== 'sealed') {
    throw new Error(`invalid policy.vault.unlock: ${String(doc.vault.unlock)}`);
  }

  let keyfile;
  if (doc.vault.keyfile !== undefined && doc.vault.keyfile !== null) {
    keyfile = assertAbsoluteSafePath(doc.vault.keyfile, 'policy.vault.keyfile');
    assertNotInGitOrWorkspace(keyfile, workspaceDirs, { forbidGit });
  }

  const keychain = parseKeychainUnlock(doc.vault, keyfile);

  for (const kdbxKey of [
    'kdbx_keyfile',
    'kdbx_group',
    'kdbx_cipher',
    'kdbx_kdf',
    'kdbx_max_argon2_memory_kib',
    'kdbx_max_argon2_iterations',
    'kdbx_max_argon2_parallelism',
    'kdbx_max_argon2_cost_product',
    'kdbx_remote_cost_multiplier',
  ]) {
    if (doc.vault.backend !== 'kdbx' && doc.vault[kdbxKey] !== undefined) {
      throw new Error(`policy.vault.${kdbxKey} is only supported when policy.vault.backend is "kdbx"`);
    }
  }

  let kdbxKeyfile;
  if (doc.vault.kdbx_keyfile !== undefined && doc.vault.kdbx_keyfile !== null) {
    kdbxKeyfile = assertAbsoluteSafePath(doc.vault.kdbx_keyfile, 'policy.vault.kdbx_keyfile');
    assertNotInGitOrWorkspace(kdbxKeyfile, workspaceDirs, { forbidGit });
  }

  let kdbxGroup;
  if (doc.vault.kdbx_group !== undefined) {
    if (typeof doc.vault.kdbx_group !== 'string') {
      throw new Error('policy.vault.kdbx_group must be a non-empty string');
    }
    const rawGroup = doc.vault.kdbx_group;
    if (!rawGroup.length || rawGroup.length > 128) {
      throw new Error('policy.vault.kdbx_group must be between 1 and 128 characters');
    }
    if (rawGroup.includes('\0') || rawGroup.includes('\r') || rawGroup.includes('\n')) {
      throw new Error('policy.vault.kdbx_group contains forbidden control characters');
    }
    const segments = rawGroup.split('/');
    for (const seg of segments) {
      if (!seg || !seg.trim() || seg === '.' || seg === '..') {
        throw new Error(`invalid policy.vault.kdbx_group segment in "${rawGroup}"`);
      }
    }
    kdbxGroup = rawGroup;
  }

  let kdbxCipher;
  if (doc.vault.kdbx_cipher !== undefined) {
    if (doc.vault.kdbx_cipher !== 'aes-256' && doc.vault.kdbx_cipher !== 'chacha20') {
      throw new Error(`invalid policy.vault.kdbx_cipher: ${String(doc.vault.kdbx_cipher)} (expected "aes-256" or "chacha20")`);
    }
    kdbxCipher = doc.vault.kdbx_cipher;
  }

  let kdbxKdf;
  if (doc.vault.kdbx_kdf !== undefined) {
    if (doc.vault.kdbx_kdf !== 'argon2id' && doc.vault.kdbx_kdf !== 'argon2d') {
      throw new Error(`invalid policy.vault.kdbx_kdf: ${String(doc.vault.kdbx_kdf)} (expected "argon2id" or "argon2d")`);
    }
    kdbxKdf = doc.vault.kdbx_kdf;
  }

  const kdbxMaxArgon2MemoryKib = doc.vault.kdbx_max_argon2_memory_kib === undefined
    ? undefined
    : assertIntRange(doc.vault.kdbx_max_argon2_memory_kib, 64, 262144, 'policy.vault.kdbx_max_argon2_memory_kib');
  const kdbxMaxArgon2Iterations = doc.vault.kdbx_max_argon2_iterations === undefined
    ? undefined
    : assertIntRange(doc.vault.kdbx_max_argon2_iterations, 1, 64, 'policy.vault.kdbx_max_argon2_iterations');
  const kdbxMaxArgon2Parallelism = doc.vault.kdbx_max_argon2_parallelism === undefined
    ? undefined
    : assertIntRange(doc.vault.kdbx_max_argon2_parallelism, 1, 16, 'policy.vault.kdbx_max_argon2_parallelism');
  const kdbxMaxArgon2CostProduct = doc.vault.kdbx_max_argon2_cost_product === undefined
    ? undefined
    : assertIntRange(
      doc.vault.kdbx_max_argon2_cost_product,
      64,
      4194304,
      'policy.vault.kdbx_max_argon2_cost_product',
    );
  const kdbxRemoteCostMultiplier = doc.vault.kdbx_remote_cost_multiplier === undefined
    ? undefined
    : assertIntRange(doc.vault.kdbx_remote_cost_multiplier, 1, 8, 'policy.vault.kdbx_remote_cost_multiplier');

  const autoRelockMinutes = doc.vault.auto_relock_minutes === undefined
    ? 0
    : assertIntRange(doc.vault.auto_relock_minutes, 0, 43200, 'policy.vault.auto_relock_minutes');
  if (doc.vault.unlock === 'unattended' && autoRelockMinutes > 0) {
    throw new Error('policy.vault.auto_relock_minutes requires vault.unlock: "sealed" (unattended vaults cannot auto-reopen once relocked)');
  }
  // An empty value ("read_only:") is null. It must not turn a protection off, so only a key that is not there means false.
  const { read_only: readOnly = false, require_2fa_for_new_set: require2faForNewSet = false } = doc.vault;
  if (typeof readOnly !== 'boolean') {
    throw new Error('policy.vault.read_only must be boolean: true or false, not empty');
  }
  if (readOnly && doc.vault.backend !== 'kdbx') {
    throw new Error('policy.vault.read_only is only supported when policy.vault.backend is "kdbx"');
  }
  if (readOnly && doc.vault.sync !== undefined && (doc.vault.sync?.kind ?? 'none') !== 'none') {
    throw new Error('policy.vault.read_only requires vault.sync.kind: "none" (a sync pull or push writes the vault file)');
  }
  if (typeof require2faForNewSet !== 'boolean') {
    throw new Error('policy.vault.require_2fa_for_new_set must be boolean: true or false, not empty');
  }

  let sync = { kind: 'none', auto_sync_on_write: false };
  if (doc.vault.sync !== undefined) {
    assertAllowedKeys(doc.vault.sync, SYNC_KEYS, 'policy.vault.sync');
    const kind = doc.vault.sync.kind ?? 'none';
    if (kind !== 'none' && kind !== 'gdrive') {
      throw new Error(`invalid policy.vault.sync.kind: ${String(kind)}`);
    }
    if (kind === 'none') {
      if (
        doc.vault.sync.file_id !== undefined ||
        doc.vault.sync.credentials_path !== undefined ||
        doc.vault.sync.auto_sync_on_write !== undefined ||
        doc.vault.sync.scope !== undefined
      ) {
        throw new Error('policy.vault.sync.file_id, credentials_path, scope, and auto_sync_on_write require sync.kind: "gdrive"');
      }
    }
    if (kind === 'gdrive') {
      if (doc.vault.backend !== 'kdbx') {
        throw new Error('policy.vault.sync.kind: "gdrive" is only supported when policy.vault.backend is "kdbx"');
      }
      const trimmedFileId = typeof doc.vault.sync.file_id === 'string' ? doc.vault.sync.file_id.trim() : '';
      if (!trimmedFileId || !GDRIVE_FILE_ID_RE.test(trimmedFileId)) {
        throw new Error('policy.vault.sync.file_id must be a valid Google Drive file ID (8..128 [A-Za-z0-9_-] chars)');
      }
      const credentialsPath = assertAbsoluteSafePath(
        doc.vault.sync.credentials_path,
        'policy.vault.sync.credentials_path',
      );
      assertNotInGitOrWorkspace(credentialsPath, workspaceDirs, { forbidGit });
      const autoSyncOnWrite = doc.vault.sync.auto_sync_on_write ?? false;
      if (typeof autoSyncOnWrite !== 'boolean') {
        throw new Error('policy.vault.sync.auto_sync_on_write must be boolean');
      }
      const rawScope = doc.vault.sync.scope ?? 'drive.file';
      if (typeof rawScope !== 'string' || !GDRIVE_SCOPE_NAMES.has(rawScope)) {
        throw new Error(`invalid policy.vault.sync.scope: ${String(rawScope)} (expected "drive.file" or "drive")`);
      }
      sync = {
        kind: 'gdrive',
        file_id: trimmedFileId,
        credentials_path: credentialsPath,
        auto_sync_on_write: autoSyncOnWrite,
        scope: rawScope,
      };
    }
  }

  const vault = {
    backend: doc.vault.backend,
    path: vaultPath,
    unlock: doc.vault.unlock,
    ...(keyfile ? { keyfile } : {}),
    ...keychain,
    ...(kdbxKeyfile ? { kdbx_keyfile: kdbxKeyfile } : {}),
    ...(kdbxGroup !== undefined ? { kdbx_group: kdbxGroup } : {}),
    ...(kdbxCipher !== undefined ? { kdbx_cipher: kdbxCipher } : {}),
    ...(kdbxKdf !== undefined ? { kdbx_kdf: kdbxKdf } : {}),
    ...(kdbxMaxArgon2MemoryKib !== undefined ? { kdbx_max_argon2_memory_kib: kdbxMaxArgon2MemoryKib } : {}),
    ...(kdbxMaxArgon2Iterations !== undefined ? { kdbx_max_argon2_iterations: kdbxMaxArgon2Iterations } : {}),
    ...(kdbxMaxArgon2Parallelism !== undefined ? { kdbx_max_argon2_parallelism: kdbxMaxArgon2Parallelism } : {}),
    ...(kdbxMaxArgon2CostProduct !== undefined ? { kdbx_max_argon2_cost_product: kdbxMaxArgon2CostProduct } : {}),
    ...(kdbxRemoteCostMultiplier !== undefined ? { kdbx_remote_cost_multiplier: kdbxRemoteCostMultiplier } : {}),
    auto_relock_minutes: autoRelockMinutes,
    require_2fa_for_new_set: require2faForNewSet,
    read_only: readOnly,
    sync,
  };

  let runner = {};
  if (doc.runner !== undefined) {
    assertAllowedKeys(doc.runner, RUNNER_KEYS, 'policy.runner');
    if (doc.runner.uid_user !== undefined) {
      if (typeof doc.runner.uid_user !== 'string' || !UNIX_USER_RE.test(doc.runner.uid_user) || doc.runner.uid_user === 'root') {
        throw new Error(`invalid policy.runner.uid_user: ${String(doc.runner.uid_user)}`);
      }
    }
    if (doc.runner.uid !== undefined) {
      if (!Number.isInteger(doc.runner.uid) || doc.runner.uid <= 0) {
        throw new Error(`policy.runner.uid must be a non-root positive integer (got ${String(doc.runner.uid)})`);
      }
    }
    if (doc.runner.gid !== undefined) {
      if (!Number.isInteger(doc.runner.gid) || doc.runner.gid <= 0) {
        throw new Error(`policy.runner.gid must be a non-root positive integer (got ${String(doc.runner.gid)})`);
      }
    }
    if (doc.runner.uid !== undefined && doc.runner.uid_user === undefined && doc.runner.gid === undefined) {
      throw new Error('policy.runner.gid is required when policy.runner.uid is set without uid_user');
    }
    let cgroupDir;
    if (doc.runner.cgroup_dir !== undefined) {
      cgroupDir = assertAbsoluteSafePath(doc.runner.cgroup_dir, 'policy.runner.cgroup_dir');
    }
    runner = {
      ...(doc.runner.uid_user !== undefined ? { uid_user: doc.runner.uid_user } : {}),
      ...(doc.runner.uid !== undefined ? { uid: doc.runner.uid } : {}),
      ...(doc.runner.gid !== undefined ? { gid: doc.runner.gid } : {}),
      ...(cgroupDir !== undefined ? { cgroup_dir: cgroupDir } : {}),
    };
  }

  let transport = {
    drop_default: 'tailscale',
    drop_ttl_seconds: 600,
    tailnet_2fa_port: 9443,
    tailscale_drop_port: 8443,
    tailscale_reset_all: false,
    agent_group: 'angelia',
  };
  if (doc.transport !== undefined) {
    assertAllowedKeys(doc.transport, TRANSPORT_KEYS, 'policy.transport');
    const dropDefault = doc.transport.drop_default ?? 'tailscale';
    if (!['localhost', 'tailscale', 'cloudflared'].includes(dropDefault)) {
      throw new Error(`invalid policy.transport.drop_default: ${String(dropDefault)}`);
    }
    const dropTtl = doc.transport.drop_ttl_seconds === undefined
      ? 600
      : assertIntRange(doc.transport.drop_ttl_seconds, 60, 900, 'policy.transport.drop_ttl_seconds');
    const port = doc.transport.tailnet_2fa_port === undefined
      ? 9443
      : assertIntRange(doc.transport.tailnet_2fa_port, 1, 65535, 'policy.transport.tailnet_2fa_port');
    const tailscaleDropPort = doc.transport.tailscale_drop_port === undefined
      ? (port === 8443 ? 8444 : 8443)
      : assertIntRange(doc.transport.tailscale_drop_port, 1, 65535, 'policy.transport.tailscale_drop_port');
    if (tailscaleDropPort === port) {
      throw new Error('policy.transport.tailscale_drop_port must differ from policy.transport.tailnet_2fa_port');
    }
    const tailscaleResetAll = doc.transport.tailscale_reset_all ?? false;
    if (typeof tailscaleResetAll !== 'boolean') {
      throw new Error('policy.transport.tailscale_reset_all must be boolean');
    }
    let turnOriginSocket;
    if (doc.transport.turn_origin_socket !== undefined) {
      turnOriginSocket = assertAbsoluteSafePath(doc.transport.turn_origin_socket, 'policy.transport.turn_origin_socket');
    }
    let daemonSystemdUnit;
    if (doc.transport.daemon_systemd_unit !== undefined) {
      if (typeof doc.transport.daemon_systemd_unit !== 'string' || !SYSTEMD_UNIT_RE.test(doc.transport.daemon_systemd_unit)) {
        throw new Error(`invalid policy.transport.daemon_systemd_unit: ${String(doc.transport.daemon_systemd_unit)}`);
      }
      daemonSystemdUnit = doc.transport.daemon_systemd_unit;
    }
    if (doc.transport.daemon_launchd_label !== undefined) {
      throw new Error('policy.transport.daemon_launchd_label is removed: macOS runs Mode A (mode: "local"), not the separate-user broker');
    }
    let tailnetOrigin;
    if (doc.transport.tailnet_origin !== undefined) {
      const parsedOrigin = new URL(String(doc.transport.tailnet_origin));
      const isLoopback = ['localhost', '127.0.0.1', '[::1]'].includes(parsedOrigin.hostname);
      if (parsedOrigin.protocol !== 'https:' && !(parsedOrigin.protocol === 'http:' && isLoopback)) {
        throw new Error('policy.transport.tailnet_origin must use https: (http: is allowed only for loopback)');
      }
      tailnetOrigin = parsedOrigin.origin;
    }
    let rpId;
    if (doc.transport.rp_id !== undefined) {
      if (typeof doc.transport.rp_id !== 'string' || !rpIdValid(doc.transport.rp_id)) {
        throw new Error(`invalid policy.transport.rp_id: ${String(doc.transport.rp_id)}`);
      }
      rpId = doc.transport.rp_id;
    }
    let agentGroup = 'angelia';
    if (doc.transport.agent_group !== undefined) {
      if (typeof doc.transport.agent_group !== 'string' || !UNIX_USER_RE.test(doc.transport.agent_group) || doc.transport.agent_group === 'root' || doc.transport.agent_group === 'wheel') {
        throw new Error(`invalid policy.transport.agent_group: ${String(doc.transport.agent_group)}`);
      }
      agentGroup = doc.transport.agent_group;
    }
    let noticeScript;
    if (doc.transport.notice_script !== undefined) {
      noticeScript = parsePinnedExecutable(doc.transport.notice_script, 'policy.transport.notice_script');
      if (workspaceDirs.length > 0) {
        assertNotInGitOrWorkspace(noticeScript.path, workspaceDirs, { forbidGit: false });
      }
    }
    transport = {
      drop_default: dropDefault,
      drop_ttl_seconds: dropTtl,
      tailnet_2fa_port: port,
      tailscale_drop_port: tailscaleDropPort,
      tailscale_reset_all: tailscaleResetAll,
      agent_group: agentGroup,
      ...(daemonSystemdUnit ? { daemon_systemd_unit: daemonSystemdUnit } : {}),
      ...(turnOriginSocket ? { turn_origin_socket: turnOriginSocket } : {}),
      ...(tailnetOrigin ? { tailnet_origin: tailnetOrigin } : {}),
      ...(rpId ? { rp_id: rpId } : {}),
      ...(noticeScript ? { notice_script: noticeScript } : {}),
    };
  }

  const actions = Object.create(null);
  // "actions:" with nothing under it (the last one was taken out) is no action.
  if (doc.actions !== undefined && doc.actions !== null) {
    assertPlainObject(doc.actions, 'policy.actions');
    for (const actionName of Object.keys(doc.actions)) {
      assertSafeObjectKey(actionName, 'action name');
      if (!ACTION_NAME_RE.test(actionName)) {
        throw new Error(`invalid action name: ${actionName}`);
      }
      const rawAction = doc.actions[actionName];
      if (isBuiltinAction(rawAction)) {
        Object.defineProperty(actions, actionName, {
          value: parseBuiltinAction(rawAction, `policy.actions.${actionName}`, doc.vault), enumerable: true, writable: false, configurable: false,
        });
        continue;
      }
      assertAllowedKeys(rawAction, ACTION_KEYS, `policy.actions.${actionName}`);
      const script = assertAbsoluteSafePath(rawAction.script, `policy.actions.${actionName}.script`);
      if (workspaceDirs.length > 0) {
        assertNotInGitOrWorkspace(script, workspaceDirs, { forbidGit: false });
      }
      if (typeof rawAction.sha256 !== 'string' || !SHA256_HEX_RE.test(rawAction.sha256)) {
        throw new Error(`policy.actions.${actionName}.sha256 must be 64 lowercase hex chars`);
      }
      let entryArg = null;
      if (rawAction.entry_arg !== undefined) {
        entryArg = assertIntRange(rawAction.entry_arg, 0, 63, `policy.actions.${actionName}.entry_arg`);
      }
      let hostArg = null;
      if (rawAction.host_arg !== undefined) {
        hostArg = assertIntRange(rawAction.host_arg, 0, 63, `policy.actions.${actionName}.host_arg`);
        if (entryArg === null) throw new Error(`policy.actions.${actionName}.host_arg needs entry_arg`);
        if (hostArg === entryArg) throw new Error(`policy.actions.${actionName}.host_arg must differ from entry_arg`);
      }
      let tabArg = null;
      if (rawAction.tab_arg !== undefined) {
        tabArg = assertIntRange(rawAction.tab_arg, 0, 63, `policy.actions.${actionName}.tab_arg`);
        if (hostArg === null) throw new Error(`policy.actions.${actionName}.tab_arg needs host_arg`);
        if (tabArg === entryArg || tabArg === hostArg) throw new Error(`policy.actions.${actionName}.tab_arg must differ from entry_arg and host_arg`);
      }
      const validateRef = (ref, label) => {
        if (typeof ref === 'string' && ref.startsWith('$')) {
          if (!isEntryRef(ref)) throw new Error(`invalid ${label}: ${ref}`);
          if (entryArg === null) throw new Error(`${label} "${ref}" needs entry_arg`);
          return ref;
        }
        return assertValidSecretRef(ref, label);
      };
      const secrets = rawAction.secrets === undefined
        ? []
        : parseUniqueNameArray(rawAction.secrets, validateRef, `policy.actions.${actionName}.secrets`);
      const entryRefs = secrets.filter((r) => isEntryRef(r));
      if (entryArg !== null) {
        if (doc.vault.backend !== 'kdbx') {
          throw new Error(`policy.actions.${actionName}.entry_arg needs the kdbx vault backend`);
        }
        if (entryRefs.length === 0) {
          throw new Error(`policy.actions.${actionName}.entry_arg needs at least one "$ENTRY" ref in secrets`);
        }
        const seenFields = new Set();
        for (const r of entryRefs) {
          const { fieldName: f, optional } = parseEntryRef(r);
          if (f === ENTRY_ALIASES_FIELD && !optional) throw new Error(`policy.actions.${actionName}.secrets must name "$ENTRY#${f}?" with the "?"`);
          if (f === ENTRY_ALIASES_FIELD && hostArg === null) throw new Error(`policy.actions.${actionName}.secrets "$ENTRY#${f}?" needs host_arg (the broker must check and show the page host)`);
          if (seenFields.has(f)) throw new Error(`policy.actions.${actionName}.secrets names $ENTRY field "${f}" twice`);
          seenFields.add(f);
          if (f === ENTRY_PAGE_FIELD && (!optional || tabArg === null)) throw new Error(`policy.actions.${actionName}.secrets must name "$ENTRY#${f}?" with the "?", and it needs tab_arg`);
        }
        if (tabArg !== null && !seenFields.has(ENTRY_PAGE_FIELD)) {
          throw new Error(`policy.actions.${actionName}.tab_arg needs "$ENTRY#${ENTRY_PAGE_FIELD}?" in secrets (the script must check the exact page)`);
        }
      }
      if (doc.vault.backend === 'local-aes') {
        for (const sRef of secrets) {
          const { fieldName } = parseSecretRef(sRef);
          if (fieldName !== null && fieldName !== 'Password' && fieldName !== 'Notes') {
            throw new Error(
              `policy.actions.${actionName}.secrets "${sRef}" uses field "${fieldName}", which is not supported by local-aes backend (only Password and Notes exist)`,
            );
          }
        }
      }
      const inject = rawAction.inject ?? 'fd';
      if (!['stdin', 'fd', 'env'].includes(inject)) {
        throw new Error(`invalid policy.actions.${actionName}.inject: ${String(inject)}`);
      }
      if (entryArg !== null && inject === 'env') {
        throw new Error(`policy.actions.${actionName}.entry_arg requires inject: "stdin" or "fd" (not "env")`);
      }
      if (inject === 'env') {
        for (const sRef of secrets) {
          const { fieldName } = parseSecretRef(sRef);
          if (fieldName !== null) {
            throw new Error(
              `policy.actions.${actionName}.secrets "${sRef}" uses a "#field" selector, which requires inject: "stdin" or "fd" (not "env")`,
            );
          }
          if (DANGEROUS_ENV_NAME_RE.test(sRef)) {
            throw new Error(`policy.actions.${actionName}.secrets "${sRef}" is not allowed with inject: env`);
          }
        }
      }
      const allowArgs = [];
      if (rawAction.allow_args !== undefined) {
        if (!Array.isArray(rawAction.allow_args) || rawAction.allow_args.length > 32) {
          throw new Error(`policy.actions.${actionName}.allow_args must be an array of at most 32 patterns`);
        }
        for (const pat of rawAction.allow_args) {
          if (typeof pat !== 'string' || !pat.length || pat.length > 256) {
            throw new Error(`invalid allow_args pattern in ${actionName}`);
          }
          if (NESTED_QUANTIFIER_RE.test(pat)) {
            throw new Error(`allow_args pattern in ${actionName} contains unsafe nested quantifiers: ${pat}`);
          }
          const unsafe = unsafeRegexReason(pat);
          if (unsafe) {
            throw new Error(`allow_args pattern in ${actionName} is unsafe (${unsafe}): ${pat}`);
          }
          try {
            new RegExp(`^(?:${pat})$`);
          } catch (err) {
            throw new Error(`invalid allow_args regex "${pat}" in ${actionName}: ${err.message}`);
          }
          allowArgs.push(pat);
        }
      }
      const approval = parseApproval(rawAction.approval, `policy.actions.${actionName}.approval`);
      if (entryArg !== null) {
        if (allowArgs.length === 0) {
          throw new Error(`policy.actions.${actionName}.entry_arg needs allow_args (the entry name is an argument)`);
        }
        if (!approval.includes('ask') && !approval.includes('ask-2fa')) {
          throw new Error(`policy.actions.${actionName}.entry_arg needs approval ask or ask-2fa (any vault entry; the owner must see which one on every run)`);
        }
      }
      const timeoutSeconds = rawAction.timeout_seconds === undefined
        ? 60
        : assertIntRange(rawAction.timeout_seconds, 1, 3600, `policy.actions.${actionName}.timeout_seconds`);
      const maxOutputBytes = rawAction.max_output_bytes === undefined
        ? 65536
        : assertIntRange(rawAction.max_output_bytes, 1024, 1048576, `policy.actions.${actionName}.max_output_bytes`);
      // How long the owner has to answer. Without it: 5 minutes (CHALLENGE_TTL_MS).
      let approvalTtl = null;
      if (Object.hasOwn(rawAction, 'approval_ttl_seconds')) {
        if (entryArg !== null) throw new Error(ttlNotForLogin(`policy.actions.${actionName}`));
        approvalTtl = assertIntRange(rawAction.approval_ttl_seconds, 60, 43200, `policy.actions.${actionName}.approval_ttl_seconds`);
      }
      // The policy's yes to asking about money in a chat that others read, for this one script.
      const moneyInChat = rawAction.money_in_approval_chat;
      if (Object.hasOwn(rawAction, 'money_in_approval_chat')) {
        const label = `policy.actions.${actionName}.money_in_approval_chat`;
        if (typeof moneyInChat !== 'boolean') throw new Error(`${label} must be true or false`);
        if (entryArg !== null) throw new Error(`${label} is only for a pinned script without entry_arg: a login to a bank, card or broker is always asked in the private chat`);
      }

      Object.defineProperty(actions, actionName, {
        value: {
          script,
          sha256: rawAction.sha256,
          secrets,
          inject,
          allow_args: allowArgs,
          approval,
          timeout_seconds: timeoutSeconds,
          max_output_bytes: maxOutputBytes,
          entry_arg: entryArg,
          host_arg: hostArg,
          tab_arg: tabArg,
          ...(approvalTtl !== null ? { approval_ttl_seconds: approvalTtl } : {}),
          ...(moneyInChat ? { money_in_approval_chat: true } : {}),
        },
        enumerable: true,
        writable: false,
        configurable: false,
      });
    }
  }

  const envTargets = Object.create(null);
  if (doc.env_targets !== undefined) {
    assertPlainObject(doc.env_targets, 'policy.env_targets');
    for (const targetName of Object.keys(doc.env_targets)) {
      assertSafeObjectKey(targetName, 'env_target name');
      if (!TARGET_NAME_RE.test(targetName)) {
        throw new Error(`invalid env_target name: ${targetName}`);
      }
      const rawTarget = doc.env_targets[targetName];
      assertAllowedKeys(rawTarget, ENV_TARGET_KEYS, `policy.env_targets.${targetName}`);
      const targetPath = assertAbsoluteSafePath(rawTarget.path, `policy.env_targets.${targetName}.path`);
      assertNotInGitOrWorkspace(targetPath, workspaceDirs, { forbidGit });
      const keys = parseUniqueNameArray(
        rawTarget.keys,
        (k) => {
          if (typeof k !== 'string' || !POSIX_ENV_KEY_RE.test(k) || DANGEROUS_ENV_NAME_RE.test(k)) {
            throw new Error(`invalid env_targets key name: ${String(k)}`);
          }
          return k;
        },
        `policy.env_targets.${targetName}.keys`,
      );
      if (keys.length === 0) {
        throw new Error(`policy.env_targets.${targetName}.keys must not be empty`);
      }
      if (rawTarget.group !== undefined) {
        if (typeof rawTarget.group !== 'string' || !UNIX_USER_RE.test(rawTarget.group)) {
          throw new Error(`invalid policy.env_targets.${targetName}.group`);
        }
        const lowered = rawTarget.group.toLowerCase();
        if (FORBIDDEN_ENV_GROUPS.has(lowered) || lowered === angeliaUser.toLowerCase() || lowered === transport.agent_group.toLowerCase()) {
          throw new Error(`policy.env_targets.${targetName}.group "${rawTarget.group}" is forbidden (cannot expose env target to agent or root group)`);
        }
      }
      const mode = parseFileMode(
        rawTarget.mode,
        `policy.env_targets.${targetName}.mode`,
        rawTarget.group ? 0o640 : 0o600,
      );
      Object.defineProperty(envTargets, targetName, {
        value: {
          path: targetPath,
          keys,
          mode,
          ...(rawTarget.group ? { group: rawTarget.group } : {}),
        },
        enumerable: true,
        writable: false,
        configurable: false,
      });
    }
  }

  const profiles = Object.create(null);
  const claimedChats = new Map();
  if (doc.profiles !== undefined) {
    assertPlainObject(doc.profiles, 'policy.profiles');
    for (const profileName of Object.keys(doc.profiles)) {
      assertSafeObjectKey(profileName, 'profile name');
      if (!PROFILE_NAME_RE.test(profileName)) {
        throw new Error(`invalid profile name: ${profileName}`);
      }
      const rawProf = doc.profiles[profileName];
      assertAllowedKeys(rawProf, PROFILE_KEYS, `policy.profiles.${profileName}`);
      const allowSecrets = rawProf.allow_secrets === undefined
        ? []
        : parseUniqueNameArray(rawProf.allow_secrets, assertValidSecretRef, `policy.profiles.${profileName}.allow_secrets`);
      if (doc.vault.backend === 'local-aes') {
        for (const sRef of allowSecrets) {
          const { fieldName } = parseSecretRef(sRef);
          if (fieldName !== null && fieldName !== 'Password' && fieldName !== 'Notes') {
            throw new Error(
              `policy.profiles.${profileName}.allow_secrets "${sRef}" uses field "${fieldName}", which is not supported by local-aes backend (only Password and Notes exist)`,
            );
          }
        }
      }
      const allowActions = rawProf.allow_actions === undefined
        ? []
        : parseUniqueNameArray(rawProf.allow_actions, (a, lbl) => {
          if (typeof a !== 'string' || !ACTION_NAME_RE.test(a)) {
            throw new Error(`invalid action name in ${lbl}: ${String(a)}`);
          }
          if (!Object.hasOwn(actions, a)) {
            throw new Error(`policy.profiles.${profileName}.allow_actions references unknown action "${a}"`);
          }
          return a;
        }, `policy.profiles.${profileName}.allow_actions`);
      const allowRequest = rawProf.allow_request ?? false;
      if (typeof allowRequest !== 'boolean') {
        throw new Error(`policy.profiles.${profileName}.allow_request must be boolean`);
      }
      const acceptEditsSandboxed = rawProf.accept_edits_sandboxed ?? false;
      if (typeof acceptEditsSandboxed !== 'boolean') {
        throw new Error(`policy.profiles.${profileName}.accept_edits_sandboxed must be boolean`);
      }
      const chats = rawProf.chats === undefined
        ? []
        : parseUniqueNameArray(rawProf.chats, (c, lbl) => {
          if (typeof c !== 'string' || !CHAT_KEY_RE.test(c)) {
            throw new Error(`invalid chat key in ${lbl}: ${String(c)}`);
          }
          const prevOwner = claimedChats.get(c);
          if (prevOwner && prevOwner !== profileName) {
            throw new Error(`chat key "${c}" cannot belong to multiple profiles (${prevOwner}, ${profileName})`);
          }
          claimedChats.set(c, profileName);
          return c;
        }, `policy.profiles.${profileName}.chats`);
      // Where its requests are asked, in place of the owner's private chat. Here and not in the routing table: only
      // who may write the policy can move approvals, never an agent and no command of the chat.
      const approvalChat = rawProf.approval_chat;
      if (Object.hasOwn(rawProf, 'approval_chat')) {
        const label = `policy.profiles.${profileName}.approval_chat`;
        if (!chats.includes(approvalChat)) throw new Error(`${label} must be one of its own chats (policy.profiles.${profileName}.chats)`);
        if (/@(?:broadcast|newsletter)$/.test(approvalChat)) throw new Error(`${label} cannot be a broadcast or a channel`);
        if (transport.notice_script) throw new Error(`${label} does not work with transport.notice_script (only Angelia can take the answer)`);
      }
      Object.defineProperty(profiles, profileName, {
        value: {
          allow_secrets: allowSecrets,
          allow_actions: allowActions,
          allow_request: allowRequest,
          accept_edits_sandboxed: acceptEditsSandboxed,
          chats,
          ...(approvalChat ? { approval_chat: approvalChat } : {}),
        },
        enumerable: true,
        writable: false,
        configurable: false,
      });
    }
  }

  const approvalLevels = parseApprovalLevels(doc.approval_levels, actions);
  // A yes that may come hours later is for one run of what the message shows, never for a time.
  for (const [name, level] of Object.entries(approvalLevels?.actions ?? {})) {
    if (level.level === 'window' && actions[name].approval_ttl_seconds) throw new Error(`policy.approval_levels.actions.${name} cannot be a window: the action has approval_ttl_seconds, so each run needs its own yes (use every or 2fa)`);
  }
  const hostAliases = parseHostAliases(doc.host_aliases);
  const moneyHosts = parseMoneyHosts(doc.money_hosts);

  return {
    version: 1,
    approval_levels: approvalLevels,
    ...(hostAliases ? { host_aliases: hostAliases } : {}),
    ...(moneyHosts ? { money_hosts: moneyHosts } : {}),
    owners,
    angelia_user: angeliaUser,
    workspace_dirs: policyWorkspaceDirs,
    vault,
    runner,
    transport,
    actions,
    env_targets: envTargets,
    profiles,
  };
}

/**
 * Automatic unlock from a login-Keychain item (macOS Mode A). `keychain_readable_by_same_user: true`
 * is the owner's opt-in and names the price; without it the plugin refuses keychain_service.
 * @returns {{ keychain_service?: string, keychain_account?: string, keychain_readable_by_same_user?: boolean }}
 */
function parseKeychainUnlock(v, keyfile) {
  const service = v.keychain_service ?? null;
  const account = v.keychain_account ?? null;
  const optIn = v.keychain_readable_by_same_user ?? false;
  if (typeof optIn !== 'boolean') throw new Error('policy.vault.keychain_readable_by_same_user must be boolean');
  // Item names as the security tool takes them: printable text, no leading dash.
  const valid = (s) => typeof s === 'string' && /^[^\p{Cc}\p{Cf}\p{Cs}]{1,128}$/u.test(s) && !s.startsWith('-') && s === s.trim();
  if (service === null) {
    if (account !== null || optIn) throw new Error('policy.vault.keychain_account and keychain_readable_by_same_user need vault.keychain_service');
    return {};
  }
  if (!valid(service)) throw new Error('invalid policy.vault.keychain_service');
  if (account !== null && !valid(account)) throw new Error('invalid policy.vault.keychain_account');
  if (keyfile) throw new Error('policy.vault.keychain_service and policy.vault.keyfile are mutually exclusive');
  if (optIn) {
    if (account === null) throw new Error('policy.vault.keychain_service needs vault.keychain_account');
    if (v.backend !== 'kdbx') throw new Error('policy.vault.keychain_service needs vault.backend: "kdbx"');
    if (v.unlock !== 'sealed') throw new Error('policy.vault.keychain_service needs vault.unlock: "sealed" (the vault stays locked when the Keychain read fails)');
    if ((v.sync?.kind ?? 'none') !== 'none') throw new Error('policy.vault.keychain_service needs vault.sync.kind: "none"');
    if ((v.auto_relock_minutes ?? 0) !== 0) {
      throw new Error('policy.vault.keychain_service does not go with vault.auto_relock_minutes: the key stays in the Keychain, so an idle relock only makes the owner type the password again');
    }
  }
  return {
    keychain_service: service,
    ...(account !== null ? { keychain_account: account } : {}),
    keychain_readable_by_same_user: optIn,
  };
}

const MAX_HOST_ALIASES = 16;

/** `host_aliases: {"<exact entry title>": [domain, ...]}`; titles in NFC. */
function parseHostAliases(raw) {
  if (raw === undefined || raw === null) return null;
  assertPlainObject(raw, 'policy.host_aliases');
  const out = Object.create(null);
  for (const key of Object.keys(raw)) {
    assertSafeObjectKey(key, 'policy.host_aliases key');
    const title = assertValidEntryTitle(key, `policy.host_aliases title "${key}"`).normalize('NFC');
    if (title === AUTO_ENTRY || Object.hasOwn(out, title)) throw new Error(`invalid policy.host_aliases title "${key}"`);
    const list = raw[key];
    if (!Array.isArray(list) || list.length === 0 || list.length > MAX_HOST_ALIASES) {
      throw new Error(`policy.host_aliases "${key}" must be a list of 1 to ${MAX_HOST_ALIASES} domains`);
    }
    out[title] = list.map((d) => {
      const h = typeof d === 'string' ? normAliasDomain(d) : null;
      if (!h) throw new Error(`invalid policy.host_aliases domain for "${key}": ${String(d)} (a plain ASCII domain, not a public suffix)`);
      return h;
    });
  }
  return out;
}

const MAX_MONEY_HOSTS = 64;

/** `money_hosts: [domain, ...]`: more bank, card or broker sites, each with its subdomains. */
function parseMoneyHosts(raw) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw) || raw.length > MAX_MONEY_HOSTS) throw new Error(`policy.money_hosts must be a list of at most ${MAX_MONEY_HOSTS} domains`);
  return raw.map((d) => {
    const h = typeof d === 'string' ? normAliasDomain(d) : null;
    if (!h) throw new Error(`invalid policy.money_hosts domain: ${String(d)} (a plain ASCII domain, not a public suffix)`);
    return h;
  });
}

const LEVEL_ENTRY_KEY_MAX = 257;

function parseApprovalLevels(raw, actions) {
  if (raw === undefined || raw === null) return null;
  assertAllowedKeys(raw, APPROVAL_LEVEL_KEYS, 'policy.approval_levels');
  const lvl = (v, label) => Object.freeze(parseApprovalLevel(v, label));
  const out = {
    default: lvl(raw.default === undefined ? 'window:8h' : raw.default, 'policy.approval_levels.default'),
    money: lvl(raw.money === undefined ? 'every' : raw.money, 'policy.approval_levels.money'),
    money_tags: [...DEFAULT_MONEY_TAGS],
    actions: Object.create(null),
    entries: Object.create(null),
    groups: Object.create(null),
  };
  if (raw.money_tags !== undefined) {
    out.money_tags = parseUniqueNameArray(raw.money_tags, (t, label) => {
      if (typeof t !== 'string' || !/^[^\p{Cc}\p{Cf},]{1,64}$/u.test(t) || t !== t.trim()) throw new Error(`invalid ${label} item: ${String(t)}`);
      return t;
    }, 'policy.approval_levels.money_tags');
  }
  const mapOf = (obj, label, checkKey) => {
    const res = Object.create(null);
    if (obj === undefined) return res;
    assertPlainObject(obj, label);
    for (const k of Object.keys(obj)) {
      assertSafeObjectKey(k, `${label} key`);
      checkKey(k);
      res[k] = lvl(obj[k], `${label}.${k}`);
    }
    return res;
  };
  out.actions = mapOf(raw.actions, 'policy.approval_levels.actions', (k) => {
    if (!Object.hasOwn(actions, k)) throw new Error(`policy.approval_levels.actions names unknown action "${k}"`);
  });
  const textKey = (label) => (k) => {
    if (k.length < 1 || k.length > LEVEL_ENTRY_KEY_MAX || k !== k.trim() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}#]/u.test(k)) {
      throw new Error(`invalid ${label} key: ${k}`);
    }
  };
  out.entries = mapOf(raw.entries, 'policy.approval_levels.entries', textKey('policy.approval_levels.entries'));
  out.groups = mapOf(raw.groups, 'policy.approval_levels.groups', textKey('policy.approval_levels.groups'));
  return Object.freeze(out);
}

function rpIdValid(s) {
  return (
    typeof s === 'string' &&
    s.length > 0 &&
    s.length <= 253 &&
    !/^\d+(?:\.\d+){3}$/.test(s) &&
    /^[a-zA-Z0-9.-]+$/.test(s)
  );
}

export function loadPolicy(policyPath, opts = {}) {
  assertAbsoluteSafePath(policyPath, 'policyPath');
  assertNotInGitOrWorkspace(policyPath, opts.workspaceDirs ?? [], { forbidGit: opts.forbidGit !== false });
  const enforceOwnership = opts.enforceOwnership !== false;
  const defaultUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  const allowedOwnerUids = opts.allowedOwnerUids ?? (enforceOwnership ? [0] : [defaultUid]);
  if (enforceOwnership) {
    verifyParentDirSafe(dirname(policyPath), {
      allowedOwnerUids,
      rejectGroupOrWorldWritable: true,
    });
  }
  const { bytes } = readFileSafe(policyPath, {
    maxBytes: 256 * 1024,
    allowedOwnerUids: enforceOwnership ? allowedOwnerUids : undefined,
    rejectGroupWrite: enforceOwnership,
    rejectWorldAccess: enforceOwnership,
  });
  const parsed = parseAndValidatePolicy(bytes.toString('utf8'), opts);
  if (parsed.workspace_dirs.length > 0) {
    assertNotInGitOrWorkspace(policyPath, parsed.workspace_dirs, { forbidGit: opts.forbidGit !== false });
  }
  return parsed;
}

export function getProfilePolicy(policy, profileName) {
  if (typeof profileName !== 'string' || !Object.hasOwn(policy.profiles, profileName)) {
    return null;
  }
  return policy.profiles[profileName];
}

export function profileForPolicyChat(policy, chatKey) {
  if (!policy?.profiles || typeof chatKey !== 'string' || !chatKey) return null;
  for (const name of Object.keys(policy.profiles)) {
    if (Array.isArray(policy.profiles[name]?.chats) && policy.profiles[name].chats.includes(chatKey)) {
      return name;
    }
  }
  return null;
}

export function listForProfile(policy, profileName, vaultSecretNames = null) {
  const prof = getProfilePolicy(policy, profileName);
  if (!prof) {
    return {
      allowed: false,
      secrets: [],
      actions: [],
      allow_request: false,
    };
  }
  const existingSet = vaultSecretNames ? new Set(vaultSecretNames) : null;
  const secrets = prof.allow_secrets.map((name) => ({
    name,
    ...(existingSet ? { present: existingSet.has(parseSecretRef(name).entryName) } : {}),
  }));
  const actions = prof.allow_actions.map((name) => {
    const act = policy.actions[name];
    return {
      name,
      approval: [...act.approval],
      allow_args_count: act.allow_args.length,
      timeout_seconds: act.timeout_seconds,
    };
  });
  return {
    allowed: true,
    secrets,
    actions,
    allow_request: prof.allow_request,
  };
}
