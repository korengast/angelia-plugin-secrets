// Owner-only policy edits (/secret policy ...). The edit works on the raw YAML document, writes it
// back in a plain block form that yaml-lite reads to the same document (checked), and the caller
// validates the result with the normal policy parser before anything is written.
//
// An edit never adds an action, never changes a script path or a sha256 pin, and never touches
// owners, vault, runner, transport, env targets, chats or approval chats: only approval levels, profile grants,
// and removal of an action.

import { isDeepStrictEqual } from 'node:util';
import { TWO_FACTOR_OFF, timeLeft } from './approval-text.mjs';
import { parseApprovalLevel } from './entry-select.mjs';
import { pageCheckState } from './login-script.mjs';
import { parseYamlLite } from './yaml-lite.mjs';

const PLAIN_KEY_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;
const NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const SECRET_REF_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}(?:#[A-Za-z][A-Za-z0-9_-]{0,63})?$/;
const LEVEL_KINDS = new Set(['action', 'entry', 'group', 'default', 'money']);
const UNSET = new Set(['unset', 'inherit', 'rm']);
const FORBIDDEN_NAMES = new Set(['__proto__', 'constructor', 'prototype']);
// Top-level order of a written file (unknown keys keep their place after these).
const TOP_ORDER = ['version', 'owners', 'angelia_user', 'workspace_dirs', 'vault', 'runner', 'transport', 'approval_levels', 'host_aliases', 'money_hosts', 'actions', 'env_targets', 'profiles'];

function fmtKey(k) {
  return PLAIN_KEY_RE.test(k) && !['true', 'false', 'null', '~'].includes(k) && !/^-?[0-9]/.test(k) ? k : JSON.stringify(k);
}

function fmtScalar(v, key) {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error('non-finite number in policy');
    if (key === 'mode' && Number.isInteger(v) && v >= 0) return `0o${v.toString(8)}`;
    return String(v);
  }
  if (typeof v === 'string') return JSON.stringify(v);
  throw new Error(`cannot write a ${typeof v} value in the policy`);
}

function writeNode(lines, value, indent, key) {
  const pad = ' '.repeat(indent);
  if (Array.isArray(value)) {
    if (value.some((x) => x !== null && typeof x === 'object')) throw new Error('lists of mappings are not written by policy edits');
    return `[${value.map((x) => fmtScalar(x, null)).join(', ')}]`;
  }
  if (value && typeof value === 'object') {
    const keys = Object.keys(value);
    if (keys.length === 0) return '{}';
    for (const k of keys) {
      const v = value[k];
      if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length > 0) {
        lines.push(`${pad}${fmtKey(k)}:`);
        writeNode(lines, v, indent + 2, k);
      } else {
        lines.push(`${pad}${fmtKey(k)}: ${writeNode(lines, v, indent + 2, k)}`);
      }
    }
    return null;
  }
  return fmtScalar(value, key);
}

const EDIT_HEADER = [
  '# Written by /secret policy (Angelia secrets plugin). Comments of the earlier file are not kept;',
  '# the file before each edit is kept as policy.yaml.prev next to it.',
];

export function serializePolicyDoc(doc, header = EDIT_HEADER) {
  const ordered = {};
  for (const k of TOP_ORDER) if (Object.hasOwn(doc, k)) ordered[k] = doc[k];
  for (const k of Object.keys(doc)) if (!Object.hasOwn(ordered, k)) ordered[k] = doc[k];
  const lines = [...header];
  writeNode(lines, ordered, 0, null);
  const text = `${lines.join('\n')}\n`;
  if (!isDeepStrictEqual(JSON.parse(JSON.stringify(parseYamlLite(text))), JSON.parse(JSON.stringify(doc)))) {
    throw new Error('policy edit could not be written back exactly; edit the file by hand');
  }
  return text;
}

function obj(parent, key) {
  if (!Object.hasOwn(parent, key) || parent[key] === null) parent[key] = {};
  const v = parent[key];
  if (typeof v !== 'object' || Array.isArray(v)) throw new Error(`policy ${key} is not a mapping`);
  return v;
}

function textName(name, label) {
  if (typeof name !== 'string' || name.length < 1 || name.length > 257 || name !== name.trim() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}#]/u.test(name)) {
    throw new Error(`invalid ${label}`);
  }
  if (FORBIDDEN_NAMES.has(name)) throw new Error(`invalid ${label}: "${name}" is a reserved word`);
  return name;
}

/**
 * The approval_levels block for a change. A block that does not exist yet is created with
 * `default: every`, so creating it never weakens anything; `created` says so.
 */
function levelsBlock(doc, { create }) {
  if (Object.hasOwn(doc, 'approval_levels') && doc.approval_levels && typeof doc.approval_levels === 'object') {
    return { levels: doc.approval_levels, created: false };
  }
  if (!create) return { levels: null, created: false };
  doc.approval_levels = { default: 'every' };
  return { levels: doc.approval_levels, created: true };
}

function dropEmpty(doc) {
  const lv = doc.approval_levels;
  if (!lv || typeof lv !== 'object') return;
  for (const k of ['actions', 'entries', 'groups']) {
    if (lv[k] && typeof lv[k] === 'object' && Object.keys(lv[k]).length === 0) delete lv[k];
  }
  if (Object.keys(lv).length === 0) delete doc.approval_levels;
}

const CREATED_NOTE = ' (new approval_levels block: default every; change it with /secret policy set default <level>)';

/** Apply one edit to the policy text. Returns { text, summary, removedAction? }. */
export function applyPolicyEdit(rawText, edit) {
  /** @type {any} */
  const doc = parseYamlLite(rawText);
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new Error('policy is not a mapping');
  const op = edit?.op;
  const actions = doc.actions && typeof doc.actions === 'object' ? doc.actions : {};
  const profiles = doc.profiles && typeof doc.profiles === 'object' ? doc.profiles : {};
  let summary;
  let removedAction = null;

  if (op === 'set') {
    const kind = String(edit.kind ?? '').toLowerCase();
    if (!LEVEL_KINDS.has(kind)) throw new Error('kind must be action, entry, group, default or money');
    const rawLevel = String(edit.level ?? '').trim().toLowerCase();
    const unset = UNSET.has(rawLevel);
    const level = unset ? null : parseApprovalLevel(rawLevel).text;
    if (kind !== 'default' && kind !== 'money') {
      const n = kind === 'action' ? String(edit.name ?? '') : textName(edit.name, `${kind} name`);
      if (kind === 'action' && !Object.hasOwn(actions, n)) throw new Error(`no action named "${n}"`);
    }
    const { levels, created } = levelsBlock(doc, { create: !unset });
    if (!levels) return { text: null, summary: 'nothing to change (no approval_levels block)', removedAction: null, noop: true };
    if (kind === 'default' || kind === 'money') {
      if (unset) delete levels[kind];
      else levels[kind] = level;
      summary = `${kind} level ${unset ? 'reset' : `= ${level}`}`;
    } else {
      const mapKey = { action: 'actions', entry: 'entries', group: 'groups' }[kind];
      const name = kind === 'action' ? String(edit.name ?? '') : textName(edit.name, `${kind} name`);
      if (kind === 'action' && !Object.hasOwn(actions, name)) throw new Error(`no action named "${name}"`);
      const m = obj(levels, mapKey);
      if (unset) {
        delete m[name];
        if (Object.keys(m).length === 0) delete levels[mapKey];
      } else {
        m[name] = level;
      }
      summary = `${kind} "${name}" level ${unset ? 'removed' : `= ${level}`}`;
    }
    if (created) summary += CREATED_NOTE;
    dropEmpty(doc);
  } else if (op === 'money-tags') {
    const tags = Array.isArray(edit.tags) ? edit.tags.map((t) => textName(String(t).trim(), 'tag')) : [];
    if (tags.length === 0 || tags.length > 32) throw new Error('give 1 to 32 tags, comma separated');
    const { levels, created } = levelsBlock(doc, { create: true });
    levels.money_tags = [...new Set(tags)];
    summary = `money tags = ${tags.join(', ')}${created ? CREATED_NOTE : ''}`;
  } else if (op === 'grant' || op === 'revoke') {
    const profile = String(edit.profile ?? '');
    const name = String(edit.name ?? '');
    if (!NAME_RE.test(profile) || !Object.hasOwn(profiles, profile)) throw new Error(`no profile named "${profile}"`);
    const prof = profiles[profile];
    if (!prof || typeof prof !== 'object' || Array.isArray(prof)) throw new Error(`profile "${profile}" is not a mapping`);
    // A secret is named explicitly ("grant <profile> secret <NAME>"), so a mistyped action name
    // never becomes a secret grant. Revoke also takes a name the profile already holds.
    const asSecret = edit.secret === true;
    const isAction = !asSecret && Object.hasOwn(actions, name);
    const held = Array.isArray(prof.allow_secrets) && prof.allow_secrets.includes(name);
    if (!isAction) {
      if (!SECRET_REF_RE.test(name)) throw new Error(`"${name}" is not a valid secret name`);
      if (!asSecret && !(op === 'revoke' && held)) {
        throw new Error(`no action named "${name}" (for a secret write: /secret policy ${op} ${profile} secret ${name})`);
      }
    }
    const key = isAction ? 'allow_actions' : 'allow_secrets';
    const list = Array.isArray(prof[key]) ? [...prof[key]] : [];
    if (op === 'grant') {
      if (!list.includes(name)) list.push(name);
      prof[key] = list;
    } else {
      if (!list.includes(name)) throw new Error(`profile "${profile}" does not have ${isAction ? 'action' : 'secret'} "${name}"`);
      prof[key] = list.filter((x) => x !== name);
    }
    summary = `${op} ${isAction ? 'action' : 'secret'} "${name}" ${op === 'grant' ? 'to' : 'from'} profile "${profile}"`;
  } else if (op === 'rm-action') {
    const name = String(edit.name ?? '');
    if (!Object.hasOwn(actions, name)) throw new Error(`no action named "${name}"`);
    delete actions[name];
    for (const prof of Object.values(profiles)) {
      if (prof && Array.isArray(prof.allow_actions)) prof.allow_actions = prof.allow_actions.filter((a) => a !== name);
    }
    const la = doc.approval_levels?.actions;
    if (la && typeof la === 'object' && Object.hasOwn(la, name)) {
      delete la[name];
      dropEmpty(doc);
    }
    removedAction = name;
    summary = `removed action "${name}"`;
  } else {
    throw new Error('unknown policy edit');
  }
  return { text: serializePolicyDoc(doc), summary, removedAction };
}

const KEYCHAIN_KEYS = ['keychain_service', 'keychain_account', 'keychain_readable_by_same_user'];

const keychainFields = (item) => (item ? { keychain_service: item.service, keychain_account: item.account, keychain_readable_by_same_user: true } : {});

/**
 * The policy text with this Keychain item, or with none (null). Not an op of applyPolicyEdit, so no request can name it:
 * only the broker's own auto-unlock step calls it.
 * @param {string} rawText @param {{ service: string, account: string } | null} item
 */
export function applyKeychainEdit(rawText, item) {
  /** @type {any} */
  const doc = parseYamlLite(rawText);
  if (!doc?.vault || typeof doc.vault !== 'object' || Array.isArray(doc.vault)) throw new Error('policy vault is not a mapping');
  for (const k of KEYCHAIN_KEYS) delete doc.vault[k];
  Object.assign(doc.vault, keychainFields(item));
  return { text: serializePolicyDoc(doc), summary: `auto-unlock ${item ? 'on' : 'off'}`, removedAction: null };
}

/** Throws unless `next` is `cur` with exactly this Keychain item (or none), and nothing else changed. */
export function assertOnlyKeychainChanged(cur, next, item) {
  const vault = { ...cur.vault };
  for (const k of KEYCHAIN_KEYS) delete vault[k];
  const plain = (v) => JSON.parse(JSON.stringify(v));
  if (!isDeepStrictEqual(plain({ ...cur, vault: { ...vault, ...keychainFields(item) } }), plain(next))) {
    throw new Error('this edit may change only the Keychain item of the vault');
  }
}

/** Throws unless an edit kept every pin and every section it may not touch. */
export function assertPinsKept(cur, next, removedAction) {
  for (const name of Object.keys(next.actions)) {
    const a = cur.actions[name];
    const b = next.actions[name];
    if (!a || a.script !== b.script || a.sha256 !== b.sha256 || !isDeepStrictEqual(a.secrets, b.secrets) ||
      !isDeepStrictEqual(a.allow_args, b.allow_args) || a.inject !== b.inject ||
      a.entry_arg !== b.entry_arg || a.host_arg !== b.host_arg || a.tab_arg !== b.tab_arg || a.approval_ttl_seconds !== b.approval_ttl_seconds ||
      a.money_in_approval_chat !== b.money_in_approval_chat) {
      throw new Error(`a policy edit may not add or change action "${name}"`);
    }
  }
  for (const name of Object.keys(cur.actions)) {
    if (name !== removedAction && !Object.hasOwn(next.actions, name)) throw new Error(`action "${name}" was lost`);
  }
  for (const key of ['owners', 'host_aliases', 'money_hosts', 'runner', 'transport', 'env_targets', 'workspace_dirs', 'angelia_user']) {
    if (!isDeepStrictEqual(JSON.parse(JSON.stringify(cur[key] ?? null)), JSON.parse(JSON.stringify(next[key] ?? null)))) {
      throw new Error(`a policy edit may not change ${key}`);
    }
  }
  for (const name of new Set([...Object.keys(cur.profiles), ...Object.keys(next.profiles)])) {
    if (!cur.profiles[name] || !next.profiles[name]) throw new Error(`a policy edit may not add or remove profile "${name}"`);
    if (!isDeepStrictEqual(cur.profiles[name].chats, next.profiles[name].chats)) throw new Error(`a policy edit may not change chats of "${name}"`);
    if (cur.profiles[name].approval_chat !== next.profiles[name].approval_chat) throw new Error(`a policy edit may not change approval_chat of "${name}"`);
  }
}

export function vaultCoreChanged(curV0, nxtV0) {
  /** @type {any} */
  const curV = curV0 ?? {};
  /** @type {any} */
  const nxtV = nxtV0 ?? {};
  return (
    curV.backend !== nxtV.backend ||
    curV.path !== nxtV.path ||
    curV.unlock !== nxtV.unlock ||
    (curV.keyfile ?? null) !== (nxtV.keyfile ?? null) ||
    (curV.keychain_service ?? null) !== (nxtV.keychain_service ?? null) ||
    (curV.keychain_account ?? null) !== (nxtV.keychain_account ?? null) ||
    Boolean(curV.keychain_readable_by_same_user) !== Boolean(nxtV.keychain_readable_by_same_user) ||
    (curV.auto_relock_minutes ?? 0) !== (nxtV.auto_relock_minutes ?? 0) ||
    (curV.kdbx_keyfile ?? null) !== (nxtV.kdbx_keyfile ?? null) ||
    (curV.kdbx_group ?? null) !== (nxtV.kdbx_group ?? null) ||
    (curV.kdbx_cipher ?? null) !== (nxtV.kdbx_cipher ?? null) ||
    (curV.kdbx_kdf ?? null) !== (nxtV.kdbx_kdf ?? null) ||
    (curV.kdbx_max_argon2_memory_kib ?? null) !== (nxtV.kdbx_max_argon2_memory_kib ?? null) ||
    (curV.kdbx_max_argon2_iterations ?? null) !== (nxtV.kdbx_max_argon2_iterations ?? null) ||
    (curV.kdbx_max_argon2_parallelism ?? null) !== (nxtV.kdbx_max_argon2_parallelism ?? null) ||
    (curV.kdbx_max_argon2_cost_product ?? null) !== (nxtV.kdbx_max_argon2_cost_product ?? null) ||
    (curV.kdbx_remote_cost_multiplier ?? null) !== (nxtV.kdbx_remote_cost_multiplier ?? null) ||
    Boolean(curV.read_only) !== Boolean(nxtV.read_only) ||
    (curV.sync?.kind ?? 'none') !== (nxtV.sync?.kind ?? 'none') ||
    (curV.sync?.file_id ?? null) !== (nxtV.sync?.file_id ?? null) ||
    (curV.sync?.credentials_path ?? null) !== (nxtV.sync?.credentials_path ?? null) ||
    (curV.sync?.scope ?? 'drive.file') !== (nxtV.sync?.scope ?? 'drive.file')
  );
}

/** Where the owner's levels say 2fa, as words for the owner. */
export function twoFactorLevels(policy) {
  const lv = policy.approval_levels;
  if (!lv) return [];
  const is = ([, v]) => v.level === '2fa';
  return [
    ...['default', 'money'].filter((k) => lv[k].level === '2fa').map((k) => `level ${k}`),
    ...Object.entries(lv.actions).filter(is).map(([k]) => `level of action ${k}`),
    ...Object.entries(lv.entries).filter(is).map(([k]) => `level of entry ${k}`),
    ...Object.entries(lv.groups).filter(is).map(([k]) => `level of group ${k}`),
  ];
}

/** Everything in the policy that needs 2FA: the levels, and the actions with ask-2fa of their own. */
export function twoFactorUses(policy) {
  return [...twoFactorLevels(policy), ...Object.entries(policy.actions).filter(([, a]) => a.approval.includes('ask-2fa')).map(([k]) => `action ${k}`)];
}

/** For check-config: the policy needs 2FA and it cannot be answered, or its link opens on the server only. */
export function twoFactorConfigProblem(policy, missing) {
  const uses = twoFactorUses(policy);
  if (uses.length === 0) return null;
  const why = missing ? TWO_FACTOR_OFF[missing].en : policy.transport?.tailnet_origin ? null : 'transport.tailnet_origin is not set, so the link opens only on the server itself';
  return why ? `the policy asks for 2FA (${uses.join(', ')}), but ${why}` : null;
}

/** Plain-text view for the owner: levels, actions with their gates, and profile grants. */
export function summarizePolicy(policy) {
  const lines = [];
  const lv = policy.approval_levels;
  if (lv) {
    lines.push(`Approval levels: default ${lv.default.text}, money ${lv.money.text} (tags: ${lv.money_tags.join(', ')}; and known bank, card and broker sites)`);
    for (const [k, v] of Object.entries(lv.actions)) lines.push(`  action ${k}: ${v.text}`);
    for (const [k, v] of Object.entries(lv.entries)) lines.push(`  entry ${JSON.stringify(k)}: ${v.text}`);
    for (const [k, v] of Object.entries(lv.groups)) lines.push(`  group ${JSON.stringify(k)}: ${v.text}`);
  } else {
    lines.push('Approval levels: not set (each action uses its own approval gates; a bank, card or broker login always asks)');
  }
  for (const [k, v] of Object.entries(policy.host_aliases ?? {})) lines.push(`Host alias ${JSON.stringify(k)}: ${v.join(', ')}`);
  if (policy.money_hosts?.length) lines.push(`More bank, card and broker sites: ${policy.money_hosts.join(', ')}`);
  for (const [name, a] of Object.entries(policy.actions)) {
    let eff = a.approval.join('+');
    if (lv) {
      const own = Object.hasOwn(lv.actions, name) ? lv.actions[name] : null;
      if (own) eff = own.text;
      else if (a.entry_arg !== null) {
        const floor2fa = a.approval.includes('ask-2fa') && lv.default.level !== '2fa';
        eff = `${floor2fa ? '2fa (own ask-2fa is the floor)' : lv.default.text}; money ${lv.money.text}; entry and group levels override`;
      }
    }
    lines.push(`Action ${name}${a.builtin ? ' (website login on this server)' : ''}: own approval ${a.approval.join('+')}, effective ${eff}${a.entry_arg !== null ? ', vault entry' : ''}${a.host_arg !== null && a.host_arg !== undefined ? ', host checked first' : ''}${a.builtin || (a.tab_arg !== null && a.tab_arg !== undefined) ? ', asks on each new page' : ''}${pageCheckState(a) === 'unchecked' ? ', page NOT checked (asks every time; run the setup command)' : ''}${a.approval_ttl_seconds ? `, approval time ${timeLeft(a.approval_ttl_seconds * 1000, 'en')}` : ''}${a.money_in_approval_chat ? ', money requests may go to the approval chat' : ''}`);
  }
  for (const [name, p] of Object.entries(policy.profiles)) {
    lines.push(`Profile ${name}: actions [${p.allow_actions.join(', ')}], secrets [${p.allow_secrets.join(', ')}]${p.approval_chat ? `, asks in ${p.approval_chat}` : ''}`);
  }
  return lines.join('\n');
}
