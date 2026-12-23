// The policy files that the setup writes. Every value is decided here; the owner is never asked for one.

import { serializePolicyDoc } from '../broker/policy-edit.mjs';
import { ENTRY_ALIASES_FIELD, ENTRY_PAGE_FIELD, parseAndValidatePolicy } from '../broker/policy.mjs';

const HEADER = ['# Written by the setup of the Angelia secrets plugin. A second run of the setup keeps your changes.'];
const TEXT_ARG = ['[^\\x00-\\x1f#]{1,128}'];
const ref = (f, optional = true) => `$ENTRY#${f}${optional ? '?' : ''}`;

/** Every login asks; a bank always, also when the owner relaxes the first line later. */
const levels = () => ({ default: 'every', money: 'every', money_tags: ['bank', 'money'] });

/** @param {{ name: string, chats: string[] }[]} profiles */
const grants = (profiles, actions) => Object.fromEntries(profiles.map((p) => [p.name, { allow_actions: [...actions], chats: [...p.chats] }]));

const finish = (doc) => {
  const text = serializePolicyDoc(doc, HEADER);
  parseAndValidatePolicy(text);
  return text;
};

/**
 * @param {{ owners: string[], vaultPath: string, readOnly: boolean, keychain: { service: string, account: string } | null,
 *   script: string, scriptSha: string, drop: string, workspace: string, profiles: { name: string, chats: string[] }[] }} o
 */
export function macPolicy({ owners, vaultPath, readOnly, keychain, script, scriptSha, drop, workspace, profiles }) {
  const action = (secrets) => ({
    script, sha256: scriptSha, entry_arg: 0, tab_arg: 1, host_arg: 2, secrets, inject: 'stdin', allow_args: TEXT_ARG, approval: ['ask'],
  });
  const shared = [ref('URL'), ref('AngeliaHosts'), ref(ENTRY_ALIASES_FIELD), ref(ENTRY_PAGE_FIELD)];
  return finish({
    version: 1,
    owners,
    workspace_dirs: [workspace],
    vault: {
      backend: 'kdbx',
      path: vaultPath,
      unlock: 'sealed',
      ...(readOnly ? { read_only: true } : {}),
      ...(keychain ? { keychain_service: keychain.service, keychain_account: keychain.account, keychain_readable_by_same_user: true } : {}),
      sync: { kind: 'none' },
    },
    transport: { drop_default: drop },
    approval_levels: levels(),
    actions: {
      'chrome-login': action([ref('UserName'), ref('Password', false), ...shared]),
      'chrome-totp': action([...shared, ref('otp'), ...['Secret-Base32', 'Length', 'Period', 'Algorithm'].map((f) => ref(`TimeOtp-${f}`))]),
    },
    profiles: grants(profiles, ['chrome-login', 'chrome-totp']),
  });
}

/** The installer's own template with the owner's answers: users, unit and sockets stay as the installer has them. */
export function linuxPolicy({ template, owners, readOnly, profiles }) {
  const doc = structuredClone(template);
  doc.owners = owners;
  if (readOnly) doc.vault.read_only = true;
  doc.approval_levels = levels();
  doc.profiles = grants(profiles, ['web-login']);
  return finish(doc);
}
