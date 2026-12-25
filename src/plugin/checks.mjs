import { publicSuffixProblem } from '../broker/entry-select.mjs';
import { existsSync, lstatSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { twoFactorConfigProblem } from '../broker/policy-edit.mjs';
import { isListedOwnerId, loadPolicy } from '../broker/policy.mjs';
import { pageCheckState } from '../broker/login-script.mjs';
import { isInsidePath } from '../broker/security/fs-safe.mjs';
import { BrokerSocketClient } from './socket-client.mjs';
import { MOVED_WHY } from './swipe-answers.mjs';

function expandHomePath(p, home = homedir()) {
  if (typeof p !== 'string') return '';
  const trimmed = p.trim();
  if (trimmed === '~') return resolve(home);
  if (trimmed.startsWith('~/')) return resolve(join(home, trimmed.slice(2)));
  return resolve(trimmed);
}

export function privatePathCovers(privatePaths, targetPath, home = homedir()) {
  if (!Array.isArray(privatePaths) || privatePaths.length === 0 || !targetPath) return false;
  const resolvedTarget = expandHomePath(targetPath, home);
  return privatePaths.some((raw) => {
    if (typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    if (!trimmed) return false;
    if (trimmed.endsWith('/**')) {
      const base = expandHomePath(trimmed.slice(0, -3), home);
      return isInsidePath(resolvedTarget, base);
    }
    const base = expandHomePath(trimmed, home);
    return resolvedTarget === base || isInsidePath(resolvedTarget, base);
  });
}

function isBackendSafeForUnattendedLocal(profile, effectiveBackend, platform) {
  if (!profile || profile.sandbox === false) return false;
  if (effectiveBackend === 'claude-code') return profile.sandbox === true;
  if (effectiveBackend === 'pi') return true;
  if (effectiveBackend === 'agy') return platform === 'darwin';
  return false;
}

export function findUnsafeEntries(cfg, platform) {
  const profiles = cfg?.profiles && typeof cfg.profiles === 'object' ? cfg.profiles : {};
  const unsafe = [];

  for (const [name, p] of Object.entries(profiles)) {
    if (!p || typeof p !== 'object') continue;
    const backend = p.backend ?? 'claude-code';
    const isUnprotectedBypass = p.permission_mode === 'bypassPermissions' && p.sandbox !== true;
    if (!isBackendSafeForUnattendedLocal(p, backend, platform) || isUnprotectedBypass) {
      unsafe.push(`${name} (${backend})`);
    }
  }

  const routes = Array.isArray(cfg?.routes) ? cfg.routes : [];
  for (const r of routes) {
    if (!r || !r.profile) continue;
    const p = profiles[r.profile];
    if (!p) continue;
    const effBackend = r.backend ?? p.backend ?? 'claude-code';
    if (!isBackendSafeForUnattendedLocal(p, effBackend, platform)) {
      const label = `${r.profile} route ${r.platform}:${r.chat} (${effBackend})`;
      if (!unsafe.includes(label)) unsafe.push(label);
    }
  }

  return unsafe;
}

function ownerTurnProfilesFromPolicy(policy) {
  const out = new Set();
  if (!policy?.profiles) return [];
  for (const [pName, p] of Object.entries(policy.profiles)) {
    if (p.accept_edits_sandboxed === true) {
      out.add(pName);
      continue;
    }
    for (const actName of p.allow_actions ?? []) {
      const act = policy.actions?.[actName];
      if (act?.approval?.includes('owner-turn')) {
        out.add(pName);
      }
    }
  }
  return Array.from(out);
}

function summaryFromPolicy(policy) {
  if (!policy) return null;
  const profiles = Object.create(null);
  for (const [pName, p] of Object.entries(policy.profiles ?? {})) {
    profiles[pName] = {
      acceptEditsSandboxed: Boolean(p.accept_edits_sandboxed),
      chatsCount: Array.isArray(p.chats) ? p.chats.length : 0,
      usesOwnerTurnAction: (p.allow_actions ?? []).some((actName) =>
        policy.actions?.[actName]?.approval?.includes('owner-turn'),
      ),
      ...(p.approval_chat ? { approvalChat: p.approval_chat } : {}),
    };
  }
  const hasDaemonSystemdUnit = Boolean(policy.transport?.daemon_systemd_unit);
  const hasNoticeScript = Boolean(policy.transport?.notice_script);
  return {
    ok: true,
    unlockMode: policy.vault?.unlock ?? 'unattended',
    vaultBackend: policy.vault?.backend ?? null,
    kdbxGroup: policy.vault?.kdbx_group ?? null,
    syncKind: policy.vault?.sync?.kind ?? 'none',
    syncScope: policy.vault?.sync?.scope ?? 'drive.file',
    requireChatAuth: Boolean(policy.transport?.turn_origin_socket),
    hasTurnOriginSocket: Boolean(policy.transport?.turn_origin_socket),
    hasDaemonSystemdUnit,
    hasNoticeScript,
    hasDaemonNoticeRelay: hasDaemonSystemdUnit,
    hasNoticeChannel: hasNoticeScript || hasDaemonSystemdUnit,
    hasOwners: Array.isArray(policy.owners) && policy.owners.length > 0,
    agentGroup: policy.transport?.agent_group ?? 'angelia',
    ownerTurnProfiles: ownerTurnProfilesFromPolicy(policy),
    profiles,
  };
}

export function collectLocalModePaths(stateDir, pluginConfig = {}, policy = null) {
  const expectedLocalDir = pluginConfig.local_dir ?? join(stateDir, 'secrets');
  const seen = new Set();
  const out = [];
  const add = (label, p) => {
    if (typeof p !== 'string' || !p) return;
    const key = `${label}:${p}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ label, path: p });
  };
  add('local_dir', expectedLocalDir);
  if (typeof pluginConfig.policy_path === 'string' && pluginConfig.policy_path.trim()) {
    add('policy_path', pluginConfig.policy_path.trim());
  }
  add('policy.vault.path', policy?.vault?.path);
  add('policy.vault.dir', policy?.vault?.path ? dirname(policy.vault.path) : null);
  add('policy.vault.keyfile', policy?.vault?.keyfile);
  add('policy.vault.kdbx_keyfile', policy?.vault?.kdbx_keyfile);
  add('policy.vault.sync.credentials_path', policy?.vault?.sync?.credentials_path);
  add(
    'policy.vault.sync.credentials_dir',
    policy?.vault?.sync?.credentials_path ? dirname(policy.vault.sync.credentials_path) : null,
  );
  for (const [tName, t] of Object.entries(policy?.env_targets ?? {})) {
    add(`policy.env_targets.${tName}`, t?.path);
  }
  for (const [aName, a] of Object.entries(policy?.actions ?? {})) {
    add(`policy.actions.${aName}.script`, a?.script);
  }
  add('policy.transport.notice_script', policy?.transport?.notice_script?.path);
  return out;
}

const KEYCHAIN_REFUSED =
  'policy.vault.keychain_service is refused without policy.vault.keychain_readable_by_same_user: true: any program of this macOS user, sandboxed agent turns included (measured), can read that Keychain item';

export function assertLocalModeAllowed(cfg, stateDir, pluginConfig = {}, policy = null, opts = {}) {
  const platform = opts.platform ?? process.platform;
  const home = opts.homeDir ?? homedir();
  const unlockMode = policy?.vault?.unlock ?? 'unattended';
  if (pluginConfig.syncOpts !== undefined) {
    throw new Error('plugins.secrets.config.syncOpts is forbidden in configuration');
  }
  if (pluginConfig.tunnelManager !== undefined) {
    throw new Error('plugins.secrets.config.tunnelManager is forbidden in configuration');
  }
  if (pluginConfig.keychain_sandbox_blocks_securityd !== undefined) {
    throw new Error('plugins.secrets.config.keychain_sandbox_blocks_securityd is no longer supported; the opt-in is policy.vault.keychain_readable_by_same_user');
  }
  if (pluginConfig.unlock !== undefined && policy?.vault?.unlock && pluginConfig.unlock !== policy.vault.unlock) {
    throw new Error(
      `plugins.secrets.config.unlock (${pluginConfig.unlock}) conflicts with policy.vault.unlock (${policy.vault.unlock})`,
    );
  }
  if (policy?.vault?.keychain_service) {
    if (platform !== 'darwin') {
      throw new Error('policy.vault.keychain_service (Mode A Keychain) is supported only on macOS');
    }
    // a Claude Code sandboxed Bash turn on macOS read a login
    // keychain item (scripts/probe-sandbox-keychain.sh --claude). A vault key kept in
    // the login keychain is therefore readable by every same-UID profile, sandboxed
    // or not. Only the owner's opt-in in the policy file accepts that; no plugin config does.
    if (policy.vault.keychain_readable_by_same_user !== true) throw new Error(KEYCHAIN_REFUSED);
  }
  const syncKind = policy?.vault?.sync?.kind ?? 'none';
  const hasPlaintextSecrets = unlockMode !== 'sealed' || syncKind === 'gdrive';
  if (hasPlaintextSecrets) {
    if (platform === 'linux') {
      throw new Error(
        syncKind === 'gdrive'
          ? 'secrets plugin Mode A (mode="local") with vault.sync.kind="gdrive" is refused on Linux due to plaintext Drive credentials; use separate-user broker mode'
          : 'secrets plugin Mode A (mode="local") with unlock="unattended" is refused on Linux; use separate-user broker mode or unlock="sealed"',
      );
    }
    const unsafeEntries = findUnsafeEntries(cfg, platform);
    if (unsafeEntries.length > 0) {
      throw new Error(
        syncKind === 'gdrive'
          ? `secrets Mode A with gdrive sync refuses unsandboxed or unsafe-backend profile(s) due to plaintext Drive credentials: ${unsafeEntries.join(', ')}`
          : `secrets Mode A unattended mode refuses unsandboxed or unsafe-backend profile(s): ${unsafeEntries.join(', ')}`,
      );
    }
  }
  const privatePaths = cfg?.defaults?.private_paths;
  for (const item of collectLocalModePaths(stateDir, pluginConfig, policy)) {
    if (!privatePathCovers(privatePaths, item.path, home)) {
      throw new Error(
        `defaults.private_paths must cover ${item.label} (${item.path}) in local (Mode A) mode`,
      );
    }
  }
}

// Keys the plugin reads once, from the instance block (plugins.secrets.config): the broker is one per
// daemon, so a profile or route value for one of these is never used.
export const INSTANCE_ONLY_KEYS = Object.freeze([
  'mode',
  'agent_socket',
  'policy_path',
  'local_dir',
  'unlock',
  'approval_chat',
  'broker_group',
  'agent_group',
  'runner_group',
]);

function isPlainObject(v) {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function instanceSecretsConfig(cfg) {
  const entry = cfg?.plugins?.secrets;
  if (isPlainObject(entry) && isPlainObject(entry.config)) return entry.config;
  return {};
}

/**
 * Errors for secrets settings that sit in a profile or route block and differ from the instance
 * block. Angelia gives the plugin only plugins.secrets.config at start, so such a block was silently
 * ignored (for example a profile-only `mode: local` ran in broker mode).
 */
export function findScopedSecretsConfigIssues(cfg) {
  const issues = [];
  // Compare with what the plugin really uses: the instance block over the plugin's defaults.
  const inst = { mode: 'broker', agent_socket: '/run/angelia-secrets/agent.sock', ...instanceSecretsConfig(cfg) };
  const check = (scopeLabel, block) => {
    if (!isPlainObject(block)) return;
    const body = isPlainObject(block.config) ? { ...block, ...block.config } : block;
    for (const key of INSTANCE_ONLY_KEYS) {
      if (!Object.hasOwn(body, key)) continue;
      if (JSON.stringify(body[key]) === JSON.stringify(inst[key])) continue;
      const instText = Object.hasOwn(inst, key) ? JSON.stringify(inst[key]) : 'not set';
      issues.push(
        `${scopeLabel} sets secrets "${key}" = ${JSON.stringify(body[key])}, but the instance block has ${instText}. ` +
          `The secrets broker is one per daemon and reads only plugins.secrets.config; move "${key}" there (and remove it from ${scopeLabel}).`,
      );
    }
  };
  for (const [pName, profile] of Object.entries(cfg?.profiles ?? {})) {
    check(`profiles.${pName}.plugins.secrets`, profile?.plugins?.secrets);
  }
  (Array.isArray(cfg?.routes) ? cfg.routes : []).forEach((route, i) => {
    const label = route?.platform && route?.chat ? `route ${route.platform}:${route.chat}` : `routes[${i}]`;
    check(`${label} plugins.secrets`, route?.plugins?.secrets);
  });
  return issues;
}

/**
 * Why no approval message may go to this chat, or null: it names entries, sites and codes, and only an owner can
 * answer it. The end of a sentence that begins with "approval_chat". For check-config and for each send.
 */
export function approvalChatProblem(chat, owners) {
  if (typeof chat !== 'string' || !/^(whatsapp|telegram):\S+$/.test(chat)) return 'is not set to a chat (whatsapp:... or telegram:...)';
  if (chat.includes('@g.us') || chat.includes('@broadcast') || chat.startsWith('telegram:-')) return 'must be an owner DM chat, not a group or broadcast chat';
  return isOwnersChat(owners, chat) ? null : 'is not listed in authorized owners';
}

/**
 * WhatsApp has two ids for one person, and a private @lid chat does not say whose number it is. So an owner written as
 * a number may be right for it: messages go there, as the owner chose, and check-config asks to compare. It can only
 * read a message; who may say yes is decided by the sender, elsewhere.
 */
export function isUnknownLidChat(chat, owners) {
  return typeof chat === 'string' && /^whatsapp:\d+@lid$/.test(chat) && !isOwnersChat(owners, chat) && Array.isArray(owners) && owners.some((o) => /^whatsapp:\d+(?:@s\.whatsapp\.net)?$/.test(String(o)));
}

/**
 * Only to choose where messages go, never to authorize an answer: is this chat of somebody in `owners`? WhatsApp writes a chat as
 * 123@lid, and Angelia names its sender 123, so an owner written as 123 is right for that chat.
 */
function isOwnersChat(owners, chat) {
  return isListedOwnerId(owners, chat) || (/^whatsapp:[^@]+@lid$/.test(chat) && isListedOwnerId(owners, chat.slice(0, -'@lid'.length)));
}

/**
 * Why a reply in the approval chat cannot reach this plugin, or null. The core checks the same again at each
 * send; this is for check-config and /secret status, before the first message.
 */
export function swipeProblem(cfg, approvalChat, canSwipe) {
  if (!canSwipe) return 'this version of Angelia cannot give a reply to a plugin (it needs one newer than 0.4.48)';
  if (typeof approvalChat !== 'string') return null; // checkSecretsConfig says it
  if (isGroupKey(approvalChat)) return 'the approval chat is a group';
  const routes = Array.isArray(cfg?.routes) ? cfg.routes : [];
  const bare = (x) => x.replace(/@s\.whatsapp\.net$/, '');
  const key = (r) => bare(`${r.platform}:${r.chat}`);
  const route = routes.find((r) => key(r) === bare(approvalChat) || (r.thread && `${key(r)}:${r.thread}` === approvalChat));
  if (!route) {
    // WhatsApp has two ids for one person, and only the running daemon knows which belong together.
    const isLid = (k) => k.endsWith('@lid');
    const other = approvalChat.startsWith('whatsapp:') && routes.some((r) => r.platform === 'whatsapp' && !key(r).endsWith('@g.us') && isLid(key(r)) !== isLid(approvalChat));
    return other ? null : 'no route in the routing table takes the approval chat';
  }
  const on = pluginOn(cfg, route);
  if (on === false) return `the secrets plugin is turned off for the approval chat (profile "${route.profile}")`;
  if (on === null) return 'the secrets plugin is not on for the approval chat; turn it on at the top of the routing table';
  return null;
}

const isGroupKey = (chat) => chat.includes('@g.us') || chat.startsWith('telegram:-');

/** Is this plugin on for a route? false: turned off there; null: not on at the top. */
function pluginOn(cfg, route) {
  const own = route.plugins?.secrets ?? cfg?.profiles?.[route.profile]?.plugins?.secrets;
  if (own === false) return false;
  const top = cfg?.plugins?.secrets;
  return own !== undefined || top === true || (isPlainObject(top) && top.enabled !== false) ? true : null;
}

/**
 * Why the requests of a profile cannot be asked in its own approval chat (policy.profiles.<name>.approval_chat), as a
 * key of MOVED_WHY (swipe-answers.mjs), or null. The core and the sender of each answer are checked again later.
 */
export function profileChatProblem(cfg, { chat, profile, owners, canSwipe, canTell = true }) {
  if (!canSwipe) return 'no-swipe';
  if (!canTell && chat.startsWith('whatsapp:')) return 'no-kind';
  const bare = (x) => String(x).replace(/@(?:s\.whatsapp\.net|lid)$/, '');
  const routes = Array.isArray(cfg?.routes) ? cfg.routes : [];
  const at = (key) => routes.find((r) => (r.thread ? `${r.platform}:${r.chat}:${r.thread}` : `${r.platform}:${r.chat}`) === key);
  const topic = /^telegram:[^:]+(?=:[^:]+$)/.exec(chat)?.[0];
  const route = at(chat) ?? (topic ? at(topic) : undefined);
  if (!route) return 'no-route';
  if (route.profile !== profile) return 'other-profile';
  if (pluginOn(cfg, route) !== true) return 'off';
  // A private chat is of one person. In a group the core gives the plugin only the replies of the owners of the route.
  if (!isGroupKey(chat) && route.dm_owner === false) return 'no-owner';
  const people = isGroupKey(chat) ? (route.owners ?? []).map((o) => `${route.platform}:${o}`) : [topic ?? chat];
  const kind = (x) => /@(s\.whatsapp\.net|lid)$/.exec(x)?.[1] ?? null;
  const unclear = unclearOwners(cfg, owners);
  const is = (o, person) => bare(o) === bare(person) &&
    // The digits of a route's owner can be both; those of a private chat without a server are a phone number.
    (!person.startsWith('whatsapp:') || (kind(person) ?? (isGroupKey(chat) ? kind(o) : null) ?? 's.whatsapp.net') === (kind(o) ?? 's.whatsapp.net'));
  if ((owners ?? []).some((o) => !unclear.includes(o) && people.some((x) => is(o, x)))) return null;
  return (owners ?? []).some((o) => kind(o) === null && people.some((x) => bare(o) === bare(x))) ? 'unclear-owner' : 'no-owner';
}

/** Owners written as a number without a server, which the same table shows to be a lid (123@lid). In a chat that others read, they do not count. */
function unclearOwners(cfg, owners) {
  const routes = Array.isArray(cfg?.routes) ? cfg.routes : [];
  const ids = [
    ...routes.filter((r) => r.platform === 'whatsapp').flatMap((r) => [r.chat, ...(r.owners ?? []), ...(r.allow_from ?? [])]),
    ...[...(owners ?? []), ...(cfg?.turn_origin?.owners ?? []), cfg?.defaults?.handoff, cfg?.plugins?.secrets?.config?.approval_chat].map((x) => String(x ?? '').replace(/^whatsapp:/, '')),
  ];
  const lids = new Set(ids.filter((x) => /^\d+@lid$/.test(x)).map((x) => `whatsapp:${x.slice(0, -4)}`));
  return (owners ?? []).filter((o) => lids.has(o));
}

/** Does this Angelia say if a WhatsApp sender is a phone number or a lid? Since 0.4.52. */
export function saysSenderKind(version) {
  const v = /^(\d+)\.(\d+)\.(\d+)/.exec(String(version ?? ''))?.slice(1).map(Number);
  return Boolean(v) && (v[0] - 0 || v[1] - 4 || v[2] - 52) >= 0;
}

/** One line for each profile whose approval chat cannot be used. `profiles`: of the broker's /config-summary. */
export function profileChatLines(cfg, profiles, { owners, canSwipe, canTell = true }) {
  return Object.entries(profiles ?? {}).flatMap(([profile, p]) => {
    if (typeof p?.approvalChat !== 'string') return [];
    const why = profileChatProblem(cfg, { chat: p.approvalChat, profile, owners, canSwipe, canTell });
    const lost = why || !p.approvalChat.startsWith('whatsapp:') ? [] : unclearOwners(cfg, owners).filter((o) => !owners.includes(`${o}@lid`));
    return why ? [`approvals of profile "${profile}" go to the private chat and not to ${p.approvalChat}: ${MOVED_WHY.en[why]}`]
      : lost.map((o) => `owner "${o}" is a lid, so it does not count in the approval chat of profile "${profile}": add "${o}@lid" to owners of the plugin and of the policy`);
  });
}

export async function checkSecretsConfig(cfg, stateDir, pluginConfig = {}, opts = {}) {
  const issues = [...findScopedSecretsConfigIssues(cfg)];
  if (publicSuffixProblem) issues.push(`secrets plugin: ${publicSuffixProblem}`);
  const mode = pluginConfig.mode ?? 'broker';
  const platform = opts.platform ?? process.platform;
  const home = opts.homeDir ?? homedir();

  if (mode !== 'broker' && mode !== 'local') {
    issues.push(`plugins.secrets.config.mode must be "broker" or "local" (got "${String(mode)}")`);
    return issues;
  }
  if (mode === 'broker' && platform === 'darwin') {
    issues.push(pluginConfig.mode == null
      ? 'plugins.secrets.config.mode is not set, so it defaults to "broker", which is not supported on macOS: macOS runs Mode A, set mode: "local" (the separate-user broker is Linux only)'
      : 'plugins.secrets.config.mode="broker" is not supported on macOS: macOS runs Mode A, set mode: "local" (the separate-user broker is Linux only)');
  }
  if (pluginConfig.syncOpts !== undefined) {
    issues.push('plugins.secrets.config.syncOpts is forbidden in configuration');
  }
  if (pluginConfig.tunnelManager !== undefined) {
    issues.push('plugins.secrets.config.tunnelManager is forbidden in configuration');
  }
  if (pluginConfig.keychain_sandbox_blocks_securityd !== undefined) {
    issues.push('plugins.secrets.config.keychain_sandbox_blocks_securityd is no longer supported; the opt-in is policy.vault.keychain_readable_by_same_user');
  }

  let policy = opts.policy ?? null;
  if (mode === 'local' && !policy && typeof pluginConfig.policy_path === 'string' && pluginConfig.policy_path.trim()) {
    try {
      policy = loadPolicy(pluginConfig.policy_path, {
        enforceOwnership: false,
        workspaceDirs: opts.workspaceDir ? [opts.workspaceDir] : [],
      });
    } catch (err) {
      issues.push(`secrets plugin: cannot load policy_path (${pluginConfig.policy_path}): ${err.message}`);
    }
  }

  let brokerSummary = opts.brokerSummary ?? (mode === 'local' || opts.policy ? summaryFromPolicy(policy) : null);
  let agentSocketValid = false;

  if (mode === 'broker') {
    const agentSocket = pluginConfig.agent_socket ?? '/run/angelia-secrets/agent.sock';
    if (typeof agentSocket !== 'string' || !isAbsolute(agentSocket)) {
      issues.push('plugins.secrets.config.agent_socket must be an absolute path in broker mode');
    } else if (!opts.skipSocketCheck) {
      if (!existsSync(agentSocket)) {
        issues.push(`secrets broker agent socket does not exist: ${agentSocket}`);
      } else {
        try {
          const st = lstatSync(agentSocket);
          if (st.isSymbolicLink() || !st.isSocket()) {
            issues.push(`secrets broker agent_socket must be a real Unix socket (not a symlink): ${agentSocket}`);
          } else {
            agentSocketValid = true;
          }
        } catch (err) {
          issues.push(`cannot inspect secrets broker agent_socket ${agentSocket}: ${err.message}`);
        }
      }
    }

    if (!brokerSummary && agentSocketValid) {
      try {
        const client = opts.socketClient ?? new BrokerSocketClient({
          socketPath: agentSocket,
          timeoutMs: opts.socketTimeoutMs ?? 5000,
        });
        const res = await client.request('GET', '/config-summary');
        if (res.status !== 200 || !res.json?.ok) {
          issues.push(`secrets broker /config-summary returned status ${res.status}: ${res.json?.error || 'error'}`);
        } else {
          brokerSummary = res.json;
        }
      } catch (err) {
        issues.push(`secrets broker /config-summary unavailable on ${agentSocket}: ${err?.message || String(err)}`);
      }
    } else if (!brokerSummary && !opts.skipSocketCheck && !agentSocketValid) {
      issues.push('secrets broker policy summary is unavailable because agent_socket is not reachable');
    }

    if (brokerSummary) {
      if (!brokerSummary.requireChatAuth || !brokerSummary.hasTurnOriginSocket) {
        issues.push('secrets broker requires transport.turn_origin_socket and enabled chat authentication');
      }
      const hasNoticeChannel = Boolean(
        brokerSummary.hasNoticeChannel ?? (brokerSummary.hasNoticeScript || brokerSummary.hasDaemonNoticeRelay),
      );
      if (!hasNoticeChannel) {
        issues.push(
          'secrets broker has no transport.notice_script or transport.daemon_systemd_unit notice relay configured; out-of-band notices cannot reach owner',
        );
      }
      if (!brokerSummary.hasOwners) {
        issues.push('secrets broker policy.owners is empty; /secret DM owner commands will deny everyone');
      }
      if (brokerSummary.requireChatAuth) {
        for (const [pName, pInfo] of Object.entries(brokerSummary.profiles ?? {})) {
          if ((pInfo?.chatsCount ?? 0) === 0) {
            issues.push(`broker profile "${pName}" must declare explicit chats binding in policy.yaml while chat auth is active`);
          }
        }
      }
    }
  } else {
    if (platform === 'darwin') {
      // Mode A on macOS runs as the one non-root user: no runner user, no root daemon.
      const uid = opts.uid ?? (typeof process.getuid === 'function' ? process.getuid() : -1);
      if (uid === 0) {
        issues.push('secrets Mode A on macOS must run as the one non-root user: a root daemon cannot run actions, notice scripts or env exports (they are Linux only)');
      }
    }
    if (platform === 'linux') {
      issues.push(
        'plugins.secrets.config.mode="local" (Mode A) is unsafe on Linux because same-UID agents can read local vault files; use separate-user broker mode instead',
      );
    }

    if (policy?.vault?.keychain_service) {
      if (platform !== 'darwin') issues.push('policy.vault.keychain_service (Mode A Keychain) is supported only on macOS');
      if (policy.vault.keychain_readable_by_same_user !== true) issues.push(KEYCHAIN_REFUSED);
    }
    const unlockMode = policy?.vault?.unlock ?? 'unattended';
    const syncKind = policy?.vault?.sync?.kind ?? 'none';
    if (pluginConfig.unlock !== undefined && policy?.vault?.unlock && pluginConfig.unlock !== policy.vault.unlock) {
      issues.push(
        `plugins.secrets.config.unlock (${pluginConfig.unlock}) conflicts with policy.vault.unlock (${policy.vault.unlock}); policy controls broker unlock mode`,
      );
    }
    if (unlockMode !== 'sealed' || syncKind === 'gdrive') {
      const unsafeEntries = findUnsafeEntries(cfg, platform);
      if (unsafeEntries.length > 0) {
        issues.push(
          syncKind === 'gdrive'
            ? `secrets Mode A with gdrive sync refuses instance with unsandboxed or unsafe-backend profile(s) due to plaintext Drive credentials: ${unsafeEntries.join(', ')}. Sandbox all profiles on supported backends or install separate-user broker mode`
            : `secrets Mode A unattended mode refuses instance with unsandboxed or unsafe-backend profile(s): ${unsafeEntries.join(', ')}. Sandbox all profiles on supported backends, switch policy vault.unlock to "sealed", or install separate-user broker mode`,
        );
      }
    }

    const privatePaths = cfg?.defaults?.private_paths;
    for (const item of collectLocalModePaths(stateDir, pluginConfig, policy)) {
      if (!privatePathCovers(privatePaths, item.path, home)) {
        issues.push(
          `defaults.private_paths must cover ${item.label} (${item.path}) when running secrets plugin in local (Mode A) mode`,
        );
      }
    }
  }

  const owners = Array.isArray(pluginConfig.owners) && pluginConfig.owners.length > 0
    ? pluginConfig.owners
    : cfg?.turn_origin?.owners;
  if (!Array.isArray(owners) || owners.length === 0) {
    issues.push('secrets plugin: turn_origin.owners (or plugin config owners) is empty; /secret DM commands will deny everyone');
  }

  const no2fa = mode === 'local' && policy ? twoFactorConfigProblem(policy, 'page') : brokerSummary?.twoFactorProblem;
  if (no2fa) issues.push(`secrets plugin: ${no2fa}`);

  const approvalChat = pluginConfig.approval_chat ?? cfg?.defaults?.handoff;
  if (typeof approvalChat !== 'string' || !/^(whatsapp|telegram):\S+$/.test(approvalChat)) {
    issues.push('secrets plugin: set plugins.secrets.config.approval_chat or defaults.handoff so approval notices have a target chat');
  } else {
    const problem = approvalChatProblem(approvalChat, owners);
    const end = isUnknownLidChat(approvalChat, owners) ? '. If it is not the owner\'s own direct chat, correct it: approval messages go there' : ', so approval messages are not sent';
    if (problem) issues.push(`secrets plugin: approval_chat "${approvalChat}" ${problem}${end}`);
  }

  issues.push(...profileChatLines(cfg, brokerSummary?.profiles, { owners, canSwipe: opts.canSwipe !== false, canTell: opts.canTell !== false }).map((l) => `secrets plugin: ${l}`));

  const originGroup = cfg?.turn_origin?.socket?.group;
  const brokerGroup = pluginConfig.broker_group ?? 'angelia-secrets';
  const runnerGroup = pluginConfig.runner_group ?? 'angelia-secrets-run';
  const agentGroup = brokerSummary?.agentGroup ?? policy?.transport?.agent_group ?? pluginConfig.agent_group ?? 'angelia';
  if (
    originGroup &&
    (originGroup === brokerGroup ||
      originGroup === runnerGroup ||
      originGroup === agentGroup ||
      originGroup === 'root' ||
      originGroup === 'wheel')
  ) {
    issues.push(
      `turn_origin.socket.group "${originGroup}" should be a dedicated shared group (such as "angelia-origin"), not "${originGroup}"`,
    );
  }

  // Hardening: the broker asks the daemon over the relay, and the plugin answers from this socket.
  const brokerChatAuth = brokerSummary?.hasTurnOriginSocket ?? Boolean(policy?.transport?.turn_origin_socket);
  if (brokerChatAuth && !cfg?.turn_origin?.socket?.path) {
    issues.push('secrets broker chat checks need routing.yaml turn_origin.socket.path (the plugin answers the broker\'s turn-origin relay from it)');
  }

  const ownerTurnProfiles = brokerSummary
    ? (brokerSummary.ownerTurnProfiles ?? [])
    : ownerTurnProfilesFromPolicy(policy);
  if (ownerTurnProfiles.length > 0) {
    if (!cfg?.turn_origin?.socket?.path || !cfg?.turn_origin?.socket?.group) {
      issues.push('owner-turn rules require turn_origin.socket.path and turn_origin.socket.group in routing.yaml');
    }
    if (mode === 'broker') {
      const hasLinuxUnit = brokerSummary?.hasDaemonSystemdUnit ?? Boolean(policy?.transport?.daemon_systemd_unit);
      if (platform === 'linux' && !hasLinuxUnit) {
        issues.push('owner-turn rules in Linux broker mode require policy.transport.daemon_systemd_unit for MainPID verification');
      }
    }
    const unsafeInstance = findUnsafeEntries(cfg, platform);
    if (unsafeInstance.length > 0) {
      issues.push(
        `owner-turn rules cannot be trusted while instance has unsandboxed profile(s): ${unsafeInstance.join(', ')}`,
      );
    }
    const routes = Array.isArray(cfg?.routes) ? cfg.routes : [];
    for (const pName of ownerTurnProfiles) {
      const p = cfg?.profiles?.[pName];
      if (!p) {
        issues.push(`owner-turn policy profile "${pName}" does not exist in routing.yaml profiles`);
        continue;
      }
      if ((p.backend ?? 'claude-code') !== 'claude-code' || p.sandbox !== true || p.permission_mode !== 'acceptEdits' || p.isolated !== true) {
        issues.push(
          `owner-turn profile "${pName}" must have backend="claude-code", sandbox=true, permission_mode="acceptEdits", and isolated=true`,
        );
      }
      const chatsCount = brokerSummary?.profiles?.[pName]?.chatsCount ?? policy?.profiles?.[pName]?.chats?.length ?? 0;
      if (chatsCount === 0) {
        issues.push(`owner-turn policy profile "${pName}" must declare explicit chats binding in policy.yaml`);
      }
      if (!routes.some((r) => r?.profile === pName)) {
        issues.push(`owner-turn policy profile "${pName}" has no matching route in routing.yaml`);
      }
      if (Array.isArray(policy?.profiles?.[pName]?.chats)) {
        for (const cKey of policy.profiles[pName].chats) {
          const matchesRoute = routes.some((r) => {
            if (!r || r.profile !== pName) return false;
            const full = r.thread ? `${r.platform}:${r.chat}:${r.thread}` : `${r.platform}:${r.chat}`;
            return full === cKey || (!r.thread && cKey.startsWith(`${r.platform}:${r.chat}:`));
          });
          if (!matchesRoute) {
            issues.push(`owner-turn policy profile "${pName}" chat "${cKey}" does not map to a matching route for "${pName}"`);
          }
        }
      }
    }
  }

  if (typeof opts.onWarning === 'function') {
    const warnings = collectConfigWarnings(cfg, stateDir, pluginConfig, {
      ...opts,
      policy,
      brokerSummary,
    });
    for (const w of warnings) {
      opts.onWarning(w);
    }
  }

  return issues;
}

export function collectConfigWarnings(cfg, stateDir, pluginConfig = {}, opts = {}) {
  const warnings = [];
  const mode = pluginConfig.mode ?? 'broker';
  let policy = opts.policy ?? null;
  if (!policy && mode === 'local' && typeof pluginConfig.policy_path === 'string' && pluginConfig.policy_path.trim()) {
    try {
      policy = loadPolicy(pluginConfig.policy_path, {
        enforceOwnership: false,
        workspaceDirs: opts.workspaceDir ? [opts.workspaceDir] : [],
      });
    } catch {
      policy = null;
    }
  }
  const summary = opts.brokerSummary ?? (policy ? summaryFromPolicy(policy) : null);
  const hasKdbxGdriveWithoutGroup = summary?.hasKdbxGdriveWithoutGroup ?? (
    (policy?.vault?.backend ?? summary?.vaultBackend ?? null) === 'kdbx' &&
    (policy?.vault?.sync?.kind ?? summary?.syncKind ?? 'none') === 'gdrive' &&
    !(policy?.vault?.kdbx_group ?? summary?.kdbxGroup ?? null)
  );
  const hasBroadGdriveScope = summary?.hasBroadGdriveScope ?? (
    (policy?.vault?.sync?.kind ?? summary?.syncKind ?? 'none') === 'gdrive' &&
    (policy?.vault?.sync?.scope ?? summary?.syncScope ?? 'drive.file') === 'drive'
  );

  const platform = opts.platform ?? process.platform;
  const runner = policy?.runner;
  if (mode === 'local' && platform === 'darwin' && runner && (runner.uid !== undefined || runner.uid_user !== undefined)) {
    warnings.push('policy.runner is not used on macOS: Mode A runs actions as the daemon user (a separate runner user is Linux only)');
  }

  for (const [name, a] of Object.entries(policy?.actions ?? {})) {
    if (pageCheckState(a) === 'unchecked') {
      warnings.push(`policy.actions.${name} uses a Chrome login script that does not check the exact page, so it asks on every run; run scripts/setup-easy-login.mjs, then restart`);
    }
  }
  if (hasKdbxGdriveWithoutGroup) {
    warnings.push(
      'policy.vault.sync.kind is "gdrive" without policy.vault.kdbx_group; all unlocked KDBX entries are accessible to Angelia. Consider setting vault.kdbx_group (for example "Angelia") to scope entries to a dedicated subfolder.',
    );
  }
  if (hasBroadGdriveScope) {
    warnings.push(
      'policy.vault.sync.scope is "drive", granting broad access to all Google Drive files; prefer "drive.file" when per-file consent suffices.',
    );
  }
  return warnings;
}

export async function checkSecretsConfigDetailed(cfg, stateDir, pluginConfig = {}, opts = {}) {
  const warnings = [];
  const errors = await checkSecretsConfig(cfg, stateDir, pluginConfig, {
    ...opts,
    onWarning: (w) => {
      warnings.push(w);
      opts.onWarning?.(w);
    },
  });
  return { errors, warnings };
}
