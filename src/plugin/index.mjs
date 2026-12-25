import { accessSync, chmodSync, constants as fsConstants, mkdirSync } from 'node:fs';
import { join } from 'node:path';

function resolveOnPath(name) {
  for (const dir of String(process.env.PATH ?? '').split(':')) {
    if (!dir.startsWith('/')) continue;
    const p = join(dir, name);
    try {
      accessSync(p, fsConstants.X_OK);
      return p;
    } catch {
      // next
    }
  }
  return null;
}
import { ApprovalEngine, TwoFactorStore } from '../broker/approvals.mjs';
import { BrokerCore } from '../broker/core.mjs';
import { cloudflaredNote, validateGhHostname, validateTmuxTarget } from '../broker/drops.mjs';
import { loadPolicy } from '../broker/policy.mjs';
import { AuditLogger } from '../broker/security/audit.mjs';
import { ensurePrivateDir, logMetadataOnly } from '../broker/security/fs-safe.mjs';
import { createSyncAdapterFromPolicy, createVaultFromPolicy } from '../broker/storage/factory.mjs';
import { UnlockManager, initVaultWithUnattendedRecovery } from '../broker/storage/unlock.mjs';
import { zeroBuffer } from '../broker/storage/vault.mjs';
import { TunnelManager } from '../broker/web/tunnels.mjs';
import { approvalChatProblem, assertLocalModeAllowed, checkSecretsConfig, findScopedSecretsConfigIssues, isUnknownLidChat, profileChatLines, profileChatProblem, saysSenderKind, swipeProblem } from './checks.mjs';
import { BrokerPollBackoff, DROP_LINK_WARNING, DropLinkRegistry, cleanErrorText } from './drop-guard.mjs';
import { publicSuffixProblem } from '../broker/entry-select.mjs';
import { autoUnlockFromKeychain } from './keychain-unlock.mjs';
import { createKeychain } from '../shared/keychain.mjs';
import { feedClaudeLoginCode, runGhLoginWithToken, verifyTmuxPaneExists } from './claude-login.mjs';
import { effectiveOwners, ownerIdFromInbound, ownerIdInDm, ownerIdInSharedChat } from './owner-gate.mjs';
import { parsePolicyCommand, weakDefaultNote } from './policy-command.mjs';
import { OpenRequestStore } from '../broker/open-requests.mjs';
import { LoginPageStore } from '../broker/login-pages.mjs';
import { answerOriginRequest, runOriginRelayLoop } from './origin-relay.mjs';
import { BrokerSocketClient, InProcessBrokerClient } from './socket-client.mjs';
import { MOVED_WHY, SwipeAnswers, holdsApprovalSecret, isPrivateChatKey, maskApprovalCodes, noticeText, sharedChatText, slowLine } from './swipe-answers.mjs';

export const apiVersion = 1;
export const name = 'secrets';
const MAX_PLUGIN_WAIT_MS = 20_000;
// The host gives onStart 10 s: wait this long for the automatic unlock, then let it finish on its own.
// The core waits this long for the swipe handler (its own limit is 30 s). The handler answers earlier, so the
// core never says "not confirmed" about an answer that is only slow.
const SWIPE_CORE_LIMIT_MS = 25_000;
const SWIPE_ANSWER_MS = 20_000;
const AUTO_UNLOCK_START_WAIT_MS = 3_000;

const AUTO_UNLOCK_WARNING = 'Warning: with auto-unlock on, every program of your Mac user can read the vault password, and with it the whole vault. That includes the shell commands of your agents.';
const AUTO_UNLOCK_MAC_ONLY = 'Auto-unlock is only for a Mac. A server opens its vault by itself when its policy says "unlock: unattended" (the server setup does that); with "unlock: sealed", send /secret unlock after each restart.';

/** On or off, in one line. */
function autoUnlockLine({ on, password, unlockMode }) {
  if (unlockMode !== 'sealed') return 'Auto-unlock: not needed, this vault opens with its key file.';
  if (on) {
    return password === 'missing'
      ? 'Auto-unlock: on, but the password is not in your Keychain, so the vault stays locked after a restart. Send /secret auto-unlock on to store it again, or off.'
      : 'Auto-unlock: on, the vault opens by itself after a restart.';
  }
  return password === 'found'
    ? 'Auto-unlock: off, but the vault password is still in your Keychain. Send /secret auto-unlock off to delete it.'
    : 'Auto-unlock: off, you send /secret unlock after each restart.';
}

function routeKey(r) {
  return r.thread ? `${r.platform}:${r.chat}:${r.thread}` : `${r.platform}:${r.chat}`;
}

function profileForChatKey(cfg, key) {
  const routes = cfg?.routes;
  if (!Array.isArray(routes) || typeof key !== 'string' || !key) return null;
  const exact = routes.find((r) => routeKey(r) === key);
  if (exact?.profile) return exact.profile;

  const firstColon = key.indexOf(':');
  const lastColon = key.lastIndexOf(':');
  if (firstColon > 0 && lastColon > firstColon) {
    const chatWideKey = key.slice(0, lastColon);
    const wide = routes.find((r) => !r.thread && `${r.platform}:${r.chat}` === chatWideKey);
    if (wide?.profile) return wide.profile;
  }
  return null;
}

/** The language of a chat's lines: its profile's, else the default, else English. */
function langForChatKey(cfg, key) {
  const profile = profileForChatKey(cfg, key);
  const own = profile && cfg?.profiles && Object.hasOwn(cfg.profiles, profile) ? cfg.profiles[profile]?.language : undefined;
  return (own ?? cfg?.defaults?.language) === 'he' ? 'he' : 'en';
}

function splitTokens(raw) {
  return String(raw ?? '').trim().split(/\s+/).filter(Boolean);
}

const MAX_LIST_REPLY_NAMES = 50;
const MAX_LIST_REPLY_CHARS = 1500;

function formatOwnerSecretListReply({ names, total, matched, truncated = false, prefix = '' }) {
  if (!Array.isArray(names) || names.length === 0 || matched === 0) {
    return prefix ? `No secrets matching prefix "${prefix}".` : 'Vault is empty.';
  }
  const shown = [];
  let charLen = 0;
  for (const item of names) {
    if (shown.length >= MAX_LIST_REPLY_NAMES) break;
    const addedLen = shown.length === 0 ? item.length : 2 + item.length;
    if (shown.length > 0 && charLen + addedLen > MAX_LIST_REPLY_CHARS) break;
    shown.push(item);
    charLen += addedLen;
  }
  const wasCut = Boolean(truncated) || shown.length < matched;
  if (!wasCut) {
    return prefix
      ? `Secrets matching "${prefix}" (${matched} of ${total}): ${shown.join(', ')}`
      : `Secrets (${matched}): ${shown.join(', ')}`;
  }
  const remaining = Math.max(0, matched - shown.length);
  const scopeDesc = prefix ? ` matching "${prefix}"` : '';
  return `Secrets (showing ${shown.length} of ${matched}${scopeDesc}): ${shown.join(', ')} (+${remaining} more; use /secret list <prefix> or angelia-secrets-admin list)`;
}

const MAX_PAGES_REPLY = 30;

/** The owner's list of approved login pages, newest first. */
function formatLoginPagesReply(pages) {
  if (pages.length === 0) return 'No approved login pages. The first login on each page asks you.';
  const clean = (s) => `\u2068${String(s).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '?')}\u2069`;
  const shown = pages.slice(-MAX_PAGES_REPLY).reverse();
  return [
    `Approved login pages (${shown.length < pages.length ? `newest ${shown.length} of ${pages.length}` : pages.length}):`,
    ...shown.map((p) => `${p.id} ${clean(p.title)} (${clean(p.action)}): ${clean(`\`${p.text}\``)}`),
    'To forget one: /secret pages forget <page id>',
  ].join('\n');
}

const MAX_MISSING_LINES = 20;

/** `/secret status` lines for pinned actions whose secrets are missing. Names only, never values. */
export function formatMissingSecretsLines(ownerRes) {
  if (!ownerRes) return ['Pinned-action secrets: not checked (broker did not answer).'];
  if (ownerRes.status === 404) {
    return ['Pinned-action secrets: not checked (this broker is older and has no /owner/action-secrets; upgrade it).'];
  }
  if (ownerRes.status !== 200 || !ownerRes.json?.ok) {
    return [`Pinned-action secrets: not checked (${cleanErrorText(String(ownerRes.json?.error || `status ${ownerRes.status}`))}).`];
  }
  const { unlocked, missing, actionCount } = ownerRes.json;
  if (!unlocked) return ['Pinned-action secrets: not checked while the vault is locked.'];
  if (!Array.isArray(missing) || missing.length === 0) {
    return [actionCount > 0 ? `Pinned-action secrets: all present (${actionCount} action(s)).` : 'Pinned-action secrets: no pinned actions.'];
  }
  const lines = missing.slice(0, MAX_MISSING_LINES).map((m) => `${m.action} needs ${m.secret}: missing`);
  if (missing.length > MAX_MISSING_LINES) lines.push(`... and ${missing.length - MAX_MISSING_LINES} more`);
  return lines;
}

function parsePluginWaitMs(raw, fallback = MAX_PLUGIN_WAIT_MS) {
  let n = fallback;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    n = raw;
  } else if (typeof raw === 'string' && raw.trim() !== '') {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) n = parsed;
  }
  return Math.max(0, Math.min(MAX_PLUGIN_WAIT_MS, n));
}

function parseDropOptions(tokens) {
  let transport;
  let ttlSeconds;
  let approvalId;
  const positional = [];
  const passthroughArgs = [];

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    if (tok === '--') {
      passthroughArgs.push(...tokens.slice(i + 1));
      break;
    }
    const lower = tok.toLowerCase();
    if (lower.startsWith('via:')) {
      const val = lower.slice(4);
      if (val !== 'localhost' && val !== 'tailscale' && val !== 'cloudflared') {
        throw new Error(`Invalid drop transport "${tok}". Use via:localhost, via:tailscale, or via:cloudflared.`);
      }
      transport = val;
    } else if (lower.startsWith('ttl:')) {
      const rawTtl = tok.slice(4);
      if (!/^\d+$/.test(rawTtl)) {
        throw new Error(`Invalid ttl option "${tok}". Use ttl:<seconds> (60..900).`);
      }
      ttlSeconds = Number.parseInt(rawTtl, 10);
    } else if (lower.startsWith('approval:')) {
      const rawApproval = tok.slice('approval:'.length).trim();
      if (!rawApproval) {
        throw new Error('Invalid approval option "approval:". Use approval:<approvalId>.');
      }
      approvalId = rawApproval;
    } else {
      positional.push(tok);
    }
  }
  return { transport, ttlSeconds, approvalId, positional, passthroughArgs };
}

function formatDropApprovalRetry(sub, argTokens, approvalId) {
  const beforeSep = [];
  let afterSep = null;
  for (let i = 0; i < argTokens.length; i++) {
    if (argTokens[i] === '--') {
      afterSep = argTokens.slice(i);
      break;
    }
    if (!argTokens[i].toLowerCase().startsWith('approval:')) {
      beforeSep.push(argTokens[i]);
    }
  }
  beforeSep.push(`approval:${approvalId}`);
  const combined = afterSep ? [...beforeSep, ...afterSep] : beforeSep;
  return `/secret ${sub} ${combined.join(' ')}`;
}

export function register(api) {
  return registerImpl(api, null);
}

// Test-only entry: lets tests inject a fake TunnelManager. Not reachable through register(),
// so a host passing extra arguments cannot inject one.
export function registerWithTestOverridesForTests(api, testOverrides) {
  return registerImpl(api, testOverrides);
}

function registerImpl(api, testOverrides) {
  const features = Array.isArray(api?.features) ? api.features : [];
  if (!features.includes('private-paths') || !features.includes('cli-call')) {
    throw new Error(
      `angelia-plugin-secrets requires Angelia core features "private-paths" and "cli-call" (got ${JSON.stringify(features)}); upgrade angelia-gateway`,
    );
  }

  const pluginCfg = api.config ?? {};
  const mode = pluginCfg.mode ?? 'broker';
  // Auto-unlock keeps the vault password in the login Keychain: only where this daemon opens the vault itself, on a Mac.
  const canAutoUnlock = mode === 'local' && (testOverrides?.platform ?? process.platform) === 'darwin';
  let client = null;
  let localBroker = null;
  let localVault = null;
  let localUnlock = null;
  let localSync = null;
  let localPolicy = null;
  let localStateDir = null;
  let localSyncInitPromise = null;
  let autoUnlockPromise = null;
  let runtimeRef = null;
  let originRelayAbort = null;
  // The daemon's own turn-origin socket (routing.yaml turn_origin.socket.path). Without it the
  // relay does not run, and the broker's chat checks fail closed.
  const originSocketPath = () => api.cfg?.turn_origin?.socket?.path;
  let noticePollInFlight = false;
  let noticeRelayWarned = false;
  const activeLoginWatchers = new Map();
  const dropLinks = testOverrides?.dropLinks ?? new DropLinkRegistry();
  const pollBackoff = new BrokerPollBackoff(testOverrides?.pollBackoff ?? {});
  let pollTimer = null;
  let pollStopped = false;
  // Secrets settings in a profile or route block are never read (one broker per daemon): say so
  // loudly at start, in the status, and in /secret status, instead of silently running another mode.
  const scopedConfigIssues = findScopedSecretsConfigIssues(api.cfg);
  for (const issue of scopedConfigIssues) {
    api.log?.(`secrets config error: ${issue}`);
  }
  let statusSnapshot = {
    mode,
    reachable: false,
    unlocked: null,
    checkedAt: null,
  };

  if (mode === 'broker') {
    client = new BrokerSocketClient({
      socketPath: pluginCfg.agent_socket ?? '/run/angelia-secrets/agent.sock',
      timeoutMs: pluginCfg.socket_timeout_ms ?? 15_000,
    });
  }

  const swipes = new SwipeAnswers();
  // An older core cannot tell the plugin about a reply: the message then asks for the code.
  const canSwipe = features.includes('reply-handler') && typeof api.registerReplyHandler === 'function';
  const canTell = saysSenderKind(api.angeliaVersion);

  const swipeLimits = { core: SWIPE_CORE_LIMIT_MS, answer: SWIPE_ANSWER_MS, ...testOverrides?.swipeLimits };
  // Why the core did not take the last swipe message, for the log and /secret status.
  let swipeRefused = null;

  const approvalChatOf = (cfg) => pluginCfg.approval_chat ?? cfg?.defaults?.handoff;
  // Chats where an owner wrote a /secret command: WhatsApp has two ids for one person, and the owners list may have
  // the other one.
  const ownerChats = new Set();
  let lastChatProblem = null;
  /** The owner heard, since the start, that approval messages are off. */
  let offTold = false;
  /** Requests whose message was not sent, so that the caller hears it: nobody can approve them. */
  const unsentRequests = new Set();
  /** Requests that could not be asked in their profile's own chat, with the reason: that chat is not tried again. */
  const movedRequests = new Map();
  /** The broker knows that this daemon started, so it asks again what only a message from before could answer. */
  let startTold = false;

  /** Why nothing is sent to the approval chat, or null. */
  function noticesOff(cfg) {
    const chat = approvalChatOf(cfg);
    const owners = effectiveOwners(cfg, pluginCfg.owners);
    if (isUnknownLidChat(chat, owners)) return null;
    const why = approvalChatProblem(chat, owners);
    return why && !(ownerChats.has(chat) && approvalChatProblem(chat, [chat]) === null) ? `approval_chat ${why}` : null;
  }

  /** What the owner has to write so that messages come to the chat of this command. `why`: from noticesOff. */
  function noticesOffHelp(why, ctx) {
    const owners = effectiveOwners(api.cfg, pluginCfg.owners);
    const chat = [ctx.key, ownerIdFromInbound(ctx.inbound)].find((k) => isUnknownLidChat(k, owners) || approvalChatProblem(k, owners) === null);
    return `${why}. To correct it, write this in the routing table under plugins.secrets.config: approval_chat: "${chat ?? 'your own direct chat, as in owners'}". Then run angelia accept, and send /restart.`;
  }

  /** The answer for a request that waits for an approval nobody was asked for; null when all is well. */
  function unsentAnswer(res) {
    if (!/^approval_(?:required|pending)$/.test(res.json?.status) || !unsentRequests.has(res.json.approvalId)) return null;
    const why = noticesOff(api.cfg);
    const moved = movedRequests.get(res.json.approvalId);
    return { status: 409, json: { ok: false, error: `the owner was not asked, so nobody can approve this: ${why
      ? `${why}. The owner must correct approval_chat or owners of the secrets plugin (if it is the owner's own direct chat, one /secret status from there is enough until the next restart)`
      : 'the message could not be sent. Try again in 5 minutes'}${moved ? `. The chat of the profile was no way either: ${MOVED_WHY.en[moved]}` : ''}` } };
  }

  /** Why approval messages ask for the code and not for a swipe, in one line; null when they can be swiped. */
  function swipesOff(cfg) {
    if (noticesOff(cfg)) return null; // nothing is sent at all, and that is said
    const why = swipeProblem(cfg, approvalChatOf(cfg), canSwipe) ?? swipeRefused;
    return why ? `swipe answers are off, so approval messages ask for the code: ${why}` : null;
  }

  /** Sends with reply tracking. The core refuses before it sends anything when no reply could arrive. */
  async function sendTracked(chat, item, lang) {
    try {
      const sent = await runtimeRef.send(chat, noticeText(item, { lang, swipe: true }), { source: null, trackReplies: true });
      swipes.track(sent?.ids, item.reply, lang);
      swipeRefused = null;
      return true;
    } catch (err) {
      const raw = err?.message || String(err);
      const why = cleanErrorText(raw);
      // Any other error can mean that a part went out: no second message then.
      if (!/^trackReplies: [^]*nothing was sent$/.test(raw)) throw err;
      if (swipeRefused !== why) api.log?.(`swipe answers are off, the message asks for the code: ${why}`);
      swipeRefused = why;
      return false;
    }
  }

  /**
   * Asks in the profile's own chat, which others can read. The one place that sends an approval there.
   * @returns {Promise<string | null>} null: it is there; else why not (a key of MOVED_WHY)
   */
  async function askInSharedChat(item) {
    const { key, profile } = item.reply.chat;
    const problem = profileChatProblem(api.cfg, { chat: key, profile, owners: effectiveOwners(api.cfg, pluginCfg.owners), canSwipe, canTell });
    if (problem) return problem;
    const lang = langForChatKey(api.cfg, key);
    const text = sharedChatText(item, { lang });
    if (text === null) return 'text';
    try {
      const sent = await runtimeRef.send(key, text, { source: null, trackReplies: true });
      if (!Array.isArray(sent?.ids) || sent.ids.length === 0) return 'failed';
      swipes.track(sent.ids, item.reply, lang, { shared: true });
      return null;
    } catch (err) {
      const raw = err?.message || String(err);
      api.log?.(`an approval request was not sent to ${key}: ${cleanErrorText(raw)}`);
      return /^trackReplies: [^]*nothing was sent$/.test(raw) ? 'refused' : 'failed';
    }
  }

  /** The request for the private chat with the reason, or null when it was asked in the profile's own chat. */
  async function askInOwnChat(item) {
    let why = movedRequests.get(item.approvalId);
    if (!why) {
      why = await askInSharedChat(item);
      if (why === null) return null;
      movedRequests.set(item.approvalId, why);
      if (movedRequests.size > 256) movedRequests.delete(movedRequests.keys().next().value);
      api.log?.(`an approval request of profile ${item.reply.chat.profile} goes to the private chat: ${MOVED_WHY.en[why]}`);
      // The broker then names it in no other chat, and it does not count there.
      try {
        await (await ensureClient()).request('POST', '/daemon/notices', { movedIds: [item.approvalId] });
      } catch (err) {
        logMetadataOnly('plugin', 'moved-request-not-told', err);
      }
    }
    return { ...item, reply: { ...item.reply, moved: { profile: item.reply.chat.profile, why } } };
  }

  /** Why the own approval chats of profiles cannot be used, one line each. */
  async function ownChatProblems() {
    const res = await (await ensureClient()).request('GET', '/config-summary');
    if (res.status !== 200) return [];
    return profileChatLines(api.cfg, res.json?.profiles, { owners: effectiveOwners(api.cfg, pluginCfg.owners), canSwipe, canTell });
  }

  async function logOwnChatProblems() {
    try {
      for (const line of await ownChatProblems()) api.log?.(`secrets: ${line}`);
    } catch (err) {
      logMetadataOnly('plugin', 'approval-chat-check-failed', err);
    }
  }

  /**
   * `notice`: a text, or a broker notice; its `reply` part (an approval request) is for this daemon only.
   * @returns {Promise<boolean>} false: it stays at the broker for another try
   */
  async function sendNoticeToOwner(notice) {
    const item = typeof notice === 'string' ? { text: notice } : notice;
    const ended = Boolean(item.reply?.expiresAt) && Date.now() >= item.reply.expiresAt;
    if (ended) api.log?.('an approval request ended before its message could go out; it was not sent');
    const sent = !ended && await deliverNotice(item);
    // The one place that knows it, for each way in which nothing went out.
    if (item.approvalId) {
      if (sent) unsentRequests.delete(item.approvalId);
      else unsentRequests.add(item.approvalId);
      if (unsentRequests.size > 256) unsentRequests.delete(unsentRequests.values().next().value);
    }
    return sent || ended;
  }

  /**
   * A line about a request, for the chat that it came from. With a source, so the agent there reads it at its next turn.
   * @returns {Promise<boolean>} false: that chat cannot take it, and the owner's private chat gets it
   */
  async function postInAgentChat({ post: { key, profile, here }, text, texts }) {
    if (!key || !(here || key === approvalChatOf(api.cfg)) || profileForChatKey(api.cfg, key) !== profile) return false;
    try {
      await runtimeRef.send(key, texts?.[langForChatKey(api.cfg, key)] ?? text, { source: 'secrets' });
      return true;
    } catch (err) {
      api.log?.(`a line about a request was not sent to ${key}: ${cleanErrorText(err?.message || String(err))}`);
      return false;
    }
  }

  /** @returns {Promise<boolean>} did it go out? */
  async function deliverNotice(item) {
    if (!runtimeRef) {
      api.log?.('dropped secrets notice: runtime sender is unavailable (refusing LLM notifyOwner fallback)');
      return false;
    }
    if (item.post && await postInAgentChat(item)) return true;
    if (item.reply?.chat) {
      const moved = await askInOwnChat(item);
      if (moved === null) return true;
      item = moved;
    }
    const targetChat = approvalChatOf(api.cfg);
    const problem = noticesOff(api.cfg);
    if (problem !== lastChatProblem) {
      lastChatProblem = problem;
      if (problem) api.log?.(`secrets messages are not sent: ${problem}`);
    }
    if (problem) return false;
    try {
      const lang = langForChatKey(api.cfg, targetChat);
      if (!item.reply?.texts) {
        await runtimeRef.send(targetChat, item.texts?.[lang] ?? item.text, { source: null });
        return true;
      }
      if (canSwipe && isPrivateChatKey(targetChat) && await sendTracked(targetChat, item, lang)) return true;
      await runtimeRef.send(targetChat, noticeText(item, { lang, swipe: false }), { source: null });
      return true;
    } catch (err) {
      api.log?.(`failed to send notice to approval_chat ${targetChat}: ${err?.message || String(err)}`);
      return false;
    }
  }

  // One poll: status first; notices only while the broker answers. The next poll is scheduled with
  // exponential back-off while the socket is missing (cap 5 min), and a log line is written only when
  // the state changes, not every 3 s.
  function schedulePoll(delayMs) {
    if (pollStopped || !runtimeRef) return;
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = setTimeout(() => {
      pollTimer = null;
      void pollBrokerOnce();
    }, delayMs);
    pollTimer.unref?.();
  }

  async function pollBrokerOnce({ skipStatus = false } = {}) {
    let delayMs = pollBackoff.nextDelayMs();
    try {
      if (!skipStatus) {
        const snap = await refreshStatusSnapshot(2_500);
        const rec = pollBackoff.record(Boolean(snap.reachable), snap.error ?? null, snap.errorCode ?? null);
        delayMs = rec.delayMs;
        if (rec.logLine) api.log?.(rec.logLine);
      }
      if (pollBackoff.state === 'up') await flushBrokerNotices();
    } catch (err) {
      api.log?.(`secrets broker poll error: ${cleanErrorText(err?.message || String(err))}`);
    } finally {
      schedulePoll(delayMs);
    }
  }

  // A /secret request that reached the broker while the poll was backing off: poll now, so queued
  // notices (approvals, 2FA links) do not wait up to 5 min.
  function kickPollIfDown() {
    if (mode === 'broker' && pollBackoff.state === 'down' && runtimeRef && !pollStopped) {
      schedulePoll(0);
    }
  }

  async function flushBrokerNotices() {
    if (mode !== 'broker' || !runtimeRef || noticePollInFlight) return;
    noticePollInFlight = true;
    try {
      const c = await ensureClient();
      const res = await c.request('POST', '/daemon/notices', { drain: false, ...(startTold ? {} : { started: true }) });
      if (res.status === 403) {
        if (!noticeRelayWarned) {
          noticeRelayWarned = true;
          api.log?.(`secrets broker notice relay unavailable: ${res.json?.error || 'forbidden'}`);
        }
        return;
      }
      if (res.status === 200 && !startTold) {
        startTold = true;
        void logOwnChatProblems();
      }
      if (res.status !== 200 || !Array.isArray(res.json?.notices) || res.json.notices.length === 0) return;
      const ackIds = [];
      for (const item of res.json.notices) {
        if (!item || typeof item.text !== 'string' || !item.text) continue;
        const sent = await sendNoticeToOwner(item);
        if (sent && typeof item.id === 'string' && item.id) {
          ackIds.push(item.id);
        }
      }
      if (ackIds.length > 0) {
        await c.request('POST', '/daemon/notices', { ackIds });
      }
    } catch (err) {
      api.log?.(`secrets broker notice poll failed: ${err?.message || String(err)}`);
    } finally {
      noticePollInFlight = false;
    }
  }

  async function refreshStatusSnapshot(timeoutMs = 2_500) {
    if (mode === 'local' && !client && !pluginCfg.policy_path) {
      statusSnapshot = {
        mode,
        reachable: false,
        unlocked: null,
        error: 'local mode requires plugins.secrets.config.policy_path',
        checkedAt: new Date().toISOString(),
      };
      return statusSnapshot;
    }
    try {
      const c = await ensureClient();
      const res = await c.request('GET', '/status', undefined, { timeoutMs });
      if (res.status !== 200 || !res.json?.ok) {
        statusSnapshot = {
          mode,
          reachable: false,
          unlocked: null,
          error: res.json?.error ?? `status ${res.status}`,
          checkedAt: new Date().toISOString(),
        };
      } else {
        statusSnapshot = {
          mode,
          reachable: true,
          unlocked: Boolean(res.json.unlocked),
          checkedAt: new Date().toISOString(),
        };
      }
    } catch (err) {
      statusSnapshot = {
        mode,
        reachable: false,
        unlocked: null,
        error: cleanErrorText(err?.message || String(err)),
        ...(typeof err?.code === 'string' ? { errorCode: err.code } : {}),
        checkedAt: new Date().toISOString(),
      };
    }
    return statusSnapshot;
  }

  async function runLocalSyncedInit() {
    if (!localSync && localPolicy?.vault?.sync?.kind !== 'gdrive') {
      return;
    }
    if (localSyncInitPromise) {
      return localSyncInitPromise;
    }
    localSyncInitPromise = (async () => {
      try {
        if (localSync && !localVault.exists() && !localVault.hasBootstrapPending?.()) {
          await localSync.bootstrapFromRemote();
        }
        if (localUnlock) {
          await initVaultWithUnattendedRecovery({
            policy: localPolicy,
            policyPath: pluginCfg.policy_path,
            stateDir: localStateDir,
            unlockManager: localUnlock,
            syncAdapter: localSync,
          });
        }
      } catch (err) {
        localSyncInitPromise = null;
        throw err;
      }
    })();
    return localSyncInitPromise;
  }

  async function ensureClient() {
    if (client) return client;
    if (mode !== 'local') {
      client = new BrokerSocketClient({
        socketPath: pluginCfg.agent_socket ?? '/run/angelia-secrets/agent.sock',
        timeoutMs: pluginCfg.socket_timeout_ms ?? 15_000,
      });
      return client;
    }

    if (!pluginCfg.policy_path) {
      throw new Error('local mode requires plugins.secrets.config.policy_path');
    }
    const workspaceDirs = api.workspaceDir ? [api.workspaceDir] : [];
    const policyLoadOpts = {
      enforceOwnership: false,
      workspaceDirs,
    };
    const policy = loadPolicy(pluginCfg.policy_path, policyLoadOpts);
    assertLocalModeAllowed(api.cfg, api.stateDir, pluginCfg, policy, testOverrides?.platform ? { platform: testOverrides.platform } : {});
    localPolicy = policy;
    localStateDir = pluginCfg.local_dir ?? join(api.stateDir, 'secrets');
    ensurePrivateDir(localStateDir, 0o700);
    const stagingRoot = join(localStateDir, 'run');
    mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });
    chmodSync(stagingRoot, 0o700);

    const pendingStartupAlerts = [];
    const emitOrQueueAlert = (alert) => {
      if (localBroker) {
        localBroker.emitNotice(alert);
      } else if (alert) {
        pendingStartupAlerts.push(alert);
      }
    };
    localVault = createVaultFromPolicy(policy, {
      workspaceDirs,
      onWarning: emitOrQueueAlert,
    });
    localSync = createSyncAdapterFromPolicy(policy, {
      vault: localVault,
      stateDir: localStateDir,
      workspaceDirs,
      onSecurityAlert: emitOrQueueAlert,
    });
    localUnlock = new UnlockManager({
      vault: localVault,
      mode: policy.vault.unlock,
      keyfilePath: policy.vault.keyfile ?? join(localStateDir, 'vault.key'),
      autoRelockMinutes: policy.vault.auto_relock_minutes,
      allowCreate: policy.vault.sync?.kind !== 'gdrive',
      missingVaultHelp: '. No vault yet? The setup makes one, or a KeePass app: see "No vault file yet" in the README of the plugin',
      onLock: () => localSync?.clearTokenCache?.(),
      workspaceDirs,
    });
    if (policy.vault.sync?.kind !== 'gdrive') {
      await localUnlock.initOrStart({
        createIfMissing: policy.vault.unlock === 'unattended',
      });
    }

    const audit = new AuditLogger(join(localStateDir, 'audit.jsonl'), {
      onArchiveWarning: ({ archiveCount, maxArchives }) => {
        void sendNoticeToOwner(
          `Audit log archives reached ${archiveCount}/${maxArchives}. Archive off-host, stop Angelia, and run angelia-secrets-admin audit-prune --offline --local-dir ${localStateDir} as the directory owner to prevent action lockout.`,
        );
      },
    });
    const twoFactorStore = new TwoFactorStore(join(localStateDir, '2fa.json'), {
      workspaceDirs,
    });
    twoFactorStore.load();
    const loginPages = new LoginPageStore(join(localStateDir, 'login-pages.json'), { workspaceDirs });
    const loginPagesProblem = loginPages.load({ actions: Object.keys(policy.actions) });
    const openRequests = new OpenRequestStore(join(localStateDir, 'open-requests.json'), { workspaceDirs });
    const openRequestsProblem = openRequests.load();
    const approvalEngine = new ApprovalEngine({ twoFactorStore });
    const localTunnelManager = testOverrides?.tunnelManager ?? new TunnelManager({
      // Local mode (no broker): resolve each tool once, to an absolute path.
      tailscaleBin: resolveOnPath('tailscale'),
      cloudflaredBin: resolveOnPath('cloudflared'),
      tailscaleDropPort: policy.transport?.tailscale_drop_port ?? 8443,
      tailscaleResetAll: policy.transport?.tailscale_reset_all ?? false,
      serveNote: join(localStateDir, 'tailscale-serve.json'),
      onLog: (line) => api.log?.(line),
    });
    void localTunnelManager.removeLeftover?.(); // of a daemon that crashed with an open drop
    localBroker = new BrokerCore({
      policy,
      policyPath: pluginCfg.policy_path,
      policyLoadOpts,
      vault: localVault,
      unlockManager: localUnlock,
      syncAdapter: localSync,
      twoFactorStore,
      approvalEngine,
      audit,
      loginPages,
      openRequests,
      readTabUrl: testOverrides?.readTabUrl,
      tunnelManager: localTunnelManager,
      stagingRoot,
      workspaceDirs,
      requireWorkspaceDirs: false,
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      requireChatAuth: false,
      allowInsecureDaemonRoutes: true,
      // In-process broker: the turn-origin answer comes straight from this daemon.
      originAsk: (req) => answerOriginRequest(req, { socketPath: originSocketPath() }),
      enforceDistinctRunnerUid: false,
      keychain: canAutoUnlock ? createKeychain(testOverrides?.runSecurity ? { run: testOverrides.runSecurity } : {}) : null,
      allowSameUidFallback: true,
      onNotice: async (notice) => {
        // At a start the platform may not be connected yet. A line for an agent's chat is tried again.
        for (let n = 0; ; n++) {
          if (await sendNoticeToOwner(notice)) return true;
          // Given up: it is over, and must not come back after a restart as news.
          if (n >= 20) return Boolean(notice.endOf);
          if (!notice.endOf || pollStopped) return false;
          await new Promise((resolve) => { setTimeout(resolve, testOverrides?.lineRetryMs ?? 15_000).unref?.(); });
        }
      },
    });
    for (const alert of pendingStartupAlerts) {
      localBroker.emitNotice(alert);
    }
    localBroker.reportTwoFactor();
    if (loginPagesProblem) {
      localBroker.emitNotice({ type: 'login-pages-unusable', text: `Secrets: ${loginPagesProblem}. Each login page asks again.` });
    }
    if (openRequestsProblem) {
      localBroker.emitNotice({ type: 'open-requests-unusable', text: `Secrets: the list of open requests cannot be read (${openRequestsProblem}). Requests from before the restart have ended; the agents must ask again.` });
    }
    localBroker.reportLostRequests();
    client = new InProcessBrokerClient(localBroker);
    void startAutoUnlock();
    return client;
  }

  /** The one automatic unlock per start (owner opt-in in the policy). Never rejects. */
  function startAutoUnlock() {
    const v = localBroker?.policy.vault; // the one in force: /secret auto-unlock changes it
    if (!v?.keychain_service || v.keychain_readable_by_same_user !== true) return Promise.resolve();
    autoUnlockPromise ??= autoUnlockFromKeychain({
      vault: localVault,
      unlockManager: localUnlock,
      service: v.keychain_service,
      account: v.keychain_account,
      ...(testOverrides?.runSecurity ? { run: testOverrides.runSecurity } : {}),
    })
      .then((res) => {
        if (res) localBroker.reportAutoUnlock(res);
      })
      .catch((err) => logMetadataOnly('plugin', 'auto-unlock-failed', err))
      .then(() => refreshStatusSnapshot(2_500))
      .then(() => {});
    return autoUnlockPromise;
  }

  api.onStart?.(async (runtime) => {
    runtimeRef = runtime;
    if (publicSuffixProblem) api.log?.(`secrets: ${publicSuffixProblem}`);
    if (scopedConfigIssues.length > 0) {
      void sendNoticeToOwner(
        `Secrets plugin config error (running with the instance block only, mode "${mode}"):\n${scopedConfigIssues.join('\n')}`,
      );
    }
    if (mode === 'local' && pluginCfg.policy_path) {
      try {
        await ensureClient();
        void logOwnChatProblems();
        await runLocalSyncedInit();
        await Promise.race([startAutoUnlock(), sleepAbortable(AUTO_UNLOCK_START_WAIT_MS)]);
      } catch (err) {
        api.log?.(`secrets local mode refused: ${err?.message || String(err)}`);
      }
      await refreshStatusSnapshot(2_500);
    } else if (mode === 'broker') {
      pollStopped = false;
      // Start within the host's start limit: only a short status read is awaited; the notice flush
      // and the poll chain run on their own.
      const snap = await refreshStatusSnapshot(2_500);
      const rec = pollBackoff.record(Boolean(snap.reachable), snap.error ?? null, snap.errorCode ?? null);
      if (rec.logLine) api.log?.(rec.logLine);
      if (snap.reachable) void pollBrokerOnce({ skipStatus: true });
      else schedulePoll(rec.delayMs);
      if (originSocketPath()) originRelayAbort = new AbortController();
      if (originRelayAbort) void runOriginRelayLoop({
        getClient: ensureClient,
        socketPath: originSocketPath,
        log: (line) => api.log?.(line),
        signal: originRelayAbort.signal,
      });
    }
  });

  function sleepAbortable(ms, signal = undefined) {
    if (ms <= 0 || signal?.aborted) return Promise.resolve();
    return new Promise(/** @param {(value?: any) => void} resolveSleep */ (resolveSleep) => {
      const onAbort = () => {
        clearTimeout(t);
        resolveSleep();
      };
      const t = setTimeout(() => {
        signal?.removeEventListener?.('abort', onAbort);
        resolveSleep();
      }, ms);
      t.unref?.();
      signal?.addEventListener?.('abort', onAbort, { once: true });
    });
  }

  function startLoginDropWatcher({ clientRef, dropId, claimToken, consumer, chatKey, effectiveCfg }) {
    const ac = new AbortController();
    const watchPromise = (async () => {
      let transientErrors = 0;
      const maxTransientErrors = 5;
      try {
        while (!ac.signal.aborted) {
          let claimRes;
          try {
            claimRes = await clientRef.request(
              'POST',
              '/daemon/drop-claim',
              { id: dropId, claimToken, waitMs: 15_000 },
              { timeoutMs: 25_000 },
            );
          } catch (reqErr) {
            if (ac.signal.aborted) return;
            transientErrors += 1;
            api.log?.(`login drop watcher transient request error (${dropId}, attempt ${transientErrors}/${maxTransientErrors}): ${reqErr?.message || String(reqErr)}`);
            if (transientErrors >= maxTransientErrors) {
              if (runtimeRef) {
                await runtimeRef
                  .send(chatKey, `One-time ${consumer.kind} watcher lost connection to broker (drop ${dropId}). Check broker status.`, { source: null })
                  .catch((err) => logMetadataOnly('plugin', 'watcher-notice-failed', err));
              }
              return;
            }
            const delayMs = Math.min(5000, 500 * Math.pow(2, transientErrors - 1));
            await sleepAbortable(delayMs, ac.signal);
            continue;
          }
          if (ac.signal.aborted) return;

          if (claimRes.status >= 500) {
            transientErrors += 1;
            api.log?.(`login drop watcher transient HTTP ${claimRes.status} (${dropId}, attempt ${transientErrors}/${maxTransientErrors})`);
            if (transientErrors >= maxTransientErrors) {
              if (runtimeRef) {
                await runtimeRef
                  .send(chatKey, `One-time ${consumer.kind} watcher lost connection to broker (drop ${dropId}, status ${claimRes.status}).`, { source: null })
                  .catch((err) => logMetadataOnly('plugin', 'watcher-notice-failed', err));
              }
              return;
            }
            const delayMs = Math.min(5000, 500 * Math.pow(2, transientErrors - 1));
            await sleepAbortable(delayMs, ac.signal);
            continue;
          }

          if (claimRes.status === 202 && claimRes.json?.status === 'pending') {
            transientErrors = 0;
            continue;
          }

          if (claimRes.status === 200 && claimRes.json?.status === 'ready') {
            let payloadBuf = null;
            let noticeSummary = null;
            try {
              const rawPayload = claimRes.json.payload;
              claimRes.json.payload = '';
              if (typeof rawPayload !== 'string' || !rawPayload.length) {
                throw new Error('claimed drop payload was empty');
              }
              payloadBuf = Buffer.from(rawPayload, 'utf8');

              if (consumer.kind === 'claude-login') {
                await feedClaudeLoginCode({
                  target: consumer.target,
                  code: payloadBuf,
                  tmuxBin: effectiveCfg.tmux_bin ?? 'tmux',
                  tmuxSocket: effectiveCfg.tmux_socket ?? null,
                  bracketedPaste: effectiveCfg.tmux_bracketed_paste !== false,
                  sendEnter: effectiveCfg.tmux_send_enter !== false,
                });
                noticeSummary = `Claude login code fed into tmux target "${consumer.target}" (drop ${dropId}).`;
              } else if (consumer.kind === 'gh-login') {
                const ghRes = await runGhLoginWithToken({
                  token: payloadBuf,
                  hostname: consumer.hostname,
                  gitProtocol: effectiveCfg.gh_git_protocol ?? null,
                  ghBin: effectiveCfg.gh_bin ?? 'gh',
                });
                noticeSummary = ghRes.ok
                  ? `GitHub CLI login succeeded for ${ghRes.hostname} (drop ${dropId}).`
                  : `GitHub CLI login failed for ${ghRes.hostname} (exit=${ghRes.exitCode ?? 'null'}${ghRes.stderr ? `: ${ghRes.stderr}` : ''}).`;
              }
            } catch (err) {
              const msg = `One-time ${consumer.kind} failed (drop ${dropId}): ${err?.message || String(err)}`;
              api.log?.(msg);
              if (runtimeRef) {
                await runtimeRef.send(chatKey, msg, { source: null }).catch((sendErr) => {
                  api.log?.(`failed to deliver login failure notice (${dropId}): ${sendErr?.message || String(sendErr)}`);
                });
              }
              return;
            } finally {
              zeroBuffer(payloadBuf);
            }
            if (noticeSummary && runtimeRef) {
              await runtimeRef.send(chatKey, noticeSummary, { source: null }).catch((sendErr) => {
                api.log?.(`post-paste notice delivery failed (${dropId}): ${sendErr?.message || String(sendErr)}`);
              });
            }
            return;
          }

          if (claimRes.status === 410) {
            if (claimRes.json?.status === 'expired' && runtimeRef) {
              await runtimeRef
                .send(chatKey, `One-time ${consumer.kind} drop (${dropId}) expired before submission.`, { source: null })
                .catch((err) => logMetadataOnly('plugin', 'watcher-notice-failed', err));
            } else if (claimRes.json?.status === 'burned' && runtimeRef) {
              await runtimeRef
                .send(chatKey, `One-time ${consumer.kind} drop (${dropId}) was burned after repeated failed attempts.`, { source: null })
                .catch((err) => logMetadataOnly('plugin', 'watcher-notice-failed', err));
            }
            return;
          }

          return;
        }
      } catch (err) {
        if (!ac.signal.aborted) {
          api.log?.(`login drop watcher error (${dropId}): ${err?.message || String(err)}`);
        }
      } finally {
        activeLoginWatchers.delete(dropId);
      }
    })();

    activeLoginWatchers.set(dropId, { controller: ac, promise: watchPromise });
    void watchPromise;
  }

  api.onStop?.(async () => {
    for (const watcher of activeLoginWatchers.values()) {
      watcher.controller.abort();
    }
    activeLoginWatchers.clear();
    originRelayAbort?.abort();
    originRelayAbort = null;
    pollStopped = true;
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
    if (localBroker) {
      await localBroker.shutdown();
    }
    if (localUnlock) localUnlock.lock();
    autoUnlockPromise = null;
    runtimeRef = null;
    startTold = false;
    statusSnapshot = {
      mode,
      reachable: false,
      unlocked: null,
      checkedAt: null,
    };
  });

  function trackDropLink(json, ownerChat, ownerId) {
    if (!json || typeof json.url !== 'string') return;
    dropLinks.track({ url: json.url, id: json.id, expiresAt: json.expiresAt, target: json.target ?? null, ownerChat: { key: ownerChat, ownerId } });
  }

  async function notifyLeak(ownerKey, text) {
    if (runtimeRef && typeof ownerKey === 'string' && ownerKey) {
      try {
        await runtimeRef.send(ownerKey, text, { source: null });
        return;
      } catch (err) {
        api.log?.(`drop leak guard: notice to ${ownerKey} failed: ${cleanErrorText(err?.message || String(err))}`);
      }
    }
    await sendNoticeToOwner(text);
  }

  // Path ids handled in the last 30 s: a chat turn is seen by both beforeTurn and the turn event.
  const recentLeakIds = new Map();
  let leakCancelDown = false;

  function freshCandidates(scan) {
    const t = Date.now();
    for (const [k, at] of recentLeakIds) if (t - at > 30_000) recentLeakIds.delete(k);
    const fresh = scan.candidates.filter((id) => !recentLeakIds.has(id));
    for (const id of fresh) recentLeakIds.set(id, t);
    return fresh;
  }

  /**
   * Cancel every live drop the text names, at the broker (which also knows drops this plugin never
   * saw: 2FA page, admin CLI, before a restart), then tell the owner. Never awaited by the turn hook:
   * the turn is already masked, so slow I/O cannot let the link through.
   */
  async function cancelLeakedDrops(scan, whereKey) {
    const candidates = freshCandidates(scan);
    if (candidates.length === 0) return;
    const trackedByPath = new Map(scan.tracked.map((e) => [e.pathId, e]));
    // Only an owner this plugin saw ask for the drop; else the daemon-peer proof alone (cancel is fail-safe).
    const ownerId = scan.tracked.find((e) => e.ownerChat?.ownerId)?.ownerChat.ownerId;
    let results = null;
    let failure = null;
    try {
      const c = await ensureClient();
      const res = await c.request(
        'POST',
        '/owner/drop/cancel-leaked',
        { ...(ownerId ? { ownerId } : {}), pathIds: candidates },
        { timeoutMs: 4_000 },
      );
      if (res.json?.ok && Array.isArray(res.json.results)) results = res.json.results;
      else failure = cleanErrorText(String(res.json?.error || `status ${res.status}`));
    } catch (err) {
      failure = cleanErrorText(err?.message || String(err));
    }
    if (!results) {
      // Keep the entries and forget the "recent" mark: the next sighting tries again.
      for (const id of candidates) recentLeakIds.delete(id);
      if (!leakCancelDown) api.log?.(`drop leak guard: cancel request failed (${failure}); next log when it works again`);
      leakCancelDown = true;
      if (scan.sawPath || scan.tracked.length > 0) {
        await notifyLeak(
          scan.tracked[0]?.ownerChat?.key ?? null,
          `SECURITY: a secrets drop link appeared in a message in chat ${whereKey}. Cancelling it FAILED (${failure}): run /secret cancel all now. The link was removed from the agent turn.`,
        );
      }
      return;
    }
    if (leakCancelDown) api.log?.('drop leak guard: cancel requests work again');
    leakCancelDown = false;
    const byOwnerChat = new Map();
    const add = (key, line, security) => {
      if (!byOwnerChat.has(key)) byOwnerChat.set(key, { lines: [], security: false });
      const b = byOwnerChat.get(key);
      b.lines.push(line);
      b.security ||= security;
    };
    for (const r of results) {
      const tracked = trackedByPath.get(r.pathId);
      if (tracked) {
        const w = activeLoginWatchers.get(tracked.id);
        if (w && r.status === 'cancelled') {
          w.controller.abort();
          activeLoginWatchers.delete(tracked.id);
        }
        dropLinks.forget(r.pathId);
      }
      const id = r.id ?? tracked?.id ?? null;
      const target = r.target ?? tracked?.target ?? null;
      const label = `drop ${id ?? '?'}${target ? ` for "${target}"` : ''}`;
      const key = tracked?.ownerChat?.key ?? null;
      if (r.status === 'cancelled') {
        add(key, `${label}: cancelled, the link no longer works`, true);
        api.log?.(`drop leak guard: drop ${id} seen in ${whereKey}; cancelled`);
      } else if (r.reason === 'consumed' && (tracked || id)) {
        // Often the owner's own reply to the drop message after a normal submit: a note, not an alarm.
        add(key, `${label}: already used, the link no longer works. If you did not submit it yourself, check angelia-secrets-admin audit.`, false);
      }
      // expired, cancelled earlier, or some other 64-hex string: nothing to say.
    }
    for (const [key, b] of byOwnerChat) {
      const head = b.security
        ? `SECURITY: a one-time secrets drop link appeared in a message in chat ${whereKey}.`
        : `Note: a used secrets drop link appeared in a message in chat ${whereKey}.`;
      await notifyLeak(key, `${head}\n${b.lines.join('\n')}\nThe link was removed from the agent turn.${b.security ? ' Make a new drop and open it only from your DM.' : ''}`);
    }
  }

  // Drop-link leak guard. ctx.text is the whole turn body (envelope, quote and message), and a
  // returned `prompt` replaces exactly that body, so masking ctx.text masks the envelope too.
  api.registerTurnHook?.({
    timeoutMs: 5_000,
    beforeTurn(ctx) {
      const scan = dropLinks.scan(ctx.text);
      if (scan.candidates.length > 0) {
        void cancelLeakedDrops(scan, ctx.key).catch((err) => api.log?.(`drop leak guard error: ${cleanErrorText(err?.message || String(err))}`));
      }
      if (scan.residual) {
        return { cancel: `This message held a secret link in a form that could not be cut out, so it was not passed to the agent.${scan.candidates.length > 0 ? ' The drop is being cancelled.' : ''}` };
      }
      // A quoted approval message: its code is for the owner, not for the agent.
      const clean = maskApprovalCodes(scan.changed ? scan.masked : ctx.text);
      return scan.changed || clean !== ctx.text ? { prompt: clean } : undefined;
    },
  });

  // A swipe answer to an approval message. The core finds the message by the id it was sent with. It goes the
  // same way as /secret approve: with the code, which only this daemon has, and the owner's id.
  // Nothing may leave this handler, also not later: the core disables a plugin whose handler throws.
  if (canSwipe) {
    api.registerReplyHandler({
      timeoutMs: swipeLimits.core,
      async run(ctx) {
        const start = performance.now();
        // After its limit the core has told the chat "not confirmed" and drops ctx.reply.
        const coreWaits = () => performance.now() - start < swipeLimits.core;
        // In a profile's own chat others read the lines, and the answer comes among other people.
        const about = swipes.about(ctx.messageId);
        const shared = about?.shared === true;
        const mayShow = (line) => !shared || !holdsApprovalSecret(line);
        const say = async (line) => {
          if (!line) return;
          try {
            if (coreWaits() && mayShow(line)) return void await ctx.reply(line);
          } catch (err) {
            api.log?.(`swipe answer line failed: ${cleanErrorText(err?.message || String(err))}`);
          }
          await sendNoticeToOwner(line);
        };
        /** A line after the answer of this handler: ctx.reply does not work any more. */
        const sayLater = async (line) => {
          if (!shared || !runtimeRef || !mayShow(line)) return void await sendNoticeToOwner(line);
          await runtimeRef.send(ctx.key, line, { source: null }).catch(() => sendNoticeToOwner(line));
        };
        try {
          const ownerId = ctx.isOwner !== true ? null
            : shared ? ownerIdInSharedChat(ctx, api.cfg, pluginCfg.owners)
              : ownerIdInDm(ctx, api.cfg, pluginCfg.owners);
          const work = swipes.answer(ctx, {
            isOwner: ownerId !== null,
            decide: async (body) => {
              const c = await ensureClient();
              return c.request('POST', '/owner/approve', { ownerId, ...body }, { timeoutMs: 15_000 });
            },
          });
          const slow = Symbol('slow');
          const timer = new AbortController();
          const line = await Promise.race([work, sleepAbortable(swipeLimits.answer, timer.signal).then(() => slow)]);
          timer.abort();
          if (line === null) return false;
          if (line === slow) {
            if (coreWaits()) await say(slowLine(about.lang));
            void work.then((late) => late && sayLater(late)).catch((err) => logMetadataOnly('plugin', 'late-swipe-line-failed', err));
          } else {
            await say(line);
          }
        } catch (err) {
          api.log?.(`swipe answer error: ${cleanErrorText(err?.message || String(err))}`);
        }
        return true;
      },
    });
  }

  // Every chat turn, also in chats where the plugin is off and for a message typed into a running
  // turn (tmux midturn), which get no beforeTurn: the drop is cancelled from the chat event. The
  // event has only the message text (no quote), and nothing can be masked any more.
  api.onEvent?.((e) => {
    if (!e || e.type !== 'turn' || typeof e.text !== 'string') return;
    const scan = dropLinks.scan(e.text);
    if (scan.candidates.length > 0) {
      void cancelLeakedDrops(scan, e.key).catch((err) => api.log?.(`drop leak guard error: ${cleanErrorText(err?.message || String(err))}`));
    }
  });

  api.registerConfigChecker?.(async (cfg, stateDir) => {
    const issues = await checkSecretsConfig(cfg, stateDir, api.config ?? pluginCfg, {
      workspaceDir: api.workspaceDir,
      canSwipe,
      canTell,
      onWarning: (warning) => api.log?.(`[secrets check-config warning] ${warning}`),
    });
    const noSwipe = swipesOff(cfg);
    return noSwipe ? [...issues, noSwipe] : issues;
  });

  /** @type {'accepted' | 'refused' | null} the last /secret in a private chat: did the sender count as an owner? */
  let secretCommand = null;
  api.registerStatusProvider?.(() => ({
    ...statusSnapshot,
    ...(scopedConfigIssues.length > 0 ? { configErrors: [...scopedConfigIssues] } : {}),
    // For the setup, which waits for the owner's first command.
    ...(secretCommand ? { secretCommand } : {}),
  }));

  api.registerChatCommand({
    name: 'secret',
    args: '<status|list|approve|deny|lock|delete|set|once|unlock|auto-unlock|sync|cancel|policy|pages>',
    description: 'Manage broker secrets and approvals (instance-owner DMs only)',
    ownerOnly: true,
    timeoutMs: 25_000,
    async run(inCtx) {
      let ctx = inCtx;
      const cfg = api.cfg;
      const effectiveCfg = ctx.config ?? pluginCfg;
      const ownerId = ownerIdInDm(ctx, cfg, effectiveCfg.owners);
      if (ownerId === null) {
        if (ctx.inbound?.isGroup === false) secretCommand = 'refused';
        await ctx.reply('Permission denied: /secret is restricted to instance owners in private DM chats.');
        return;
      }
      const offBefore = noticesOff(cfg);
      ownerChats.add(ctx.key);
      secretCommand = 'accepted';
      const offNow = noticesOff(cfg);

      const tokens = splitTokens(ctx.args);
      if (tokens.some((t) => t.toLowerCase().startsWith('via:tty'))) {
        await ctx.reply('Unsupported option: via:tty is not allowed in chat commands. Run angelia-secrets-admin in a terminal instead.');
        return;
      }

      const sub = (tokens[0] ?? 'status').toLowerCase();

      if (offBefore && !offTold) {
        const line = offNow
          ? `Warning: approval messages are not sent: ${noticesOffHelp(offNow, ctx)}`
          : `Note: approval messages were not sent before this command, and will stop again at the next restart: ${noticesOffHelp(offBefore, ctx)}`;
        // The status says the first one itself, each time.
        const add = !(offNow && sub === 'status');
        ctx = Object.create(inCtx, { reply: { value: (text) => {
          const first = add && !offTold;
          offTold = true;
          return inCtx.reply(first ? `${text}\n\n${line}` : text);
        } } });
      }

      try {
        if (sub === 'auto-unlock' && !canAutoUnlock) {
          await ctx.reply(AUTO_UNLOCK_MAC_ONLY);
          return;
        }
        const brokerClient = await ensureClient();
        // Any answer from the broker while the poll backs off: poll now (queued notices).
        const c = {
          request: async (...args) => {
            const r = await brokerClient.request(...args);
            kickPollIfDown();
            if (r.status !== 202 || r.json?.status !== 'approval_required') return r;
            await flushBrokerNotices();
            return unsentAnswer(r) ?? r;
          },
        };

        if (sub === 'status') {
          // Recomputed from the live table: a reload may have fixed or added a scoped block.
          const configLines = findScopedSecretsConfigIssues(api.cfg).map((issue) => `Config error: ${issue}`);
          const res = await c.request('GET', '/status');
          if (!res.json?.ok) {
            await ctx.reply([...configLines, `Secrets broker error: ${res.json?.error || `status ${res.status}`}`].join('\n'));
            return;
          }
          const lines = [
            ...configLines,
            `Secrets broker (${mode}): ${res.json.unlocked ? 'unlocked' : 'locked'}. Use angelia-secrets-admin status in a terminal for detailed inventory.`,
          ];
          if (!res.json.unlocked && res.json.autoUnlock?.ok === false) {
            lines.push(`Automatic unlock at start failed: ${cleanErrorText(String(res.json.autoUnlock.text))}. Send /secret unlock.`);
          }
          if (canAutoUnlock) {
            const auto = await c.request('POST', '/owner/auto-unlock', { ownerId, op: 'status' });
            if (auto.json?.ok) lines.push(autoUnlockLine(auto.json));
          }
          let ownerRes = null;
          try {
            ownerRes = await c.request('POST', '/owner/action-secrets', { ownerId });
          } catch {
            ownerRes = null;
          }
          lines.push(...formatMissingSecretsLines(ownerRes));
          const noSwipe = swipesOff(api.cfg);
          if (noSwipe) lines.push(`Note: ${noSwipe}.`);
          lines.push(...(await ownChatProblems()).map((l) => `Note: ${l}.`));
          const off = noticesOff(api.cfg);
          if (off) lines.push(`Warning: approval messages are not sent: ${noticesOffHelp(off, ctx)}`);
          await ctx.reply(lines.join('\n'));
          return;
        }

        if (sub === 'list') {
          if (tokens.length > 2) {
            await ctx.reply('Usage: /secret list [prefix]');
            return;
          }
          const prefix = tokens[1] ?? '';
          if (mode === 'local' && localVault) {
            if (!localVault.isUnlocked()) {
              await ctx.reply('The vault is locked, send /secret unlock.');
              return;
            }
            const allNames = localVault.list().map((e) => e.name);
            const matched = prefix ? allNames.filter((n) => n.startsWith(prefix)) : allNames;
            await ctx.reply(
              formatOwnerSecretListReply({
                names: matched.slice(0, MAX_LIST_REPLY_NAMES),
                total: allNames.length,
                matched: matched.length,
                truncated: matched.length > MAX_LIST_REPLY_NAMES,
                prefix,
              }),
            );
            return;
          }
          const res = await c.request('POST', '/owner/list', {
            ownerId,
            ...(prefix ? { prefix } : {}),
            limit: MAX_LIST_REPLY_NAMES,
          });
          if (res.status === 423) {
            await ctx.reply('The vault is locked, send /secret unlock.');
            return;
          }
          if (!res.json?.ok) {
            await ctx.reply(`List failed: ${res.json?.error || res.status}`);
            return;
          }
          await ctx.reply(
            formatOwnerSecretListReply({
              names: res.json.names ?? [],
              total: res.json.total ?? (res.json.names?.length ?? 0),
              matched: res.json.matched ?? (res.json.names?.length ?? 0),
              truncated: Boolean(res.json.truncated),
              prefix,
            }),
          );
          return;
        }

        if (sub === 'lock') {
          if (mode === 'local' && localUnlock) {
            localUnlock.lock();
            await ctx.reply('Vault locked.');
            return;
          }
          const res = await c.request('POST', '/owner/lock', { ownerId });
          if (!res.json?.ok) {
            await ctx.reply(`Lock failed: ${res.json?.error || res.status}`);
            return;
          }
          await ctx.reply('Vault locked.');
          return;
        }

        if (sub === 'approve' || sub === 'deny') {
          const code = tokens[1];
          if (!code || tokens.length > 3 || (sub === 'deny' && tokens.length > 2)) {
            await ctx.reply(`Usage: /secret ${sub} <code>${sub === 'approve' ? ' [entry number]' : ''}`);
            return;
          }
          const res = await c.request('POST', '/owner/approve', {
            ownerId,
            code,
            decision: sub,
            ...(tokens[2] !== undefined ? { choice: tokens[2] } : {}),
          });
          if (!res.json?.ok) {
            await ctx.reply(`Approval ${sub} failed: ${res.json?.error || res.status}`);
            return;
          }
          await ctx.reply(
            sub === 'deny'
              ? `Denied request ${res.json.approval?.target ?? ''}.`
              : `Approved request ${res.json.approval?.target ?? ''} (status=${res.json.status}).`,
          );
          return;
        }

        if (sub === 'policy') {
          // Owner DM only (checked above). Agents cannot reach this: no API route edits the policy.
          const argText = String(ctx.args ?? '').trim().replace(/^policy\b/i, '');
          const parsed = parsePolicyCommand(argText);
          if (parsed.error) {
            await ctx.reply(parsed.error);
            return;
          }
          const res = await c.request('POST', '/owner/policy', { ownerId, ...parsed.edit });
          if (!res.json?.ok) {
            await ctx.reply(`Policy ${parsed.edit.op} failed: ${res.json?.error || res.status}`);
            return;
          }
          const note = weakDefaultNote(parsed.edit);
          await ctx.reply(res.json.changed
            ? `Policy updated: ${res.json.changed}. Approval windows start again.\n${note ? `${note}\n` : ''}${res.json.summary}`
            : res.json.summary);
          return;
        }

        if (sub === 'pages') {
          // Owner DM only (checked above). No agent route lists or changes the approved pages.
          const forget = tokens[1]?.toLowerCase() === 'forget' && tokens.length === 3;
          if (tokens.length > 1 && !forget) {
            await ctx.reply('Usage: /secret pages | /secret pages forget <page id|all>');
            return;
          }
          const res = await c.request('POST', '/owner/pages', { ownerId, ...(forget ? { op: 'forget', id: tokens[2].toLowerCase() } : { op: 'list' }) });
          if (!res.json?.ok) {
            await ctx.reply(`Pages failed: ${res.json?.error || res.status}`);
            return;
          }
          if (forget) {
            await ctx.reply(res.json.forgotten ? `Forgotten: ${res.json.forgotten}. The next login there asks you again.` : 'No approved page has that id.');
            return;
          }
          await ctx.reply(formatLoginPagesReply(res.json.pages ?? []));
          return;
        }

        if (sub === 'delete') {
          const targetName = tokens[1];
          const approvalId = tokens[2];
          if (!targetName) {
            await ctx.reply('Usage: /secret delete <name> [approvalId]');
            return;
          }
          const res = await c.request('POST', '/owner/delete', {
            ownerId,
            name: targetName,
            ...(approvalId ? { approvalId } : {}),
          });
          if (res.status === 202 && res.json?.status === 'approval_required') {
            await flushBrokerNotices();
            const noticeHint = res.json.hasNoticeChannel
              ? '2FA confirmation requested via out-of-band notice'
              : '2FA confirmation queued on broker (run angelia-secrets-admin notices to view link)';
            await ctx.reply(
              `${noticeHint} (approvalId: ${res.json.approvalId}). Complete 2FA, then run: /secret delete ${targetName} ${res.json.approvalId}`,
            );
            return;
          }
          if (!res.json?.ok) {
            await ctx.reply(`Delete failed: ${res.json?.error || res.status}`);
            return;
          }
          await ctx.reply(res.json.deleted ? `Deleted secret "${targetName}".` : `Secret "${targetName}" was not found.`);
          return;
        }

        if (sub === 'set') {
          let opts;
          try {
            opts = parseDropOptions(tokens.slice(1));
          } catch (optErr) {
            await ctx.reply(optErr.message);
            return;
          }
          const secretTarget = opts.positional[0];
          const formWord = opts.positional[1]?.toLowerCase();
          const isLoginForm = formWord === 'login';
          if (
            !secretTarget ||
            opts.positional.length > 2 ||
            (opts.positional.length === 2 && !isLoginForm) ||
            opts.passthroughArgs.length > 0
          ) {
            await ctx.reply('Usage: /secret set <name> [login] [via:localhost|tailscale|cloudflared] [ttl:<seconds>] [approval:<id>]');
            return;
          }
          const dropCreateTimeoutMs = Math.max(effectiveCfg.socket_timeout_ms ?? pluginCfg.socket_timeout_ms ?? 15_000, 22_000);
          const res = await c.request(
            'POST',
            '/owner/drop/create',
            {
              ownerId,
              kind: 'set',
              target: secretTarget,
              ...(isLoginForm ? { form: 'login' } : {}),
              ...(opts.transport ? { transport: opts.transport } : {}),
              ...(opts.ttlSeconds !== undefined ? { ttlSeconds: opts.ttlSeconds } : {}),
              ...(opts.approvalId ? { approvalId: opts.approvalId } : {}),
            },
            { timeoutMs: dropCreateTimeoutMs },
          );
          if (res.status === 202 && res.json?.status === 'approval_required') {
            await flushBrokerNotices();
            const noticeHint = res.json.hasNoticeChannel
              ? '2FA confirmation requested via out-of-band notice'
              : '2FA confirmation queued on broker (run angelia-secrets-admin notices to view link)';
            if (res.json.delivery === '2fa_page') {
              await ctx.reply(
                `${noticeHint} (approvalId: ${res.json.approvalId}). Complete 2FA on your Tailscale link; the one-time drop form opens directly in your browser.`,
              );
            } else {
              await ctx.reply(
                `${noticeHint} (approvalId: ${res.json.approvalId}). Complete approval, then run: ${formatDropApprovalRetry('set', tokens.slice(1), res.json.approvalId)}`,
              );
            }
            return;
          }
          if (!res.json?.ok) {
            await ctx.reply(`Set drop failed: ${res.json?.error || res.status}`);
            return;
          }
          trackDropLink(res.json, ctx.key, ownerId);
          await ctx.reply(
            `One-time ${isLoginForm ? 'login form' : 'drop'} to set "${secretTarget}" (via ${res.json.transport}, id: ${res.json.id}, expires ${new Date(res.json.expiresAt).toISOString()}):\n${res.json.url}\n${DROP_LINK_WARNING}${cloudflaredNote(res.json)}`,
          );
          return;
        }

        if (sub === 'unlock') {
          let opts;
          try {
            opts = parseDropOptions(tokens.slice(1));
          } catch (optErr) {
            await ctx.reply(optErr.message);
            return;
          }
          if (opts.positional.length > 0 || opts.passthroughArgs.length > 0) {
            await ctx.reply('Usage: /secret unlock [via:localhost|tailscale] [ttl:<seconds>]');
            return;
          }
          const dropCreateTimeoutMs = Math.max(effectiveCfg.socket_timeout_ms ?? pluginCfg.socket_timeout_ms ?? 15_000, 22_000);
          const res = await c.request(
            'POST',
            '/owner/drop/create',
            {
              ownerId,
              kind: 'unlock',
              ...(opts.transport ? { transport: opts.transport } : {}),
              ...(opts.ttlSeconds !== undefined ? { ttlSeconds: opts.ttlSeconds } : {}),
            },
            { timeoutMs: dropCreateTimeoutMs },
          );
          if (!res.json?.ok) {
            await ctx.reply(`Unlock drop failed: ${res.json?.error || res.status}`);
            return;
          }
          trackDropLink(res.json, ctx.key, ownerId);
          await ctx.reply(
            `One-time vault unlock drop (via ${res.json.transport}, id: ${res.json.id}, expires ${new Date(res.json.expiresAt).toISOString()}):\n${res.json.url}\n${DROP_LINK_WARNING}`,
          );
          return;
        }

        if (sub === 'auto-unlock') {
          // Owner DM only (checked above). No agent route turns it on or off, and "on" stores nothing before the
          // vault password comes in through the form.
          const usage = 'Usage: /secret auto-unlock [on [via:localhost|tailscale] [ttl:<seconds>] | off]';
          const word = tokens[1]?.toLowerCase();
          if (word === undefined || (word === 'off' && tokens.length === 2)) {
            const res = await c.request('POST', '/owner/auto-unlock', { ownerId, op: word ?? 'status' });
            if (!res.json?.ok) {
              await ctx.reply(`Auto-unlock ${word === 'off' ? 'is not turned off' : 'failed'}: ${res.json?.error || res.status}.`);
              return;
            }
            if (word === undefined) {
              await ctx.reply(autoUnlockLine(res.json));
              return;
            }
            await ctx.reply(res.json.changed
              ? `Auto-unlock is off. The vault password is no longer in your Keychain, so send /secret unlock after each restart. The vault stays ${res.json.unlocked ? 'open' : 'locked'} now. A program that already read the password still has it: if in doubt, change the password of the vault.`
              : 'Auto-unlock is off already, and its password is not in your Keychain.');
            return;
          }
          let opts;
          try {
            opts = parseDropOptions(tokens.slice(2));
          } catch (optErr) {
            await ctx.reply(optErr.message);
            return;
          }
          if (word !== 'on' || opts.positional.length > 0 || opts.passthroughArgs.length > 0 || opts.approvalId) {
            await ctx.reply(usage);
            return;
          }
          const res = await c.request('POST', '/owner/drop/create', {
            ownerId,
            kind: 'auto-unlock',
            ...(opts.transport ? { transport: opts.transport } : {}),
            ...(opts.ttlSeconds !== undefined ? { ttlSeconds: opts.ttlSeconds } : {}),
          });
          if (!res.json?.ok) {
            await ctx.reply(`Auto-unlock is not turned on: ${res.json?.error || res.status}`);
            return;
          }
          trackDropLink(res.json, ctx.key, ownerId);
          await ctx.reply(
            `${AUTO_UNLOCK_WARNING}\nTo turn it on, type the vault password in this one-time form (via ${res.json.transport}, id: ${res.json.id}, expires ${new Date(res.json.expiresAt).toISOString()}):\n${res.json.url}\n${DROP_LINK_WARNING}`,
          );
          return;
        }

        if (sub === 'once') {
          let opts;
          try {
            opts = parseDropOptions(tokens.slice(1));
          } catch (optErr) {
            await ctx.reply(optErr.message);
            return;
          }
          const consumerKind = opts.positional[0];
          if (!consumerKind) {
            await ctx.reply(
              'Usage: /secret once <action|claude-login|gh-login> [target] [secret=<name>] [via:...] [ttl:...] [-- <args...>]',
            );
            return;
          }

          let consumer;
          if (consumerKind === 'claude-login') {
            if (opts.positional.length > 2 || opts.passthroughArgs.length > 0) {
              await ctx.reply('Usage: /secret once claude-login <session[:window[.pane]]> [via:...] [ttl:...]');
              return;
            }
            let target;
            try {
              target = validateTmuxTarget(opts.positional[1] ?? effectiveCfg.claude_login_tmux_target ?? '');
            } catch {
              await ctx.reply('Usage: /secret once claude-login <session[:window[.pane]]> [via:...] [ttl:...]');
              return;
            }
            if (!effectiveCfg.skip_tmux_pane_precheck) {
              const paneCheck = await verifyTmuxPaneExists({
                target,
                tmuxBin: effectiveCfg.tmux_bin ?? 'tmux',
                tmuxSocket: effectiveCfg.tmux_socket ?? null,
              });
              if (!paneCheck.ok) {
                await ctx.reply(`Cannot start claude-login drop: ${paneCheck.error}`);
                return;
              }
            }
            consumer = { kind: 'claude-login', target };
          } else if (consumerKind === 'gh-login') {
            if (opts.positional.length > 2 || opts.passthroughArgs.length > 0) {
              await ctx.reply('Usage: /secret once gh-login [hostname] [via:...] [ttl:...]');
              return;
            }
            let hostname;
            try {
              hostname = validateGhHostname(opts.positional[1] ?? 'github.com');
            } catch (hostErr) {
              await ctx.reply(hostErr.message);
              return;
            }
            consumer = { kind: 'gh-login', hostname };
          } else {
            let secretName;
            for (const extraTok of opts.positional.slice(1)) {
              if (extraTok.startsWith('secret=')) {
                secretName = extraTok.slice('secret='.length);
              } else {
                await ctx.reply(
                  'Usage: /secret once <action> [secret=<name>] [via:...] [ttl:...] [-- <args...>]',
                );
                return;
              }
            }
            consumer = {
              kind: 'action',
              action: consumerKind,
              ...(secretName ? { secretName } : {}),
              args: opts.passthroughArgs,
            };
          }

          const dropCreateTimeoutMs = Math.max(effectiveCfg.socket_timeout_ms ?? pluginCfg.socket_timeout_ms ?? 15_000, 22_000);
          const res = await c.request(
            'POST',
            '/owner/drop/create',
            {
              ownerId,
              kind: 'once',
              ...(opts.transport ? { transport: opts.transport } : {}),
              ...(opts.ttlSeconds !== undefined ? { ttlSeconds: opts.ttlSeconds } : {}),
              ...(opts.approvalId ? { approvalId: opts.approvalId } : {}),
              consumer,
            },
            { timeoutMs: dropCreateTimeoutMs },
          );
          if (res.status === 202 && res.json?.status === 'approval_required') {
            await flushBrokerNotices();
            const noticeHint = res.json.hasNoticeChannel
              ? 'One-time action approval requested via out-of-band notice'
              : 'One-time action approval queued on broker (run angelia-secrets-admin notices to view link/code)';
            if (res.json.delivery === '2fa_page') {
              const needsAskFirst = Array.isArray(res.json.required) && res.json.required.includes('ask');
              const instructions = needsAskFirst
                ? 'Run /secret approve <code> first, then complete 2FA on your Tailscale link; the one-time drop form opens directly in your browser.'
                : 'Complete 2FA on your Tailscale link; the one-time drop form opens directly in your browser.';
              await ctx.reply(`${noticeHint} (approvalId: ${res.json.approvalId}). ${instructions}`);
            } else {
              await ctx.reply(
                `${noticeHint} (approvalId: ${res.json.approvalId}). Complete approval, then run: ${formatDropApprovalRetry('once', tokens.slice(1), res.json.approvalId)}`,
              );
            }
            return;
          }
          if (!res.json?.ok) {
            await ctx.reply(`One-time drop failed: ${res.json?.error || res.status}`);
            return;
          }

          if ((consumer.kind === 'claude-login' || consumer.kind === 'gh-login') && res.json.claimToken) {
            startLoginDropWatcher({
              clientRef: c,
              dropId: res.json.id,
              claimToken: res.json.claimToken,
              consumer,
              chatKey: ctx.key,
              effectiveCfg,
            });
          }

          trackDropLink(res.json, ctx.key, ownerId);
          await ctx.reply(
            `One-time drop for ${res.json.target} (via ${res.json.transport}, id: ${res.json.id}, expires ${new Date(res.json.expiresAt).toISOString()}):\n${res.json.url}\n${DROP_LINK_WARNING}${cloudflaredNote(res.json)}`,
          );
          return;
        }

        if (sub === 'cancel') {
          const targetId = tokens[1];
          if (!targetId || tokens.length > 2) {
            await ctx.reply('Usage: /secret cancel <dropId|all>');
            return;
          }
          const isAll = targetId.toLowerCase() === 'all';
          const res = await c.request('POST', '/owner/drop/cancel', {
            ownerId,
            ...(isAll ? { all: true } : { id: targetId }),
          });
          if (!res.json?.ok) {
            await ctx.reply(`Cancel failed: ${res.json?.error || res.status}`);
            return;
          }
          if (isAll) {
            for (const w of activeLoginWatchers.values()) w.controller.abort();
            activeLoginWatchers.clear();
          } else {
            const w = activeLoginWatchers.get(targetId);
            if (w) {
              w.controller.abort();
              activeLoginWatchers.delete(targetId);
            }
          }
          await ctx.reply(`Cancelled ${res.json.cancelled} drop(s).`);
          return;
        }

        if (sub === 'sync') {
          const res = await c.request('POST', '/owner/sync', { ownerId }, { timeoutMs: 10_000 });
          if (res.status === 202 || res.json?.accepted) {
            await ctx.reply(
              res.json?.alreadyInFlight
                ? 'Vault sync is already in progress; result will follow via notice.'
                : 'Vault sync started; result will follow via notice.',
            );
            return;
          }
          if (!res.json?.ok) {
            await ctx.reply(`Vault sync failed: ${res.json?.error || res.status}`);
            return;
          }
          const degradedWarn = res.json.conflictCheckSkipped
            ? ` Warning: lost-update check degraded (${res.json.conflictCheckReason || 'unknown'}); inspect Drive revisions.`
            : '';
          await ctx.reply(
            `Vault sync ok (action=${res.json.action}, pulled=${Boolean(res.json.pulled)}, pushed=${Boolean(res.json.pushed)}, entries=${res.json.entryCount ?? '?'}).${degradedWarn}`,
          );
          return;
        }

        await ctx.reply('Usage: /secret <status|list|set|once|unlock|auto-unlock [on|off]|sync|approve <code> [n]|deny <code>|lock|delete <name>|cancel <id|all>|policy ...|pages [forget <id|all>]>');
      } catch (err) {
        api.log?.(`chat /secret error: ${err?.message || String(err)}`);
        await ctx.reply('Secrets broker is unreachable; check broker status or logs.');
      }
    },
  });

  api.registerApiRoute({
    method: 'GET',
    path: '/plugins/secrets/status',
    summary: 'Get secrets broker status for this chat',
    token: 'chat',
    async handler(ctx) {
      if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
        return ctx.json({ ok: false, error: 'chat session token required' }, 403);
      }
      try {
        const c = await ensureClient();
        const res = await c.request('GET', '/status');
        return ctx.json(res.json, res.status);
      } catch (err) {
        api.log?.(`status route error: ${err?.message || String(err)}`);
        return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
      }
    },
  });

  api.registerApiRoute({
    method: 'GET',
    path: '/plugins/secrets/list',
    summary: 'List secrets and pinned actions allowed for the calling profile',
    token: 'chat',
    async handler(ctx) {
      if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
        return ctx.json({ ok: false, error: 'chat session token required' }, 403);
      }
      const profile = profileForChatKey(api.cfg, ctx.who.key);
      if (!profile) {
        return ctx.json({ ok: false, error: 'unrouted chat key' }, 403);
      }
      try {
        const c = await ensureClient();
        const res = await c.request('POST', '/list', {
          profile,
          chatKey: ctx.who.key,
          chatToken: ctx.token,
        });
        return ctx.json(res.json, res.status);
      } catch (err) {
        api.log?.(`list route error: ${err?.message || String(err)}`);
        return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
      }
    },
  });

  api.registerApiRoute({
    method: 'POST',
    path: '/plugins/secrets/run',
    summary: 'Execute a policy-pinned action for the calling profile',
    token: 'chat',
    async handler(ctx) {
      if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
        return ctx.json({ ok: false, error: 'chat session token required' }, 403);
      }
      const profile = profileForChatKey(api.cfg, ctx.who.key);
      if (!profile) {
        return ctx.json({ ok: false, error: 'unrouted chat key' }, 403);
      }
      const body = ctx.body ?? {};
      const waitMs = parsePluginWaitMs(body.waitMs, MAX_PLUGIN_WAIT_MS);
      try {
        const c = await ensureClient();
        const res = await c.request(
          'POST',
          '/run',
          {
            profile,
            chatKey: ctx.who.key,
            action: body.action,
            args: body.args ?? [],
            approvalId: body.approvalId,
            // Wait for the owner only when the agent asked to wait (angelia-secrets always does).
            pollApproval: body.waitMs !== undefined,
            turnGrant: body.turnGrant,
            turnSecret: body.turnSecret,
            chatToken: ctx.token,
            waitMs,
          },
          { timeoutMs: 25_000 },
        );

        if (res.status === 202 || res.status === 423) {
          await flushBrokerNotices();
        }
        const unsent = res.status === 202 ? unsentAnswer(res) : null;
        if (unsent) return ctx.json(unsent.json, unsent.status);
        if (res.status === 202 && res.json?.expiresAt) {
          // The broker does not know yet that the message moved, and never which chat is the private one.
          const { resultInChat, ...json } = res.json;
          const told = (resultInChat && !movedRequests.has(json.approvalId)) || ctx.who.key === approvalChatOf(api.cfg);
          return ctx.json(told ? { ...json, resultInChat: true } : json, 202);
        }
        return ctx.json(res.json, res.status);
      } catch (err) {
        api.log?.(`run route error: ${err?.message || String(err)}`);
        return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
      }
    },
  });

  const handleRunResult = async (ctx, runIdRaw, waitMsRaw) => {
    if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
      return ctx.json({ ok: false, error: 'chat session token required' }, 403);
    }
    const profile = profileForChatKey(api.cfg, ctx.who.key);
    if (!profile) {
      return ctx.json({ ok: false, error: 'unrouted chat key' }, 403);
    }
    const waitMs = parsePluginWaitMs(waitMsRaw, MAX_PLUGIN_WAIT_MS);
    try {
      const c = await ensureClient();
      const res = await c.request(
        'POST',
        '/run-result',
        {
          profile,
          chatKey: ctx.who.key,
          chatToken: ctx.token,
          runId: runIdRaw,
          waitMs,
        },
        { timeoutMs: 25_000 },
      );
      return ctx.json(res.json, res.status);
    } catch (err) {
      api.log?.(`run-result route error: ${err?.message || String(err)}`);
      return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
    }
  };

  api.registerApiRoute({
    method: 'GET',
    path: '/plugins/secrets/run-result',
    summary: 'Poll or await completion of an asynchronous broker action run',
    token: 'chat',
    async handler(ctx) {
      return handleRunResult(ctx, ctx.query?.get('runId') ?? '', ctx.query?.get('waitMs'));
    },
  });

  api.registerApiRoute({
    method: 'POST',
    path: '/plugins/secrets/run-result',
    summary: 'Poll or await completion of an asynchronous broker action run',
    token: 'chat',
    async handler(ctx) {
      const body = ctx.body ?? {};
      return handleRunResult(ctx, body.runId ?? '', body.waitMs);
    },
  });

  api.registerApiRoute({
    method: 'POST',
    path: '/plugins/secrets/match',
    summary: 'List vault entries (title and user name only) that fit a site host',
    token: 'chat',
    async handler(ctx) {
      if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
        return ctx.json({ ok: false, error: 'chat session token required' }, 403);
      }
      const profile = profileForChatKey(api.cfg, ctx.who.key);
      if (!profile) {
        return ctx.json({ ok: false, error: 'unrouted chat key' }, 403);
      }
      const body = ctx.body ?? {};
      try {
        const c = await ensureClient();
        const res = await c.request('POST', '/match', {
          profile,
          chatKey: ctx.who.key,
          chatToken: ctx.token,
          host: body.host,
        });
        return ctx.json(res.json, res.status);
      } catch (err) {
        api.log?.(`match route error: ${err?.message || String(err)}`);
        return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
      }
    },
  });

  api.registerApiRoute({
    method: 'POST',
    path: '/plugins/secrets/sessions',
    summary: 'List the signed-in browsers of this profile (Linux website login)',
    token: 'chat',
    async handler(ctx) {
      if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
        return ctx.json({ ok: false, error: 'chat session token required' }, 403);
      }
      const profile = profileForChatKey(api.cfg, ctx.who.key);
      if (!profile) {
        return ctx.json({ ok: false, error: 'unrouted chat key' }, 403);
      }
      try {
        const c = await ensureClient();
        const res = await c.request('POST', '/sessions', {
          profile,
          chatKey: ctx.who.key,
          chatToken: ctx.token,
        });
        return ctx.json(res.json, res.status);
      } catch (err) {
        api.log?.(`sessions route error: ${err?.message || String(err)}`);
        return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
      }
    },
  });

  api.registerApiRoute({
    method: 'POST',
    path: '/plugins/secrets/request',
    summary: 'Send a text-only secret request notice to the instance owner',
    token: 'chat',
    async handler(ctx) {
      if (ctx.who?.kind !== 'chat' || !ctx.who.key) {
        return ctx.json({ ok: false, error: 'chat session token required' }, 403);
      }
      const profile = profileForChatKey(api.cfg, ctx.who.key);
      if (!profile) {
        return ctx.json({ ok: false, error: 'unrouted chat key' }, 403);
      }
      const body = ctx.body ?? {};
      try {
        const c = await ensureClient();
        const res = await c.request('POST', '/request', {
          profile,
          chatKey: ctx.who.key,
          chatToken: ctx.token,
          target: body.target,
        });
        if (res.status < 400) {
          await flushBrokerNotices();
        }
        return ctx.json(res.json, res.status);
      } catch (err) {
        api.log?.(`request route error: ${err?.message || String(err)}`);
        return ctx.json({ ok: false, error: 'secrets broker unavailable' }, 503);
      }
    },
  });
}

export default { apiVersion, name, register };
