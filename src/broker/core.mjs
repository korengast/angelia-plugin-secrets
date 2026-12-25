import { getAcceptedSocketPeerIdentity, processIdentity as defaultProcessIdentity } from './security/peer-identity.mjs';
import { readJsonBody } from '../shared/http-transport.mjs';
import { actionSearchPath, requireBrokerPython3, wrapCloseInheritedFds } from './security/python-path.mjs';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { chmodSync, chownSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, realpathSync, rmSync, unlinkSync, writeSync, constants as fsConstants } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import {
  ApprovalEngine,
  daemonServiceIdForPlatform,
  defaultCheckMainPid,
  hasForbiddenDisplayChar,
  hashActionArgs,
  requestRef,
  verifyChatSession,
  verifyOwnerTurn,
} from './approvals.mjs';
import {
  DEFAULT_DROP_TTL_SECONDS,
  DropStore,
  LOGIN_OVER_CLOUDFLARED,
  MAX_DROP_TTL_SECONDS,
  MIN_DROP_TTL_SECONDS,
  isValidDropForm,
  isValidDropKind,
  isValidDropTransport,
  isVaultPasswordKind,
} from './drops.mjs';
import {
  ENTRY_ALIASES_FIELD,
  ENTRY_PAGE_FIELD,
  assertValidSecretName,
  assertValidSecretRef,
  getProfilePolicy,
  isListedOwnerId,
  listForProfile,
  loadPolicy,
  parseSecretRef,
  assertValidEntryTitle,
  parseEntryRef,
  parseAndValidatePolicy,
} from './policy.mjs';
import { AUTO_ENTRY, entryUrlHost, portThatBlocks, gatesForLevel, hasMoneyTag, hostFit, isExactFit, isMoneyHost, isMoneyLogin, isTopLevelDomain, isValidHostArg, levelForLogin, parseApprovalLevel, resolveApprovalLevel, stricterLevel } from './entry-select.mjs';
import { pageCheckState } from './login-script.mjs';
import { OpenRequestStore } from './open-requests.mjs';
import { LoginPageStore, argsAuditText, mayHoldToken, pageAuditText, pageForMessage, parseLoginPage } from './login-pages.mjs';
import { codeIsLate, runWebLogin, parseLoginAddress } from './web-login.mjs';
import { SELECTOR_FIELDS } from './login-action.mjs';
import { unixSocketJsonRequest } from '../shared/http-transport.mjs';
import { TAB_ID_RE, readChromeTabUrl } from '../shared/chrome-tab.mjs';
import { applyKeychainEdit, applyPolicyEdit, assertOnlyKeychainChanged, assertPinsKept, summarizePolicy, vaultCoreChanged, twoFactorConfigProblem, twoFactorLevels, twoFactorUses } from './policy-edit.mjs';
import { exportAngeliaEnv, exportEnvTarget } from './runners/env-export.mjs';
import { RUNNER_USER_LINUX_ONLY, isRunnerUidPoisoned, poisonRunnerUid, reapRunnerUidProcesses, resolveRunnerIdentityAsync, runPinnedAction, validateActionArgs, withRunnerUidLock } from './runners/script-runner.mjs';
import { assertAbsoluteSafePath, readFileSafe, resolveUserIds, verifyParentDirSafe, writeFileAtomicSafe } from './security/fs-safe.mjs';
import { sanitizeGDriveError } from './storage/sync-gdrive.mjs';
import { createVaultFromPolicy } from './storage/factory.mjs';
import { zeroBuffer } from './storage/vault.mjs';
import { chatItem, sameItem, storeProblem } from '../shared/keychain.mjs';
import { DropServer } from './web/drop-server.mjs';
import { TWO_FACTOR_OFF, entryPortNotice, lostRequestsNotice, newFactorNotice, requestEndNotice, twoFactorOffNotice } from './approval-text.mjs';
import { TunnelManager } from './web/tunnels.mjs';
import { logMetadataOnly } from './security/fs-safe.mjs';

const MAX_SOCKET_BODY_BYTES = 128 * 1024;
const MAX_NOTICE_QUEUE = 100;
const REQUEST_RATE_WINDOW_MS = 10 * 60_000;
const REQUEST_RATE_LIMIT = 5;
// Entry-parametric actions: refused entry lookups per profile before the agent is stopped.
const ENTRY_MISS_WINDOW_MS = 10 * 60_000;
const ENTRY_MISS_LIMIT = 5;
// A signed-in browser of the login service ends after this time at the latest.
const WEB_SESSION_MS = 30 * 60_000;
const NO_LOGIN_SERVICE_ERROR = 'the login browser is not installed or not started on this server; the server admin runs deploy/install-broker.sh --login-browser --enable';
const NO_KEYCHAIN_ERROR = 'auto-unlock is only for a Mac';
const VAULT_LOCKED_ERROR = 'the vault is locked, send /secret unlock';
const SCRIPT_CHANGED_ERROR = 'the script changed, send /restart (if it stays, the owner must check its pin in the policy)';
// Fields that only say where a value may go, not a value to use.
const ENTRY_ROUTING_FIELDS = new Set(['URL', 'AngeliaHosts', ENTRY_ALIASES_FIELD, ENTRY_PAGE_FIELD, 'TimeOtp-Length', 'TimeOtp-Period', 'TimeOtp-Algorithm']);
// The id of a box in a snapshot of the page, or "-" to leave that box out (chrome_login.py).
const BOX_REF_RE = /^(?:e[0-9]{1,5}|-)$/;
const ENTRY_UNUSABLE_ERROR = 'vault entry not found or not usable for this action';
// Shorter than the plugin's request time limit minus its longest wait for a run.
const TAB_READ_TIMEOUT_MS = 4_000;
const MAX_RATE_HISTORY_KEYS = 256;
const MAX_RUN_RECORDS = 64;
const MAX_ACTIVE_RUNS_PER_PROFILE = 4;
const MAX_RUNS_PER_PROFILE = 8;
const RUN_RETENTION_MS = 10 * 60_000;
// The result of an action with approval_ttl_seconds: the agent hears of it later, in its chat, and may ask then.
const LATE_RESULT_MS = 60 * 60_000;
/** More than any chat key of a platform has. */
const MAX_CHAT_KEY = 256;
const MAX_LATE_RESULTS_PER_PROFILE = 8;
/** An approved request that could not start yet is tried again after this time. */
const START_RETRY_MS = 5_000;
const MAX_PLUGIN_WAIT_MS = 20_000;
const THROTTLED_AUDIT_WINDOW_MS = 60_000;
const MAX_THROTTLED_AUDIT_PER_MIN = 20;
const MAX_AUDIT_BUCKETS = 64;
const MAX_GLOBAL_THROTTLED_AUDIT_PER_MIN = 40;
const RUN_RATE_WINDOW_MS = 60_000;
const MAX_RUNS_PER_PROFILE_PER_MIN = 60;
const MAX_TAB_READS = 2;
const TAB_READ_WAIT_MS = 10_000;
const MAIN_PID_CACHE_TTL_MS = 2000;
const MAIN_PID_FAIL_CACHE_TTL_MS = 250;
const MAX_NOTICE_SCRIPT_TASKS = 4;
const SECURITY_ALERT_TYPES = new Set([
  'security-alert', 'runner-reap-failed', 'tunnel-binary-missing', 'ask-lockout', '2fa-lockout', '2fa-new-factor', 'gdrive-auth-expired',
  'gdrive-conflict-check-degraded', 'gdrive-remote-kdf-over-limit', 'gdrive-remote-rekey',
  'kdbx-kdf-downgrade-refused', 'sync-error', 'vault-locked',
]);
const ORIGIN_MAX_PENDING_PER_KEY = 4;
const ORIGIN_ANSWER_TIMEOUT_MS = 8000;
const ACCEPTED_MONO = Symbol('angeliaAcceptedMono');
const ACCEPTED_SEQ = Symbol('angeliaAcceptedSeq');
const IDENTITY_REFRESH_MS = 2000;
const ORIGIN_MAX_PENDING = 64;
const ORIGIN_MAX_POLLERS = 4;
const ORIGIN_MAX_POLL_MS = 25_000;
const UNLOCK_LOCKOUT_THRESHOLD = 8;
const BOOTSTRAP_UNLOCK_LOCKOUT_THRESHOLD = 5;
const UNLOCK_LOCKOUT_WINDOW_MS = 15 * 60_000;
const UNLOCK_LOCKOUT_DURATION_MS = 15 * 60_000;
const MAX_UNLOCK_DROP_CREATES_PER_WINDOW = 5;
const OWNER_SYNC_RATE_WINDOW_MS = 5 * 60_000;
const MAX_OWNER_SYNCS_PER_WINDOW = 6;
const MAX_CONCURRENT_PEERCRED = 8;
const MAX_PEERCRED_WAITERS = 16;
const PEERCRED_FAILURE_WINDOW_MS = 60_000;
const MAX_PEERCRED_FAILURES_PER_MIN = 30;
const MAX_PEERCRED_TRACKED_PEERS = 256;
const MAX_OWNER_LIST_LIMIT = 100;
const MAX_LEAKED_PATH_IDS = 16;
const MAX_ACTION_SECRETS_PER_MINUTE = 30;
const MAX_ENTRY_CANDIDATES = 20;
const MAX_WINDOW_GRANTS = 256;
const DEFAULT_OWNER_LIST_LIMIT = 50;

/** Does the broker check the exact page for this action? The tab is read (macOS), or the page is an argument (Linux). */
const checksPage = (spec) => (spec.tab_arg ?? null) !== null || (spec.url_arg ?? null) !== null;

/** The site host that the arguments name, or null: its own argument, or the host of the page address. */
function hostOfArgs(spec, args, address = null) {
  const raw = args[spec.host_arg];
  if (raw === undefined) return null;
  if ((spec.url_arg ?? null) === null) return isValidHostArg(raw);
  const page = address ?? parseLoginAddress(raw);
  return page.ok ? isValidHostArg(page.host) : null;
}

function parseWaitMs(raw, fallback = 0) {
  let n = fallback;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    n = raw;
  } else if (typeof raw === 'string' && raw.trim() !== '') {
    const parsed = Number(raw);
    if (Number.isFinite(parsed)) n = parsed;
  }
  return Math.max(0, Math.min(MAX_PLUGIN_WAIT_MS, n));
}

function readJsonSocketBody(req, maxBytes = MAX_SOCKET_BODY_BYTES) {
  return readJsonBody(req, { maxBytes, tooLargeMessage: 'request body too large' });
}

function sendSocketJson(res, status, data) {
  const payload = Buffer.from(JSON.stringify(data), 'utf8');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(payload.length),
  });
  res.end(payload);
}

function safeUnlinkSocket(socketPath, enforceSafeParent = true) {
  assertAbsoluteSafePath(socketPath, 'socketPath');
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  verifyParentDirSafe(dirname(socketPath), {
    allowedOwnerUids: enforceSafeParent ? [currentUid, 0] : undefined,
    rejectGroupOrWorldWritable: true,
  });
  try {
    const st = lstatSync(socketPath);
    if (st.isSymbolicLink()) {
      throw new Error(`socket path must not be a symbolic link: ${socketPath}`);
    }
    if (!st.isSocket()) {
      throw new Error(`refusing to replace non-socket file: ${socketPath}`);
    }
    unlinkSync(socketPath);
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
}

function canonicalSockPath(p) {
  try {
    return join(realpathSync(dirname(p)), basename(p));
  } catch {
    return p;
  }
}


export const INHERITED_SOCKNAME_PY =
  'import json, socket; s = socket.fromfd(3, socket.AF_UNIX, socket.SOCK_STREAM); print(json.dumps(s.getsockname())); s.close()';

export function getInheritedUnixSocketPath(fd, { timeoutMs = 3000 } = {}) {
  if (!Number.isInteger(fd) || fd < 3) {
    throw new Error(`invalid inherited socket fd: ${String(fd)}`);
  }
  const out = execFileSync(
    requireBrokerPython3(),
    [
      '-I',
      '-c',
      INHERITED_SOCKNAME_PY,
    ],
    {
      stdio: ['ignore', 'pipe', 'pipe', fd],
      env: { PATH: '/usr/bin:/bin' },
      encoding: 'utf8',
      timeout: timeoutMs,
    },
  );
  return JSON.parse(String(out).trim() || '""');
}

export class BrokerCore {
  #policy;
  #policyPath;
  #policyLoadOpts;
  #vault;
  #unlockManager;
  #syncAdapter;
  #twoFactorStore;
  #approvalEngine;
  #audit;
  #auth2faServer;
  #stagingRoot;
  #workspaceDirs;
  #requireWorkspaceDirs;
  #enforceRootOwnership;
  #enforceRootSocketParent;
  #requireChatAuth;
  #allowInsecureDaemonRoutes;
  #enforceDistinctRunnerUid;
  #allowSameUidFallback;
  #allowNoCgroup;
  #forbidGit;
  #platform;
  #checkMainPid;
  #processIdentity;
  #currentUidOverride;
  #expectedDaemonUid;
  #getPeerCred;
  #originAskOverride;
  #identityCache = new Map();
  #identityFirstSeen = new Map();
  #monoNow;
  #identityRefreshTimer = null;
  #acceptSeq = 0;
  #acceptFenceSeq = -1;
  #cacheMainPid = false;
  #originPending = new Map();
  #originWaiters = new Set();
  #lookupGroupGid;
  #lookupUserIds;
  #daemonUidCache = null;
  #onNotice;
  #notices = [];
  #daemonNotices = [];
  #noticeTasks = new Set();
  #now;
  #requestHistory = new Map();
  #entryMisses = new Map();
  /** Entries whose owner was told that the port in their address is not supported. */
  #portNoticed = new Set();
  #runRateHistory = new Map();
  #maxRunsPerProfilePerMin;
  #maxUnlockFailures;
  #maxBootstrapUnlockFailures;
  #maxUnlockCreates;
  #unlockFailureTimestamps = [];
  #unlockLockedUntil = 0;
  #bootstrapUnlockFailureTimestamps = [];
  #bootstrapUnlockLockedUntil = 0;
  #unlockDropCreateTimestamps = [];
  #ownerSyncTimestamps = [];
  #pending2faDrops = new Map();
  #runs = new Map();
  #actionIntents = new Map();
  #windowGrants = new Map();
  #loginPages;
  #openRequests;
  #openRequestsUnsaved = false;
  #readTabUrl;
  /** Profile and tab id -> the read under way (or waiting for its turn): one at a time per tab. */
  #tabReads = new Map();
  /** Profiles that read a tab now: at most MAX_TAB_READS, one read each. */
  #tabReaders = new Set();
  /** @type {{ profile: string, start: () => void }[]} */
  #tabReadQueue = [];
  /** Profile -> number of its last turn: the one that waited longest since its last turn goes first. */
  #tabReadTurns = new Map();
  #tabReadTurn = 0;
  #tabReadWaitMs;
  /** The login service's socket, or null: no website login here. */
  #loginSocket;
  #loginRequest;
  /** One website login at a time: the service does no more. @type {Promise<any>} */
  #webLoginTail = Promise.resolve();
  /** Website logins that run or wait, per profile. */
  #webLoginCount = new Map();
  /** Entry uuid -> when the one-time code of its last login ended. */
  #codesUsedUntil = new Map();
  /** Signed-in browsers: session id -> who asked, and until when. In memory only. */
  #webSessions = new Map();
  /** @type {Promise<any>} */
  #policyEditTail = Promise.resolve();
  #mainPidCache = new Map();
  #auditBuckets = new Map();
  #agentThrottledAuditTimestamps = [];
  #webThrottledAuditTimestamps = [];
  #trustedThrottledAuditTimestamps = [];
  #lastMainPidCacheClearMs = 0;
  #activePeerCredChecks = 0;
  #peerCredFailureTimestamps = [];
  #peerCredFailuresByPeer = new Map();
  #peerCredWaiters = 0;
  #peerCredSerializeTail = Promise.resolve();
  #maxConcurrentPeerCred;
  #maxPeerCredFailuresPerMin;
  #tunnelManager;
  /** The last look at Tailscale Funnel for the port of the 2FA page. @type {{ at: number, result: Promise<string | null> | null }} */
  #funnelCheck = { at: -Infinity, result: null };
  #dropStore;
  #dropServer;
  #actionSecretsCalls = [];
  #autoSyncInFlight = null;
  #autoSyncPending = null;
  #ownerSyncInFlight = null;
  #shuttingDown = false;
  /** @type {{ ok: boolean, reason?: string, text?: string } | null} */
  #autoUnlock = null;
  /** The login Keychain of a Mac (src/shared/keychain.mjs), or null: no auto-unlock here. */
  #keychain;

  /** @param {Record<string, any>} opts0 */
  constructor({
    policy,
    policyPath = null,
    policyLoadOpts = {},
    vault,
    unlockManager,
    syncAdapter = null,
    twoFactorStore = null,
    approvalEngine = null,
    audit = null,
    auth2faServer = null,
    // Pages the owner approved (default: in memory only) and how to read a tab's URL.
    loginPages = null,
    openRequests = null,
    readTabUrl,
    dropStore = null,
    dropServer = null,
    tunnelManager = null,
    stagingRoot,
    workspaceDirs = [],
    requireWorkspaceDirs = false,
    enforceRootOwnership = true,
    enforceRootSocketParent,
    requireChatAuth = true,
    allowInsecureDaemonRoutes = false,
    enforceDistinctRunnerUid = false,
    allowSameUidFallback = false,
    allowNoCgroup = false,
    forbidGit = true,
    platform = process.platform,
    checkMainPid,
    processIdentity = defaultProcessIdentity,
    // Test seam: the uid the notice-script path acts as (default: process.getuid()).
    currentUid,
    monoNow = () => performance.now(),
    cacheMainPid = false,
    expectedDaemonUid,
    getPeerCred = null,
    originAsk = null,
    lookupGroupGid,
    lookupUserIds,
    maxRunsPerProfilePerMin = MAX_RUNS_PER_PROFILE_PER_MIN,
    tabReadWaitMs = TAB_READ_WAIT_MS,
    // Linux website login: the socket of the login service, and how to ask it (a test seam).
    loginSocket = null,
    loginRequest = unixSocketJsonRequest,
    keychain = null,
    maxUnlockFailures = UNLOCK_LOCKOUT_THRESHOLD,
    maxBootstrapUnlockFailures = BOOTSTRAP_UNLOCK_LOCKOUT_THRESHOLD,
    maxUnlockCreates = MAX_UNLOCK_DROP_CREATES_PER_WINDOW,
    maxConcurrentPeerCred = MAX_CONCURRENT_PEERCRED,
    maxPeerCredFailuresPerMin = MAX_PEERCRED_FAILURES_PER_MIN,
    onNotice = null,
    now = () => Date.now(),
  }) {
    if (!policy) throw new Error('policy is required');
    if (!vault) throw new Error('vault is required');
    if (!unlockManager) throw new Error('unlockManager is required');
    if (!stagingRoot) throw new Error('stagingRoot is required');

    this.#policy = policy;
    this.#policyPath = policyPath;
    this.#policyLoadOpts = policyLoadOpts;
    this.#vault = vault;
    this.#unlockManager = unlockManager;
    this.#syncAdapter = syncAdapter;
    this.#twoFactorStore = twoFactorStore;
    this.#approvalEngine = approvalEngine ?? new ApprovalEngine({
      twoFactorStore,
      now,
      onSecurityAlert: (alert) => this.emitNotice(alert),
    });
    this.#audit = audit;
    this.#auth2faServer = auth2faServer;
    this.#loginPages = loginPages ?? new LoginPageStore(null, { now });
    this.#openRequests = openRequests ?? new OpenRequestStore(null, { now });
    this.#approvalEngine.restoreSharedAsks(this.#openRequests.asked());
    this.#readTabUrl = readTabUrl
      ?? (platform === 'darwin' ? (tab) => readChromeTabUrl(tab, undefined, { timeoutMs: TAB_READ_TIMEOUT_MS }) : null);
    this.#stagingRoot = stagingRoot;
    this.#workspaceDirs = workspaceDirs;
    this.#requireWorkspaceDirs = requireWorkspaceDirs;
    this.#enforceRootOwnership = enforceRootOwnership;
    this.#enforceRootSocketParent = enforceRootSocketParent ?? enforceRootOwnership;
    this.#requireChatAuth = Boolean(requireChatAuth);
    this.#allowInsecureDaemonRoutes = Boolean(allowInsecureDaemonRoutes);
    this.#enforceDistinctRunnerUid = enforceDistinctRunnerUid;
    this.#allowSameUidFallback = allowSameUidFallback;
    this.#allowNoCgroup = Boolean(allowNoCgroup);
    this.#forbidGit = forbidGit;
    this.#platform = platform;
    this.#checkMainPid = checkMainPid;
    this.#processIdentity = processIdentity;
    this.#currentUidOverride = Number.isInteger(currentUid) ? currentUid : undefined;
    this.#monoNow = monoNow;
    this.#cacheMainPid = cacheMainPid === true;
    this.#expectedDaemonUid = expectedDaemonUid;
    this.#getPeerCred = getPeerCred;
    this.#originAskOverride = typeof originAsk === 'function' ? originAsk : null;
    this.#lookupGroupGid = lookupGroupGid;
    this.#lookupUserIds = lookupUserIds;
    this.#maxRunsPerProfilePerMin = maxRunsPerProfilePerMin;
    this.#tabReadWaitMs = tabReadWaitMs;
    this.#loginSocket = loginSocket;
    this.#loginRequest = loginRequest;
    this.#keychain = keychain;
    this.#maxUnlockFailures = Number.isInteger(maxUnlockFailures) && maxUnlockFailures > 0 ? maxUnlockFailures : UNLOCK_LOCKOUT_THRESHOLD;
    this.#maxBootstrapUnlockFailures =
      Number.isInteger(maxBootstrapUnlockFailures) && maxBootstrapUnlockFailures > 0
        ? maxBootstrapUnlockFailures
        : BOOTSTRAP_UNLOCK_LOCKOUT_THRESHOLD;
    this.#maxUnlockCreates = Number.isInteger(maxUnlockCreates) && maxUnlockCreates > 0 ? maxUnlockCreates : MAX_UNLOCK_DROP_CREATES_PER_WINDOW;
    this.#maxConcurrentPeerCred = Number.isInteger(maxConcurrentPeerCred) && maxConcurrentPeerCred > 0
      ? maxConcurrentPeerCred
      : MAX_CONCURRENT_PEERCRED;
    this.#maxPeerCredFailuresPerMin = Number.isInteger(maxPeerCredFailuresPerMin) && maxPeerCredFailuresPerMin > 0
      ? maxPeerCredFailuresPerMin
      : MAX_PEERCRED_FAILURES_PER_MIN;
    this.#onNotice = onNotice;
    this.#now = now;
    this.#tunnelManager = tunnelManager ?? new TunnelManager({
      tailscaleDropPort: policy.transport?.tailscale_drop_port ?? 8443,
      tailscaleResetAll: policy.transport?.tailscale_reset_all ?? false,
      onTransportDied: (transport, generation) => this.#dropServer?.handleTransportDied?.(transport, generation),
    });
    this.#tunnelManager?.setOnTransportDied?.((transport, generation) => this.#dropServer?.handleTransportDied?.(transport, generation));
    this.#dropStore = dropStore ?? new DropStore({
      now,
      onDropInactive: (drop) => this.#dropServer?.handleDropInactive(drop),
    });
    this.#dropServer = dropServer ?? new DropServer({
      dropStore: this.#dropStore,
      tunnelManager: this.#tunnelManager,
      audit: this.#audit,
      onThrottledAudit: (bucketKey, entry) => this.#recordThrottledAudit(bucketKey, entry),
      onSubmit: (drop, decrypted) => this.#handleDropSubmission(drop, decrypted),
    });
    this.#auth2faServer?.setGuard?.(() => this.#funnelProblem());
    this.#auth2faServer?.setOnApproved?.((approval) => this.#handle2faApproved(approval));
    this.#approvalEngine.setOnApproved?.((summary) => this.#onActionApproved(summary));
  }

  get policy() {
    return this.#policy;
  }

  get approvalEngine() {
    return this.#approvalEngine;
  }

  get dropStore() {
    return this.#dropStore;
  }

  get dropServer() {
    return this.#dropServer;
  }

  async waitForAutoSync() {
    while (this.#autoSyncInFlight) {
      await this.#autoSyncInFlight.catch(() => {});
    }
  }

  async waitForSyncs() {
    while (this.#autoSyncInFlight || this.#ownerSyncInFlight) {
      if (this.#autoSyncInFlight) {
        await this.#autoSyncInFlight.catch(() => {});
      }
      if (this.#ownerSyncInFlight) {
        await this.#ownerSyncInFlight.catch(() => {});
      }
    }
  }

  async shutdown() {
    this.#shuttingDown = true;
    for (const intent of this.#actionIntents.values()) clearTimeout(intent.timer);
    await this.waitForSyncs();
    this.#syncAdapter?.clearTokenCache?.();
    if (this.#dropServer) {
      await this.#dropServer.shutdown();
    } else {
      this.#dropStore?.shutdown();
      await this.#tunnelManager?.stopAll?.();
    }
  }

  /** @param {Record<string, any>} opts0 */
  emitNotice({ type = 'notice', text, texts, approvalId, reply, post, endOf }) {
    if (!text) return;
    const item = {
      id: randomBytes(8).toString('hex'),
      ts: new Date(this.#now()).toISOString(),
      type,
      text,
      ...(approvalId ? { approvalId } : {}),
    };
    // For the daemon only: the notice script and the admin list have the text. `post`: { key, profile }, the chat of
    // an agent that this line is for. `endOf`: requests that stay in the store until the line is out.
    const daemonItem = { ...item, ...(texts ? { texts } : {}), ...(reply ? { reply } : {}), ...(post ? { post } : {}), ...(endOf ? { endOf } : {}) };
    this.#notices.push(item);
    if (this.#notices.length > MAX_NOTICE_QUEUE) {
      this.#notices.shift();
    }
    // Security alerts also go to the daemon relay when a notice script is set: the script waits
    // for the runner-UID lock, and an alert must not wait behind long actions.
    const securityAlert = SECURITY_ALERT_TYPES.has(String(type));
    const toRelay = () => {
      this.#daemonNotices.push(daemonItem);
      if (this.#daemonNotices.length > MAX_NOTICE_QUEUE) {
        // A line that never goes out must not come back after a restart as news.
        this.#linesOut([this.#daemonNotices.shift()]);
      }
    };
    if (!this.#policy.transport?.notice_script || securityAlert) toRelay();
    if (typeof this.#onNotice === 'function') {
      void Promise.resolve(this.#onNotice(daemonItem)).then((sent) => { if (sent === true) this.#linesOut([daemonItem]); }).catch((err) => logMetadataOnly('core', 'notice-delivery-failed', err));
    }
    const noticeScript = this.#policy.transport?.notice_script;
    if (noticeScript && this.#noticeTasks.size >= MAX_NOTICE_SCRIPT_TASKS) {
      // Notices share the runner-UID lock with actions: a backlog (a hanging notice script)
      // must not hold actions up. The notice goes to the daemon relay queue instead.
      if (!securityAlert) toRelay();
      try {
        this.#audit?.record({ op: 'notice-script', caller: 'broker', verdict: 'dropped', detail: 'notice script backlog' });
      } catch (err) {
        // Audit dir may be unavailable during teardown.
        logMetadataOnly('core', 'notice-script-audit-failed', err);
      }
    } else if (noticeScript) {
      const p = this.#runNoticeScript(noticeScript, item)
        .catch((err) => {
          try {
            this.#audit?.record({ op: 'notice-script', caller: 'broker', verdict: 'error', detail: err.message });
          } catch (err) {
            // Audit dir may be unavailable during teardown.
            logMetadataOnly('core', 'notice-script-audit-failed', err);
          }
        })
        .finally(() => {
          this.#noticeTasks.delete(p);
        });
      this.#noticeTasks.add(p);
    }
  }

  /** Result of the one automatic unlock at start: status, audit and, on failure, one owner line. */
  reportAutoUnlock({ ok, reason, text, exitCode }) {
    this.#autoUnlock = ok ? { ok: true } : { ok: false, reason, text };
    this.#recordPostMutationAudit({
      op: 'vault-auto-unlock', caller: 'broker', target: 'vault', verdict: ok ? 'ok' : 'failed', ...(ok ? {} : { detail: Number.isInteger(exitCode) ? `${reason} (security exit ${exitCode})` : reason }),
    });
    if (ok) return;
    this.#unlockManager.shouldNotifyLocked(); // this line replaces the next "vault is locked" notice
    this.emitNotice({
      type: 'vault-locked',
      text: `Secrets: automatic unlock failed: ${text}. The vault is locked, send /secret unlock.`,
    });
  }

  /** Which part of 2FA is missing here ('page' or 'factor'), or null. */
  #twoFactorMissing() {
    if (!this.#auth2faServer) return 'page';
    return this.#twoFactorStore?.hasEnrolledFactors() ? null : 'factor';
  }

  /** Why the 2FA page may not be used now: Tailscale Funnel opens its port to the internet. Null for a page without Tailscale. */
  async #funnelProblem({ maxAgeMs = 0 } = {}) {
    if (this.#monoNow() - this.#funnelCheck.at < maxAgeMs) return this.#funnelCheck.result;
    const at = this.#monoNow();
    const result = this.#askFunnel();
    this.#funnelCheck = { at, result };
    return result;
  }

  async #askFunnel() {
    const origin = this.#policy.transport?.tailnet_origin;
    const u = origin ? new URL(origin) : null;
    if (!u?.hostname.endsWith('.ts.net')) return null;
    try {
      await this.#tunnelManager?.verifyPortNotFunneled?.(Number(u.port) || 443);
      return null;
    } catch (err) {
      return `the 2FA page is closed: ${err?.message || String(err)}`;
    }
  }

  /** Why nobody could answer a 2FA request now, or null. */
  async #twoFactorProblem() {
    const missing = this.#twoFactorMissing();
    // An agent can ask often: one look every few seconds. The answer itself is checked fresh (setGuard).
    return missing ? TWO_FACTOR_OFF[missing].en : this.#funnelProblem({ maxAgeMs: 5_000 });
  }

  /** At the start: a policy that needs 2FA where it cannot work still loads, and the owner hears it. */
  reportTwoFactor() {
    const uses = twoFactorUses(this.#policy);
    const why = uses.length > 0 ? this.#twoFactorMissing() : null;
    if (why) this.emitNotice({ type: '2fa-off', ...twoFactorOffNotice({ uses, why }) });
  }

  #hasNoticeChannel() {
    return Boolean(
      typeof this.#onNotice === 'function' ||
      this.#policy.transport?.notice_script ||
      daemonServiceIdForPlatform(this.#policy.transport, this.#platform) ||
      this.#allowInsecureDaemonRoutes,
    );
  }

  #recordPostMutationAudit(entry, opts = {}) {
    if (!this.#audit) return;
    try {
      this.#audit.record(entry, opts);
    } catch (err) {
      // Best-effort post-mutation audit should not mask completed state mutations.
      logMetadataOnly('core', 'audit-failed', err);
    }
  }

  #recordThrottledAudit(bucketKey, entry) {
    if (!this.#audit) return;
    const t = this.#now();
    const isWebBucket = bucketKey.startsWith('drop-submit:');
    const isTrustedPool = bucketKey === 'owner-lock:already-locked' || bucketKey === 'owner-sync:rate_limited';
    let pool;
    if (isWebBucket) {
      pool = this.#webThrottledAuditTimestamps = this.#webThrottledAuditTimestamps.filter(
        (ts) => t - ts < THROTTLED_AUDIT_WINDOW_MS,
      );
    } else if (isTrustedPool) {
      pool = this.#trustedThrottledAuditTimestamps = this.#trustedThrottledAuditTimestamps.filter(
        (ts) => t - ts < THROTTLED_AUDIT_WINDOW_MS,
      );
    } else {
      pool = this.#agentThrottledAuditTimestamps = this.#agentThrottledAuditTimestamps.filter(
        (ts) => t - ts < THROTTLED_AUDIT_WINDOW_MS,
      );
    }
    if (!this.#auditBuckets.has(bucketKey) && this.#auditBuckets.size >= MAX_AUDIT_BUCKETS) {
      const oldest = this.#auditBuckets.keys().next().value;
      if (oldest !== undefined) this.#auditBuckets.delete(oldest);
    }
    let state = this.#auditBuckets.get(bucketKey);
    if (!state) {
      state = { timestamps: [], suppressed: 0 };
      this.#auditBuckets.set(bucketKey, state);
    }
    state.timestamps = state.timestamps.filter((ts) => t - ts < THROTTLED_AUDIT_WINDOW_MS);
    if (
      state.timestamps.length >= MAX_THROTTLED_AUDIT_PER_MIN ||
      pool.length >= MAX_GLOBAL_THROTTLED_AUDIT_PER_MIN
    ) {
      state.suppressed += 1;
      return;
    }
    if (state.suppressed > 0) {
      const suppressed = state.suppressed;
      state.suppressed = 0;
      try {
        this.#audit.record(
          {
            op: 'audit-summary',
            caller: entry.caller || 'agent',
            verdict: 'suppressed',
            detail: `suppressed ${suppressed} repeated events (${bucketKey})`,
          },
          { nonCritical: true },
        );
      } catch (err) {
        // Ignore best-effort summary write failure.
        logMetadataOnly('core', 'audit-summary-audit-failed', err);
      }
    }
    state.timestamps.push(t);
    pool.push(t);
    try {
      this.#audit.record(entry, { nonCritical: true });
    } catch (err) {
      // Do not fail request handling on non-critical throttled audit write error.
      logMetadataOnly('core', 'audit-failed', err);
    }
  }

  #checkRunRateLimit(profile, { record = true, bucket = '' } = {}) {
    const t = this.#now();
    for (const [k, list] of this.#runRateHistory.entries()) {
      const kept = list.filter((ts) => t - ts < RUN_RATE_WINDOW_MS);
      if (kept.length === 0) this.#runRateHistory.delete(k);
      else if (kept.length !== list.length) this.#runRateHistory.set(k, kept);
    }
    const rateKey = `${bucket}${String(profile).slice(0, 64)}`;
    if (!this.#runRateHistory.has(rateKey) && this.#runRateHistory.size >= MAX_RATE_HISTORY_KEYS) {
      return { status: 429, json: { ok: false, error: 'too many tracked action rate buckets; try again later' } };
    }
    const recent = (this.#runRateHistory.get(rateKey) ?? []).filter((ts) => t - ts < RUN_RATE_WINDOW_MS);
    if (recent.length >= this.#maxRunsPerProfilePerMin) {
      this.#runRateHistory.set(rateKey, recent);
      this.#recordThrottledAudit('action-run:rate_limited', {
        op: 'action-run',
        caller: 'agent',
        profile,
        verdict: 'rate_limited',
      });
      return { status: 429, json: { ok: false, error: `action execution rate limit exceeded for profile "${profile}"` } };
    }
    if (record) {
      recent.push(t);
      this.#runRateHistory.set(rateKey, recent);
    }
    return null;
  }

  // MainPID plus the identity of that process, cached together. The identity is read between
  // two lookups that must name the same PID, so a process that took the PID in between (after
  // the daemon exited) is never cached as the daemon. A later process with the same PID has
  // another identity, so it never matches the cache either.
  async #checkMainPidCached(serviceId, daemonUid) {
    const look = () => (typeof this.#checkMainPid === 'function'
      ? this.#checkMainPid(serviceId, { platform: this.#platform, daemonUid })
      : defaultCheckMainPid(serviceId, { platform: this.#platform }));
    const lookup = async () => {
      const first = await look();
      if (!first?.ok || !Number.isInteger(first.pid) || first.pid <= 1) return first;
      if (typeof first.identity === 'string' && first.identity) return first;
      const withId = await this.#withIdentity(first);
      if (!withId?.ok) return withId;
      const second = await look();
      if (!second?.ok || second.pid !== first.pid) {
        this.#identityCache.clear();
        return { ok: false, reason: 'daemon MainPID changed during verification' };
      }
      // Confirmed: only now is the identity cached and its first sighting recorded.
      const t = this.#now();
      if (!this.#identityCache.has(withId.pid) || this.#identityCache.get(withId.pid).identity !== withId.identity) {
        this.#identityCache.clear();
      }
      this.#identityCache.set(withId.pid, { ts: t, identity: withId.identity });
      if (!this.#identityFirstSeen.has(withId.identity)) {
        if (this.#identityFirstSeen.size >= 64) this.#identityFirstSeen.clear();
        this.#identityFirstSeen.set(withId.identity, this.#monoNow());
      }
      return withId;
    };
    if (typeof this.#checkMainPid === 'function' && !this.#cacheMainPid) return lookup();
    const key = `${this.#platform}:${serviceId}:${daemonUid ?? ''}`;
    const t = this.#now();
    const hit = this.#mainPidCache.get(key);
    if (hit && t - hit.ts < (hit.res?.ok ? MAIN_PID_CACHE_TTL_MS : MAIN_PID_FAIL_CACHE_TTL_MS)) {
      return hit.res;
    }
    const res = await lookup();
    this.#mainPidCache.set(key, { ts: t, res });
    return res;
  }

  async #refreshDaemonIdentity() {
    if (this.#allowInsecureDaemonRoutes) return;
    const serviceId = daemonServiceIdForPlatform(this.#policy.transport, this.#platform);
    if (!serviceId) return;
    let daemonUid;
    try {
      daemonUid = this.#resolveDaemonUid();
    } catch {
      return;
    }
    try {
      // Cheap path: one MainPID lookup. Same PID as the cached identity: keep it (a new
      // process on that PID has another identity, so a stale entry only fails closed).
      // A new PID: full check (identity read between two lookups).
      const look = typeof this.#checkMainPid === 'function'
        ? this.#checkMainPid(serviceId, { platform: this.#platform, daemonUid })
        : defaultCheckMainPid(serviceId, { platform: this.#platform });
      const res = await look;
      const known = res?.ok ? this.#identityCache.get(res.pid) : null;
      if (known) {
        known.ts = this.#now();
        return;
      }
      this.#mainPidCache.clear();
      await this.#checkMainPidCached(serviceId, daemonUid);
    } catch {
      // The next request or refresh tries again.
    }
  }

  async #withIdentity(res) {
    if (!res?.ok || !Number.isInteger(res.pid) || res.pid <= 1) return res;
    if (typeof res.identity === 'string' && res.identity) return res;
    // Taken at lookup time and kept for the same TTL as the MainPID cache.
    const t = this.#now();
    const hit = this.#identityCache.get(res.pid);
    if (hit && t - hit.ts < MAIN_PID_CACHE_TTL_MS) return { ...res, identity: hit.identity };
    try {
      const identity = await this.#processIdentity(res.pid, { platform: this.#platform });
      return { ...res, identity };
    } catch (err) {
      return { ok: false, reason: `daemon process identity unavailable: ${err.message}` };
    }
  }

  #recordPeerCredFailure(peerKey = null) {
    const t = this.#now();
    this.#peerCredFailureTimestamps = this.#peerCredFailureTimestamps.filter(
      (ts) => t - ts < PEERCRED_FAILURE_WINDOW_MS,
    );
    const maxFailureHistory = this.#maxPeerCredFailuresPerMin * 4;
    if (this.#peerCredFailureTimestamps.length >= maxFailureHistory) {
      this.#peerCredFailureTimestamps.splice(0, this.#peerCredFailureTimestamps.length - maxFailureHistory + 1);
    }
    this.#peerCredFailureTimestamps.push(t);
    if (!peerKey) return;
    if (!this.#peerCredFailuresByPeer.has(peerKey) && this.#peerCredFailuresByPeer.size >= MAX_PEERCRED_TRACKED_PEERS) {
      const oldest = this.#peerCredFailuresByPeer.keys().next().value;
      if (oldest !== undefined) this.#peerCredFailuresByPeer.delete(oldest);
    }
    const existing = (this.#peerCredFailuresByPeer.get(peerKey) ?? []).filter(
      (ts) => t - ts < PEERCRED_FAILURE_WINDOW_MS,
    );
    existing.push(t);
    this.#peerCredFailuresByPeer.set(peerKey, existing);
  }

  #isPeerFailureThrottled(peerKey) {
    if (!peerKey) return false;
    const t = this.#now();
    const list = this.#peerCredFailuresByPeer.get(peerKey);
    if (!list) return false;
    const fresh = list.filter((ts) => t - ts < PEERCRED_FAILURE_WINDOW_MS);
    if (fresh.length === 0) {
      this.#peerCredFailuresByPeer.delete(peerKey);
      return false;
    }
    this.#peerCredFailuresByPeer.set(peerKey, fresh);
    return fresh.length >= this.#maxPeerCredFailuresPerMin;
  }

  async #verifyDaemonPeer(meta) {
    if (this.#allowInsecureDaemonRoutes) {
      return { ok: true };
    }
    const nowMs = this.#now();
    this.#peerCredFailureTimestamps = this.#peerCredFailureTimestamps.filter(
      (ts) => nowMs - ts < PEERCRED_FAILURE_WINDOW_MS,
    );
    const overGlobalBudget = this.#peerCredFailureTimestamps.length >= this.#maxPeerCredFailuresPerMin;
    if (this.#activePeerCredChecks >= this.#maxConcurrentPeerCred) {
      return {
        ok: false,
        status: 429,
        error: 'too many concurrent daemon peer authentication attempts',
      };
    }

    const runCheck = async () => {
      const staleConnectionError = (identity) => {
        if (meta?.fromSocket !== true || this.#getPeerCred) return null;
        const firstSeen = this.#identityFirstSeen.get(identity);
        if (!Number.isFinite(meta.acceptedMono) || !Number.isFinite(firstSeen) || meta.acceptedMono < firstSeen || !Number.isInteger(meta.acceptedSeq) || meta.acceptedSeq <= this.#acceptFenceSeq) {
          return { ok: false, status: 403, error: 'connection is older than the current daemon process; reconnect' };
        }
        return null;
      };
      this.#activePeerCredChecks += 1;
      try {
        const serviceId = daemonServiceIdForPlatform(this.#policy.transport, this.#platform);
        if (!serviceId) {
          return { ok: false, status: 403, error: `transport.daemon_systemd_unit is required for daemon peer authentication` };
        }
        let daemonUid;
        try {
          daemonUid = this.#resolveDaemonUid();
        } catch (err) {
          return { ok: false, status: 403, error: err.message };
        }
        const peerGetter = this.#getPeerCred ?? meta?.getPeerCred;
        if (typeof peerGetter !== 'function') {
          return { ok: false, status: 403, error: 'daemon peer verification requires a Unix socket peer identity' };
        }
        let peer;
        try {
          peer = await peerGetter();
        } catch (err) {
          this.#recordPeerCredFailure();
          return { ok: false, status: 403, error: `daemon peer identity check failed: ${err.message}` };
        }
        const peerKey = peer && Number.isInteger(peer.uid) && Number.isInteger(peer.pid)
          ? (Number.isInteger(daemonUid) && daemonUid > 0 && peer.uid !== daemonUid
              ? `uid:${peer.uid}`
              : `${peer.uid}:${peer.pid}`)
          : null;
        let pidCheck;
        try {
          pidCheck = await this.#checkMainPidCached(serviceId, daemonUid);
        } catch (err) {
          return { ok: false, status: 403, error: `daemon MainPID verification failed: ${err.message}` };
        }
        if (!pidCheck?.ok || !Number.isInteger(pidCheck.pid) || pidCheck.pid <= 1) {
          return { ok: false, status: 403, error: pidCheck?.reason || 'daemon MainPID is inactive' };
        }
        const uidOk = !(Number.isInteger(daemonUid) && daemonUid > 0 && peer?.uid !== daemonUid);
        const matchesLiveDaemon = peer && peer.pid === pidCheck.pid && uidOk;
        if (!matchesLiveDaemon && this.#isPeerFailureThrottled(peerKey)) {
          return {
            ok: false,
            status: 429,
            error: 'too many failed daemon peer authentication attempts for this peer; try again later',
          };
        }
        if (!peer || peer.pid !== pidCheck.pid) {
          const nowClear = this.#now();
          if (
            (!this.#checkMainPid || this.#cacheMainPid) &&
            this.#mainPidCache.size > 0 &&
            nowClear - this.#lastMainPidCacheClearMs >= MAIN_PID_CACHE_TTL_MS
          ) {
            this.#lastMainPidCacheClearMs = nowClear;
            this.#mainPidCache.clear();
            try {
              const fresh = await this.#checkMainPidCached(serviceId, daemonUid);
              if (
                fresh?.ok &&
                peer?.pid === fresh.pid &&
                typeof peer.identity === 'string' && peer.identity === fresh.identity &&
                !(Number.isInteger(daemonUid) && daemonUid > 0 && peer.uid !== daemonUid)
              ) {
                // never return from here; the accept-time guard must still run.
                const guard = staleConnectionError(fresh.identity);
                if (guard) return guard;
                return { ok: true, peer };
              }
            } catch {
              // Keep original mismatch rejection below.
            }
          }
          this.#recordPeerCredFailure(peerKey);
          return { ok: false, status: 403, error: `daemon peer PID mismatch: expected ${pidCheck.pid}, got ${peer?.pid}` };
        }
        if (!uidOk) {
          this.#recordPeerCredFailure(peerKey);
          return { ok: false, status: 403, error: `daemon peer UID mismatch: expected ${daemonUid}, got ${peer.uid}` };
        }
        // Hardening: bind to the process, not the PID. The connection must come from the
        // very process that is the daemon now (same PID and same process generation).
        if (typeof peer.identity !== 'string' || !peer.identity || typeof pidCheck.identity !== 'string' || !pidCheck.identity) {
          this.#recordPeerCredFailure(peerKey);
          return { ok: false, status: 403, error: 'daemon process identity is unavailable; refusing' };
        }
        if (peer.identity !== pidCheck.identity) {
          this.#recordPeerCredFailure(peerKey);
          this.#mainPidCache.clear();
          this.#identityCache.clear();
          return { ok: false, status: 403, error: 'connection was not made by the current daemon process (PID reuse); refusing' };
        }
        // A connection accepted before the broker first saw this daemon process was made by an
        // earlier process (the identity read is per request, so it could name a process that
        // took the PID later). Monotonic clock: a wall-clock step changes nothing.
        // (An injected getPeerCred is a test double for the whole peer check, so it is exempt.)
        const guard = staleConnectionError(pidCheck.identity);
        if (guard) return guard;
        return { ok: true, peer };
      } finally {
        this.#activePeerCredChecks = Math.max(0, this.#activePeerCredChecks - 1);
      }
    };

    if (!overGlobalBudget) {
      return runCheck();
    }
    if (this.#peerCredWaiters >= MAX_PEERCRED_WAITERS) {
      return {
        ok: false,
        status: 429,
        error: 'too many queued daemon peer authentication attempts; try again later',
      };
    }
    this.#peerCredWaiters += 1;
    const prev = this.#peerCredSerializeTail;
    let releaseQueue;
    this.#peerCredSerializeTail = new Promise((r) => {
      releaseQueue = r;
    });
    try {
      await prev;
      return await runCheck();
    } finally {
      this.#peerCredWaiters = Math.max(0, this.#peerCredWaiters - 1);
      releaseQueue();
    }
  }

  // Turn-origin relay (Hardening, item 2): the broker queues the question; the daemon
  // collects it on its own verified connection (/daemon/origin/poll) and answers on another
  // verified request (/daemon/origin/answer). No outbound connection, no socket path to trust.
  #originAsk(req) {
    if (this.#originAskOverride) return this.#originAskOverride(req);
    if (this.#originPending.size >= ORIGIN_MAX_PENDING) {
      return Promise.reject(new Error('too many pending turn-origin checks'));
    }
    // Per chat key and token: false tokens for a chat cannot block that chat's real token.
    const bucket = `${req.key}\u0000${createHash('sha256').update(String(req.token ?? '')).digest('hex')}`;
    let sameBucket = 0;
    let sameKey = 0;
    for (const e of this.#originPending.values()) {
      if (e.bucket === bucket) sameBucket += 1;
      if (e.req.key === req.key) sameKey += 1;
    }
    if (sameBucket >= ORIGIN_MAX_PENDING_PER_KEY || sameKey >= ORIGIN_MAX_PENDING_PER_KEY * 4) {
      return Promise.reject(new Error('too many pending turn-origin checks for this chat'));
    }
    const id = randomBytes(16).toString('hex');
    return new Promise((resolveAsk, rejectAsk) => {
      const timer = setTimeout(() => {
        this.#originPending.delete(id);
        rejectAsk(new Error('the daemon did not answer the turn-origin check in time (is the secrets plugin running in the daemon?)'));
      }, ORIGIN_ANSWER_TIMEOUT_MS);
      timer.unref?.();
      this.#originPending.set(id, { req: { id, ...req }, bucket, delivered: false, deliveredAt: 0, resolve: resolveAsk, timer });
      for (const wake of this.#originWaiters) wake();
    });
  }

  #takeOriginRequests() {
    const out = [];
    const t = Date.now();
    for (const entry of this.#originPending.values()) {
      // A session check is idempotent: if its answer did not come within 2 s (a lost poll
      // response), it is handed out again. A grant check is one-use, so it never is.
      const redeliver = entry.delivered && entry.req.kind === 'session' && t - entry.deliveredAt > 2000;
      if (entry.delivered && !redeliver) continue;
      entry.delivered = true;
      entry.deliveredAt = t;
      const { id, kind, key, token, grant, secret } = entry.req;
      out.push({ id, kind, key, token, ...(grant !== undefined ? { grant, secret } : {}) });
    }
    return out;
  }

  async #handleOriginPoll(body, meta) {
    if (this.#originWaiters.size >= ORIGIN_MAX_POLLERS) {
      return { status: 429, json: { ok: false, error: 'too many origin pollers' } };
    }
    const waitMs = Math.max(0, Math.min(Number(body?.waitMs) || 0, ORIGIN_MAX_POLL_MS));
    let requests = this.#takeOriginRequests();
    if (requests.length === 0 && waitMs > 0) {
      await new Promise(/** @param {(value?: any) => void} resolveWait */ (resolveWait) => {
        const done = () => {
          clearTimeout(timer);
          this.#originWaiters.delete(done);
          resolveWait();
        };
        const timer = setTimeout(done, waitMs);
        timer.unref?.();
        this.#originWaiters.add(done);
        // A poller whose connection closed (a dead daemon) gives its slot back at once.
        if (typeof meta?.onClose === 'function') meta.onClose(done);
      });
      if (typeof meta?.isClosed === 'function' && meta.isClosed()) {
        return { status: 499, json: { ok: false, error: 'poller connection closed' } };
      }
      // The peer is checked again before anything is handed over: the process that waited
      // must still be the current daemon.
      const again = await this.#verifyDaemonPeer(meta);
      if (!again.ok) return { status: again.status, json: { ok: false, error: again.error } };
      requests = this.#takeOriginRequests();
    }
    return { status: 200, json: { ok: true, requests } };
  }

  #handleOriginAnswer(body) {
    const id = typeof body?.id === 'string' ? body.id : '';
    const entry = id ? this.#originPending.get(id) : null;
    if (!entry || !entry.delivered) {
      return { status: 404, json: { ok: false, error: 'unknown or expired origin request' } };
    }
    this.#originPending.delete(id);
    clearTimeout(entry.timer);
    const status = Number.isInteger(body?.status) ? body.status : 502;
    const json = body?.json && typeof body.json === 'object' && !Array.isArray(body.json) ? body.json : null;
    entry.resolve({ status, json });
    return { status: 200, json: { ok: true } };
  }

  #effectiveRequireChatAuth() {
    return Boolean(this.#requireChatAuth || this.#policy.transport?.turn_origin_socket);
  }

  #resolveDaemonUid() {
    if (Number.isInteger(this.#expectedDaemonUid) && this.#expectedDaemonUid > 0) {
      return this.#expectedDaemonUid;
    }
    const username = this.#policy.angelia_user ?? 'angelia';
    // Cached by user name, so the `id` fallback blocks the event loop once at
    // most. A policy reload that names another angelia_user looks it up again;
    // a changed uid for the same name needs a broker restart.
    if (this.#daemonUidCache?.username === username) return this.#daemonUidCache.uid;
    const lookup = this.#lookupUserIds ?? resolveUserIds;
    try {
      const ids = lookup(username);
      if (Number.isInteger(ids?.uid) && ids.uid > 0) {
        this.#daemonUidCache = { username, uid: ids.uid };
        return ids.uid;
      }
    } catch (err) {
      if (this.#enforceRootSocketParent) {
        throw new Error(`cannot resolve angelia_user "${username}" uid: ${err.message}`);
      }
      return undefined;
    }
    if (this.#enforceRootSocketParent) {
      throw new Error(`cannot resolve valid uid for angelia_user "${username}"`);
    }
    return undefined;
  }

  async #runNoticeScript(spec, payload) {
    const currentUid = this.#currentUidOverride ?? (typeof process.getuid === 'function' ? process.getuid() : 0);
    const ownerUids = this.#enforceRootOwnership ? [0] : [currentUid, 0];
    verifyParentDirSafe(dirname(spec.path), {
      allowedOwnerUids: this.#enforceRootOwnership ? ownerUids : undefined,
      rejectGroupOrWorldWritable: true,
    });
    const { bytes } = readFileSafe(spec.path, {
      maxBytes: 1024 * 1024,
      allowedOwnerUids: this.#enforceRootOwnership ? ownerUids : undefined,
      rejectGroupWrite: true,
      rejectWorldAccess: this.#enforceRootOwnership,
    });
    const actual = createHash('sha256').update(bytes).digest();
    const expected = Buffer.from(spec.sha256, 'hex');
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
      throw new Error('notice_script sha256 mismatch');
    }

    // Hardening: a privileged broker never runs the notice script as itself. It stages the
    // verified bytes (no path TOCTOU) and runs them as the runner UID (Linux only).
    let dropIds = null;
    if (currentUid === 0) {
      if (this.#platform !== 'linux') throw new Error(`notice_script refused: ${RUNNER_USER_LINUX_ONLY}`);
      if (!this.#policy.runner || !this.#stagingRoot) {
        throw new Error('notice_script refused: a root broker runs it only as the runner user (policy.runner and a staging root are required)');
      }
      dropIds = await resolveRunnerIdentityAsync(this.#policy.runner);
      if (!Number.isInteger(dropIds.uid) || dropIds.uid <= 0) {
        throw new Error('notice_script refused: the runner user must not be root');
      }
    }
    if (dropIds) {
      const ids = dropIds;
      // Same lock as actions: an action's reap of the runner UID cannot kill a notice, and a
      // notice's leftover children are reaped before the next action runs.
      await withRunnerUidLock(ids.uid, async () => {
        if (isRunnerUidPoisoned(ids.uid)) {
          throw new Error('notice_script refused: the runner UID is poisoned (an earlier cleanup failed)');
        }
        try {
          await this.#runNoticeStaged(bytes, payload, ids);
        } finally {
          const reap = await reapRunnerUidProcesses({ uid: ids.uid }).catch((err) => ({ ok: false, error: err.message }));
          if (!reap?.ok) {
            poisonRunnerUid(ids.uid);
            this.emitNotice({ type: 'runner-reap-failed', text: `Secrets broker: cleanup after a notice script failed; runner actions are blocked until restart (${reap?.error ?? 'unknown'})` });
          }
        }
      });
      return;
    }
    await this.#spawnNotice(spec.path, payload, null, null);
  }

  async #runNoticeStaged(bytes, payload, dropIds) {
    let launchPath;
    let noticeDir;
    {
      noticeDir = join(this.#stagingRoot, `notice-${randomBytes(12).toString('hex')}`);
      mkdirSync(noticeDir, { mode: 0o750 });
      chownSync(noticeDir, 0, dropIds.gid ?? dropIds.uid);
      chmodSync(noticeDir, 0o750);
      launchPath = join(noticeDir, 'notice');
      const fd = openSync(launchPath, fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW, 0o550);
      try {
        let off = 0;
        while (off < bytes.length) off += writeSync(fd, bytes, off, bytes.length - off);
      } finally {
        closeSync(fd);
      }
      chownSync(launchPath, 0, dropIds.gid ?? dropIds.uid);
      chmodSync(launchPath, 0o550);
    }
    try {
      await this.#spawnNotice(launchPath, payload, dropIds, noticeDir);
    } finally {
      rmSync(noticeDir, { recursive: true, force: true });
    }
  }

  async #spawnNotice(launchPath, payload, dropIds, noticeDir) {
    const launch = wrapCloseInheritedFds(launchPath, []);
    await new Promise(/** @param {(value?: any) => void} resolveRun */ (resolveRun, rejectRun) => {
      const child = spawn(launch.cmd, launch.args, {
        env: { PATH: actionSearchPath() },
        stdio: ['pipe', 'ignore', 'pipe'],
        ...(noticeDir ? { cwd: noticeDir } : {}),
        ...(dropIds ? { uid: dropIds.uid, gid: dropIds.gid ?? dropIds.uid } : {}),
      });
      const errChunks = [];
      let errBytes = 0;
      let timedOut = false;
      let killTimer = null;
      let settled = false;

      const timer = setTimeout(() => {
        timedOut = true;
        try { child.kill('SIGTERM'); } catch { /* ignore */ }
        killTimer = setTimeout(() => {
          try { child.kill('SIGKILL'); } catch { /* ignore */ }
          // A grandchild may keep stderr open, so 'close' may never come. Settle now: the
          // caller then reaps the whole runner UID, which frees the runner lock.
          const hardStop = setTimeout(() => {
            if (settled) return;
            settled = true;
            try { child.stderr?.destroy(); } catch { /* ignore */ }
            rejectRun(new Error('notice_script timed out after 10s'));
          }, 500);
          hardStop.unref?.();
        }, 500);
        killTimer.unref?.();
      }, 10_000);
      timer.unref?.();

      child.stderr?.on('data', (c) => {
        if (errBytes < 1024) {
          errChunks.push(c);
          errBytes += c.length;
        }
      });
      child.stdin?.on('error', () => {});
      child.on('error', (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        rejectRun(err);
      });
      child.on('close', (code, signal) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        if (timedOut) {
          rejectRun(new Error('notice_script timed out after 10s'));
          return;
        }
        if (code !== 0) {
          const detail = Buffer.concat(errChunks).toString('utf8').trim().slice(0, 200);
          rejectRun(new Error(`notice_script exited ${code ?? signal}${detail ? `: ${detail}` : ''}`));
          return;
        }
        try {
          this.#audit?.record({ op: 'notice-script', caller: 'broker', verdict: 'ok', target: payload.type });
        } catch (err) {
          // Do not fail notice delivery audit best-effort if already delivered.
          logMetadataOnly('core', 'notice-script-audit-failed', err);
        }
        resolveRun();
      });
      child.stdin.end(`${JSON.stringify(payload)}\n`, 'utf8');
    });
  }

  #assertConfiguredOwner(ownerId) {
    if (this.#policy.owners.length === 0) {
      return { ok: false, status: 403, error: 'policy.owners is empty; owner routes are disabled' };
    }
    if (typeof ownerId !== 'string' || !ownerId.trim()) {
      return { ok: false, status: 403, error: 'owner identity is required' };
    }
    if (!isListedOwnerId(this.#policy.owners, ownerId)) {
      return { ok: false, status: 403, error: 'sender is not an authorized policy owner' };
    }
    return { ok: true };
  }

  async #authenticateChatCaller(profile, body) {
    // It is kept in the state file, which must stay small enough to load again.
    if (typeof body?.chatKey === 'string' && body.chatKey.length > MAX_CHAT_KEY) {
      return { ok: false, status: 400, reason: `the chat key is longer than ${MAX_CHAT_KEY} characters` };
    }
    const requireAuth = this.#effectiveRequireChatAuth();
    const profPolicy = getProfilePolicy(this.#policy, profile);
    if (!requireAuth) {
      if (profPolicy?.chats?.length) {
        if (!body?.chatKey || !profPolicy.chats.includes(body.chatKey)) {
          return { ok: false, status: 403, reason: `chat "${String(body?.chatKey ?? '')}" is not authorized for profile "${profile}"` };
        }
      }
      return { ok: true };
    }
    if (!this.#policy.transport?.turn_origin_socket) {
      return { ok: false, status: 403, reason: 'turn_origin_socket is required to authenticate chat callers' };
    }
    const res = await verifyChatSession({
      policy: this.#policy,
      profile,
      chatKey: body?.chatKey,
      chatToken: body?.chatToken,
      requireChatBinding: true,
      originAsk: (req) => this.#originAsk(req),
    });
    if (!res.ok) {
      return { ok: false, status: 403, reason: res.reason };
    }
    return { ok: true };
  }

  #configSummaryPayload() {
    const profiles = Object.create(null);
    const ownerTurnProfiles = [];
    for (const [pName, p] of Object.entries(this.#policy.profiles)) {
      const usesOwnerTurnAction = (p.allow_actions ?? []).some((actName) =>
        this.#policy.actions?.[actName]?.approval?.includes('owner-turn'),
      );
      const isOwnerTurn = p.accept_edits_sandboxed === true || usesOwnerTurnAction;
      if (isOwnerTurn) ownerTurnProfiles.push(pName);
      profiles[pName] = {
        acceptEditsSandboxed: Boolean(p.accept_edits_sandboxed),
        chatsCount: Array.isArray(p.chats) ? p.chats.length : 0,
        usesOwnerTurnAction,
        ...(p.approval_chat ? { approvalChat: p.approval_chat } : {}),
      };
    }
    const vaultBackend = this.#policy.vault?.backend ?? null;
    const kdbxGroup = this.#policy.vault?.kdbx_group ?? null;
    const syncKind = this.#policy.vault?.sync?.kind ?? 'none';
    const syncScope = this.#policy.vault?.sync?.scope ?? 'drive.file';
    return {
      ok: true,
      unlockMode: this.#unlockManager.mode,
      hasKdbxGdriveWithoutGroup: vaultBackend === 'kdbx' && syncKind === 'gdrive' && !kdbxGroup,
      hasBroadGdriveScope: syncKind === 'gdrive' && syncScope === 'drive',
      requireChatAuth: this.#effectiveRequireChatAuth(),
      hasTurnOriginSocket: Boolean(this.#policy.transport?.turn_origin_socket),
      hasDaemonSystemdUnit: Boolean(this.#policy.transport?.daemon_systemd_unit),
      hasNoticeScript: Boolean(this.#policy.transport?.notice_script),
      hasDaemonNoticeRelay: Boolean(
        daemonServiceIdForPlatform(this.#policy.transport, this.#platform) || this.#allowInsecureDaemonRoutes,
      ),
      hasNoticeChannel: this.#hasNoticeChannel(),
      hasOwners: this.#policy.owners.length > 0,
      twoFactorProblem: twoFactorConfigProblem(this.#policy, this.#twoFactorMissing()),
      agentGroup: this.#policy.transport?.agent_group ?? 'angelia',
      ownerTurnProfiles,
      profiles,
    };
  }

  #adminStatusPayload() {
    const v = this.#vault.status();
    return {
      ok: true,
      backend: v.backend,
      unlocked: v.unlocked,
      unlockMode: this.#unlockManager.mode,
      ...(this.#autoUnlock ? { autoUnlock: this.#autoUnlock } : {}),
      entryCount: v.entryCount,
      twoFactor: this.#twoFactorStore ? this.#twoFactorStore.summary() : { totpEnrolled: false, passkeyCount: 0, lockedGlobal: false, passkeys: [] },
      actionsCount: Object.keys(this.#policy.actions).length,
      profilesCount: Object.keys(this.#policy.profiles).length,
      pendingNotices: this.#notices.length,
      audit: this.#audit?.getArchiveStatus?.() ?? null,
      sync: this.#syncAdapter ? this.#syncAdapter.status() : { kind: 'none', configured: false },
    };
  }

  #sanitizeSyncError(err) {
    return sanitizeGDriveError(err, {
      fileId: this.#policy.vault?.sync?.file_id,
      credentialsPath: this.#policy.vault?.sync?.credentials_path,
      vaultPath: this.#policy.vault?.path,
    });
  }

  /** @returns {Promise<{ status: number, json: any }>} */
  async #executeVaultSync({ caller, op }) {
    if (!this.#syncAdapter) {
      return {
        status: 400,
        json: { ok: false, error: 'vault sync is not configured (policy.vault.sync.kind is "none")' },
      };
    }
    if (!this.#vault.isUnlocked()) {
      return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR, locked: true } };
    }
    try {
      const res = await this.#syncAdapter.sync();
      this.#unlockManager.touch();
      this.#recordPostMutationAudit({
        op,
        caller,
        target: 'vault',
        verdict: 'ok',
        detail: `action=${res.action} pulled=${Boolean(res.pulled)} pushed=${Boolean(res.pushed)} entries=${res.entryCount ?? '?'}`,
      });
      return {
        status: 200,
        json: {
          ok: true,
          action: res.action,
          pulled: Boolean(res.pulled),
          pushed: Boolean(res.pushed),
          merged: Boolean(res.merged),
          recoveredConflict: Boolean(res.recoveredConflict),
          ...(res.conflictCheckSkipped
            ? { conflictCheckSkipped: true, conflictCheckReason: res.conflictCheckReason ?? null }
            : {}),
          headRevisionId: res.headRevisionId ?? null,
          md5: res.md5 ?? null,
          entryCount: res.entryCount ?? null,
          syncedAt: res.syncedAt ?? null,
        },
      };
    } catch (err) {
      const safeErr = this.#sanitizeSyncError(err);
      const status = err?.status === 423 ? 423 : err?.status === 409 ? 409 : err?.status === 504 ? 504 : 502;
      this.#recordPostMutationAudit(
        {
          op,
          caller,
          target: 'vault',
          verdict: status === 423 ? 'locked' : 'failed',
          detail: safeErr,
        },
        { nonCritical: true },
      );
      return {
        status,
        json: {
          ok: false,
          error: safeErr,
          ...(err?.authExpired ? { authExpired: true } : {}),
          ...(err?.remoteMasterKeyMismatch ? { remoteMasterKeyMismatch: true } : {}),
          ...(err?.remoteKdfOverLimit ? { remoteKdfOverLimit: true } : {}),
        },
      };
    }
  }

  #scheduleAutoSync(op, caller) {
    if (
      this.#shuttingDown ||
      !this.#syncAdapter ||
      !this.#policy.vault?.sync?.auto_sync_on_write ||
      !this.#vault.isUnlocked()
    ) {
      return;
    }
    this.#autoSyncPending = { op, caller };
    if (this.#autoSyncInFlight) {
      return;
    }
    const runLoop = async () => {
      try {
        while (this.#autoSyncPending && this.#syncAdapter && this.#vault.isUnlocked()) {
          const next = this.#autoSyncPending;
          this.#autoSyncPending = null;
          try {
            const res = await this.#syncAdapter.sync();
            this.#recordPostMutationAudit({
              op: 'auto-sync',
              caller: next.caller,
              target: next.op,
              verdict: 'ok',
              detail: `action=${res.action} pushed=${Boolean(res.pushed)} pulled=${Boolean(res.pulled)}`,
            });
          } catch (err) {
            const safeErr = this.#sanitizeSyncError(err);
            this.#recordPostMutationAudit(
              { op: 'auto-sync', caller: next.caller, target: next.op, verdict: 'error', detail: safeErr },
              { nonCritical: true },
            );
            this.emitNotice({
              type: 'sync-error',
              text: `Vault updated locally after ${next.op}, but automatic Google Drive sync failed: ${safeErr}`,
            });
          }
        }
      } finally {
        this.#autoSyncInFlight = null;
      }
    };
    this.#autoSyncInFlight = runLoop();
    void this.#autoSyncInFlight;
  }

  async handleAgentRequest(method, path, body = {}, meta = null) {
    const m = String(method || 'GET').toUpperCase();

    if (m === 'GET' && path === '/status') {
      const syncSt = this.#syncAdapter ? this.#syncAdapter.status() : null;
      return {
        status: 200,
        json: {
          ok: true,
          unlocked: this.#vault.isUnlocked(),
          ...(this.#policy.vault?.read_only ? { readOnly: true } : {}),
          ...(this.#autoUnlock ? { autoUnlock: this.#autoUnlock } : {}),
          ...(syncSt ? { sync: { kind: syncSt.kind, lastSyncedAt: syncSt.lastSyncedAt } } : {}),
        },
      };
    }

    if (m === 'GET' && path === '/config-summary') {
      return { status: 200, json: this.#configSummaryPayload() };
    }

    if (m === 'POST' && (path === '/daemon/origin/poll' || path === '/daemon/origin/answer')) {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('daemon-origin:denied', { op: 'daemon-origin', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      return path === '/daemon/origin/poll' ? this.#handleOriginPoll(body, meta) : this.#handleOriginAnswer(body);
    }

    if (m === 'POST' && path === '/daemon/notices') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('daemon-notices:denied', { op: 'daemon-notices', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      if (Array.isArray(body?.ackIds)) {
        const ackSet = new Set(body.ackIds.filter((id) => typeof id === 'string' && id.length > 0));
        const before = this.#daemonNotices.length;
        this.#linesOut(this.#daemonNotices.filter((n) => ackSet.has(n.id)));
        this.#daemonNotices = this.#daemonNotices.filter((n) => !ackSet.has(n.id));
        const acked = before - this.#daemonNotices.length;
        return { status: 200, json: { ok: true, acked, remaining: this.#daemonNotices.length } };
      }
      if (Array.isArray(body?.movedIds)) {
        for (const id of body.movedIds) this.#askedInPrivate(id);
        return { status: 200, json: { ok: true } };
      }
      if (body?.started === true) this.#askAgainInPrivate();
      this.#pruneIntents();
      const drain = body?.drain !== false;
      const notices = [...this.#daemonNotices];
      if (drain) {
        this.#linesOut(notices);
        this.#daemonNotices = [];
      }
      return { status: 200, json: { ok: true, notices } };
    }

    if (m === 'POST' && path === '/list') {
      const profile = typeof body?.profile === 'string' ? body.profile : '';
      const auth = await this.#authenticateChatCaller(profile, body);
      if (!auth.ok) {
        this.#recordThrottledAudit('agent-list:denied', { op: 'agent-list', caller: 'agent', profile: profile || '(none)', verdict: 'denied', detail: auth.reason });
        return { status: auth.status, json: { ok: false, error: auth.reason } };
      }
      const vaultNames = this.#vault.isUnlocked() ? this.#vault.list().map((e) => e.name) : null;
      const scoped = listForProfile(this.#policy, profile, vaultNames);
      if (scoped.allowed) {
        this.#recordThrottledAudit('agent-list:ok', { op: 'agent-list', caller: 'agent', profile: profile || '(none)', verdict: 'ok' });
      } else {
        this.#recordThrottledAudit('agent-list:denied', { op: 'agent-list', caller: 'agent', profile: profile || '(none)', verdict: 'denied' });
      }
      return {
        status: 200,
        json: {
          ok: true,
          unlocked: this.#vault.isUnlocked(),
          ...scoped,
        },
      };
    }

    if (m === 'POST' && path === '/request') {
      return this.#handleAgentSecretRequest(body);
    }

    if (m === 'POST' && path === '/run') {
      return this.#handleAgentRun(body);
    }

    if (m === 'POST' && path === '/run-result') {
      return this.#handleAgentRunResult(body);
    }

    if (m === 'POST' && path === '/sessions') {
      return this.#handleAgentSessions(body);
    }

    if (m === 'POST' && path === '/match') {
      return this.#handleAgentMatch(body);
    }

    if (m === 'POST' && path === '/owner/policy') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-policy:denied', { op: 'owner-policy', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-policy:denied', { op: 'owner-policy', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      return this.#handleOwnerPolicy(body);
    }

    if (m === 'POST' && path === '/owner/auto-unlock') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      const auth = peerAuth.ok ? this.#assertConfiguredOwner(body?.ownerId) : peerAuth;
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-auto-unlock:denied', { op: 'owner-auto-unlock', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      if (!this.#keychain) return { status: 400, json: { ok: false, error: NO_KEYCHAIN_ERROR } };
      if (body?.op === 'status') return { status: 200, json: { ok: true, ...await this.#autoUnlockState() } };
      // There is no "on" here: that needs the vault password, from the form (/owner/drop/create).
      if (body?.op === 'off') return this.#turnAutoUnlockOff(body.ownerId);
      return { status: 400, json: { ok: false, error: 'op must be status or off' } };
    }

    if (m === 'POST' && path === '/owner/pages') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      const auth = peerAuth.ok ? this.#assertConfiguredOwner(body?.ownerId) : peerAuth;
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-pages:denied', { op: 'owner-pages', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      return this.#handleOwnerPages(body);
    }

    if (m === 'POST' && path === '/owner/action-secrets') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-status:denied', { op: 'owner-status', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-status:denied', { op: 'owner-status', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      const t = this.#now();
      this.#actionSecretsCalls = this.#actionSecretsCalls.filter((ts) => t - ts < 60_000);
      if (this.#actionSecretsCalls.length >= MAX_ACTION_SECRETS_PER_MINUTE) {
        this.#recordThrottledAudit('owner-action-secrets:rate', { op: 'owner-action-secrets', caller: body.ownerId, verdict: 'denied', detail: 'rate limit' });
        return { status: 429, json: { ok: false, error: 'too many status requests; retry in a minute' } };
      }
      this.#actionSecretsCalls.push(t);
      const payload = this.#ownerStatusPayload();
      this.#recordThrottledAudit('owner-action-secrets:ok', {
        op: 'owner-action-secrets',
        caller: body.ownerId,
        verdict: 'ok',
        detail: payload.unlocked ? `missing=${payload.missing.length}` : 'locked',
      });
      return { status: 200, json: { ok: true, ...payload } };
    }

    if (m === 'POST' && path === '/owner/list') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-list:denied', { op: 'owner-list', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-list:denied', { op: 'owner-list', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR, locked: true } };
      }
      let prefix = '';
      if (body?.prefix !== undefined && body?.prefix !== null) {
        if (typeof body.prefix !== 'string' || body.prefix.length > 128) {
          return { status: 400, json: { ok: false, error: 'prefix must be a string up to 128 characters' } };
        }
        prefix = body.prefix;
      }
      let limit = DEFAULT_OWNER_LIST_LIMIT;
      if (body?.limit !== undefined && body?.limit !== null) {
        const parsedLimit = Number(body.limit);
        if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > MAX_OWNER_LIST_LIMIT) {
          return { status: 400, json: { ok: false, error: `limit must be an integer between 1 and ${MAX_OWNER_LIST_LIMIT}` } };
        }
        limit = parsedLimit;
      }
      const allNames = this.#vault.list().map((e) => e.name);
      const matched = prefix ? allNames.filter((n) => n.startsWith(prefix)) : allNames;
      const names = matched.slice(0, limit);
      this.#recordThrottledAudit('owner-list:ok', {
        op: 'owner-list',
        caller: body.ownerId,
        verdict: 'ok',
        detail: `matched=${matched.length} returned=${names.length}`,
      });
      return {
        status: 200,
        json: {
          ok: true,
          total: allNames.length,
          matched: matched.length,
          truncated: matched.length > names.length,
          names,
        },
      };
    }

    if (m === 'POST' && path === '/owner/lock') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-lock:denied', { op: 'owner-lock', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-lock:denied', { op: 'owner-lock', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      if (this.#unlockManager.mode === 'unattended') {
        return {
          status: 409,
          json: {
            ok: false,
            error: 'cannot lock unattended vault over chat; unattended vaults cannot be unlocked without restarting the broker',
          },
        };
      }
      const wasUnlocked = this.#vault.isUnlocked();
      this.#unlockManager.lock();
      if (wasUnlocked) {
        this.#recordPostMutationAudit({ op: 'owner-lock', caller: body.ownerId, target: 'vault', verdict: 'ok' });
      } else {
        this.#recordThrottledAudit('owner-lock:already-locked', {
          op: 'owner-lock',
          caller: body.ownerId,
          target: 'vault',
          verdict: 'already_locked',
        });
      }
      return { status: 200, json: { ok: true, unlocked: false } };
    }

    if (m === 'POST' && path === '/owner/approve') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-approve:denied', { op: 'owner-approve', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-approve:denied', { op: 'owner-approve', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      const decision = body?.decision === 'deny' ? 'deny' : 'approve';
      const res = this.#approvalEngine.decideAskByCode({
        code: body?.code,
        decision,
        ownerId: body.ownerId,
        choice: body?.choice ?? null,
      });
      if (!res.throttled || res.lockoutTriggered) {
        this.#recordPostMutationAudit(
          {
            op: 'owner-approve',
            caller: body.ownerId,
            target: res.approval?.target,
            approval: decision,
            verdict: res.ok ? res.status : 'rejected',
            ...(res.ok && res.approval?.choice ? { detail: `choice=${res.approval.choice}` } : {}),
            ...(res.ok ? {} : { detail: res.reason }),
          },
          { nonCritical: !res.ok && !res.lockoutTriggered },
        );
      }
      if (!res.ok) {
        return { status: res.status, json: { ok: false, error: res.reason } };
      }
      const denied = decision === 'deny' ? this.#actionIntents.get(res.approval?.id) : null;
      if (denied) this.#finishIntent(denied, { status: 403, json: { ok: false, error: 'the owner denied this request', status: 'denied' } });
      return { status: 200, json: { ok: true, status: res.status, approval: res.approval } };
    }

    if (m === 'POST' && path === '/owner/delete') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-delete:denied', { op: 'owner-delete', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-delete:denied', { op: 'owner-delete', caller: 'agent', verdict: 'denied', detail: auth.error });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      const roDel = this.#readOnlyRefusal('owner-delete', body?.ownerId);
      if (roDel) return roDel;
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR, locked: true } };
      }
      if (!this.#twoFactorStore?.hasEnrolledFactors()) {
        return {
          status: 403,
          json: {
            ok: false,
            error: 'secret deletion over chat requires enrolled 2FA; use angelia-secrets-admin delete',
          },
        };
      }
      const no2fa = body?.approvalId ? null : await this.#twoFactorProblem();
      if (no2fa) {
        return { status: 403, json: { ok: false, error: `secret deletion over chat needs 2FA, and that does not work here: ${no2fa}` } };
      }
      let targetName;
      try {
        targetName = assertValidSecretName(body?.name, 'secret name');
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }

      if (!body?.approvalId) {
        let pending;
        try {
          pending = this.#approvalEngine.createPending({
            kind: 'delete',
            target: targetName,
            profile: '__owner_delete__',
            chatKey: body.ownerId,
            args: [],
            scriptHash: '',
            required: ['ask-2fa'],
          });
        } catch (err) {
          return { status: err?.status ?? 429, json: { ok: false, error: err.message } };
        }
        if (!pending.reused) {
          const notice = this.#approvalEngine.noticeFor(pending.id, {
            base2faUrl: this.#auth2faServer?.baseUrl ?? this.#policy.transport?.tailnet_origin,
          });
          this.emitNotice({ type: 'delete-approval', ...notice, approvalId: pending.id });
        }
        const deletePendingAudit = {
          op: 'owner-delete',
          caller: body.ownerId,
          target: targetName,
          approval: 'ask-2fa',
          verdict: pending.reused ? 'approval_reused' : 'approval_required',
          ...(pending.reused ? {} : { request: `approvalId=${pending.id}` }),
        };
        if (pending.reused) {
          this.#recordThrottledAudit('owner-delete:reused', deletePendingAudit);
        } else {
          this.#recordPostMutationAudit(deletePendingAudit);
        }
        return {
          status: 202,
          json: {
            ok: false,
            status: 'approval_required',
            approvalId: pending.id,
            hasNoticeChannel: this.#hasNoticeChannel(),
          },
        };
      }

      try {
        this.#approvalEngine.consumeApproval(body.approvalId, {
          kind: 'delete',
          action: null,
          target: targetName,
          profile: '__owner_delete__',
          chatKey: body.ownerId,
          argHash: hashActionArgs([]),
          scriptHash: '',
          requiredGates: ['ask-2fa'],
        });
      } catch (err) {
        this.#recordThrottledAudit('owner-delete:denied', {
          op: 'owner-delete',
          caller: body.ownerId,
          target: targetName,
          approval: 'ask-2fa',
          verdict: 'denied',
          detail: err.message,
        });
        return { status: 403, json: { ok: false, error: err.message } };
      }

      try {
        this.#audit?.record({
          op: 'owner-delete-start',
          caller: body.ownerId,
          target: targetName,
          approval: 'ask-2fa',
          verdict: 'starting',
        });
      } catch {
        return { status: 503, json: { ok: false, error: 'audit log write failed; refusing to delete secret' } };
      }

      const deleted = await this.#vault.delete(targetName);
      try {
        this.#audit?.record({
          op: 'owner-delete',
          caller: body.ownerId,
          target: targetName,
          verdict: deleted ? 'ok' : 'not_found',
        });
      } catch (err) {
        // Pre-delete intent row was already recorded.
        logMetadataOnly('core', 'owner-delete-audit-failed', err);
      }
      if (deleted) {
        this.#scheduleAutoSync('owner-delete', body.ownerId);
      }
      return { status: 200, json: { ok: true, deleted, name: targetName } };
    }

    if (m === 'POST' && path === '/owner/sync') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-sync:denied', {
          op: 'owner-sync',
          caller: 'agent',
          verdict: 'denied',
          detail: peerAuth.error,
        });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-sync:denied', {
          op: 'owner-sync',
          caller: 'agent',
          verdict: 'denied',
          detail: auth.error,
        });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      const t = this.#now();
      this.#ownerSyncTimestamps = this.#ownerSyncTimestamps.filter((ts) => t - ts < OWNER_SYNC_RATE_WINDOW_MS);
      if (this.#ownerSyncTimestamps.length >= MAX_OWNER_SYNCS_PER_WINDOW) {
        this.#recordThrottledAudit('owner-sync:rate_limited', {
          op: 'owner-sync',
          caller: body.ownerId,
          verdict: 'rate_limited',
        });
        return {
          status: 429,
          json: { ok: false, error: 'too many owner sync requests recently; try again shortly' },
        };
      }
      if (!this.#syncAdapter) {
        return {
          status: 400,
          json: { ok: false, error: 'vault sync is not configured (policy.vault.sync.kind is "none")' },
        };
      }
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR, locked: true } };
      }
      if (this.#shuttingDown) {
        return { status: 503, json: { ok: false, error: 'broker is shutting down' } };
      }
      this.#ownerSyncTimestamps.push(t);
      if (this.#ownerSyncInFlight) {
        return {
          status: 202,
          json: { ok: true, accepted: true, status: 'syncing', alreadyInFlight: true },
        };
      }
      const callerId = body.ownerId;
      this.#ownerSyncInFlight = (async () => {
        try {
          const res = await this.#executeVaultSync({ caller: callerId, op: 'owner-sync' });
          if (res.status === 200 && res.json?.ok) {
            const degradedWarn = res.json.conflictCheckSkipped
              ? ` Warning: lost-update check degraded (${res.json.conflictCheckReason || 'unknown'}); inspect Drive revisions.`
              : '';
            this.emitNotice({
              type: 'owner-sync',
              text: `Vault sync ok (action=${res.json.action}, pulled=${Boolean(res.json.pulled)}, pushed=${Boolean(res.json.pushed)}, entries=${res.json.entryCount ?? '?'}).${degradedWarn}`,
            });
          } else {
            this.emitNotice({
              type: 'sync-error',
              text: `Vault sync failed: ${res.json?.error || res.status}`,
            });
          }
          return res;
        } finally {
          this.#ownerSyncInFlight = null;
        }
      })();
      void this.#ownerSyncInFlight;
      return {
        status: 202,
        json: { ok: true, accepted: true, status: 'syncing' },
      };
    }

    if (m === 'POST' && path === '/owner/drop/create') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-drop-create:denied', {
          op: 'owner-drop-create',
          caller: 'agent',
          verdict: 'denied',
          detail: peerAuth.error,
        });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-drop-create:denied', {
          op: 'owner-drop-create',
          caller: 'agent',
          verdict: 'denied',
          detail: auth.error,
        });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      return this.#handleDropCreate({
        caller: 'daemon-owner',
        callerId: body.ownerId,
        kind: body?.kind,
        target: body?.target,
        transport: body?.transport,
        ttlSeconds: body?.ttlSeconds,
        consumer: body?.consumer,
        form: body?.form ?? null,
        approvalId: typeof body?.approvalId === 'string' && body.approvalId ? body.approvalId : null,
      });
    }

    if (m === 'POST' && path === '/owner/drop/cancel-leaked') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-drop-cancel-leaked:denied', { op: 'owner-drop-cancel-leaked', caller: 'agent', verdict: 'denied', detail: peerAuth.error });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      // Cancelling is fail-safe, so the daemon-peer proof is enough (after a restart the daemon may not
      // know which owner made the drop). An ownerId, when given, must still be a configured owner.
      if (body?.ownerId !== undefined && body?.ownerId !== null) {
        const auth = this.#assertConfiguredOwner(body.ownerId);
        if (!auth.ok) {
          this.#recordThrottledAudit('owner-drop-cancel-leaked:denied', { op: 'owner-drop-cancel-leaked', caller: 'agent', verdict: 'denied', detail: auth.error });
          return { status: auth.status, json: { ok: false, error: auth.error } };
        }
      }
      return this.#handleDropCancelLeaked(body);
    }

    if (m === 'POST' && path === '/owner/drop/cancel') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('owner-drop-cancel:denied', {
          op: 'owner-drop-cancel',
          caller: 'agent',
          verdict: 'denied',
          detail: peerAuth.error,
        });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      const auth = this.#assertConfiguredOwner(body?.ownerId);
      if (!auth.ok) {
        this.#recordThrottledAudit('owner-drop-cancel:denied', {
          op: 'owner-drop-cancel',
          caller: 'agent',
          verdict: 'denied',
          detail: auth.error,
        });
        return { status: auth.status, json: { ok: false, error: auth.error } };
      }
      return this.#handleDropCancel({
        callerId: body.ownerId,
        callerKind: 'daemon-owner',
        id: body?.id,
        all: body?.all === true,
      });
    }

    if (m === 'POST' && path === '/daemon/drop-claim') {
      const peerAuth = await this.#verifyDaemonPeer(meta);
      if (!peerAuth.ok) {
        this.#recordThrottledAudit('daemon-drop-claim:denied', {
          op: 'daemon-drop-claim',
          caller: 'agent',
          verdict: 'denied',
          detail: peerAuth.error,
        });
        return { status: peerAuth.status, json: { ok: false, error: peerAuth.error } };
      }
      return this.#handleDaemonDropClaim(body);
    }

    return { status: 404, json: { ok: false, error: 'unknown agent route' } };
  }

  #parseDropTtlSeconds(raw) {
    if (raw === undefined || raw === null) {
      return this.#policy.transport?.drop_ttl_seconds ?? DEFAULT_DROP_TTL_SECONDS;
    }
    let val = NaN;
    if (typeof raw === 'number' && Number.isInteger(raw)) {
      val = raw;
    } else if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
      val = Number.parseInt(raw.trim(), 10);
    }
    if (!Number.isInteger(val) || val < MIN_DROP_TTL_SECONDS || val > MAX_DROP_TTL_SECONDS) {
      throw new Error(`drop ttlSeconds must be an integer between ${MIN_DROP_TTL_SECONDS} and ${MAX_DROP_TTL_SECONDS}`);
    }
    return val;
  }

  #resolveOnceConsumer(consumer, caller) {
    if (!consumer || typeof consumer !== 'object' || Array.isArray(consumer)) {
      return { ok: false, status: 400, error: 'once drop requires consumer specification' };
    }
    const consumerKind = typeof consumer.kind === 'string' ? consumer.kind : '';
    if (consumerKind === 'action') {
      const actionName = typeof consumer.action === 'string' ? consumer.action : '';
      if (!actionName || !Object.hasOwn(this.#policy.actions, actionName)) {
        return { ok: false, status: 404, error: `unknown action: ${actionName || '(empty)'}` };
      }
      const actionSpec = this.#policy.actions[actionName];
      if (actionSpec.entry_arg !== null && actionSpec.entry_arg !== undefined) {
        return { ok: false, status: 400, error: `action "${actionName}" takes a vault entry argument and cannot consume a one-time drop` };
      }
      let secretName = typeof consumer.secretName === 'string' && consumer.secretName ? consumer.secretName : '';
      if (secretName) {
        try {
          secretName = assertValidSecretRef(secretName, 'consumer.secretName');
        } catch (err) {
          return { ok: false, status: 400, error: err.message };
        }
        if (!actionSpec.secrets.includes(secretName)) {
          return {
            ok: false,
            status: 400,
            error: `secret "${secretName}" is not declared in action "${actionName}" secrets`,
          };
        }
      } else if (actionSpec.secrets.length === 1) {
        secretName = actionSpec.secrets[0];
      } else {
        return {
          ok: false,
          status: 400,
          error: `action "${actionName}" declares ${actionSpec.secrets.length} secrets; specify consumer.secretName explicitly`,
        };
      }

      let cleanArgs;
      try {
        cleanArgs = validateActionArgs(consumer.args ?? [], actionSpec.allow_args);
      } catch (err) {
        return { ok: false, status: 400, error: err.message };
      }

      const otherSecrets = actionSpec.secrets.filter((s) => s !== secretName);
      if (otherSecrets.length > 0) {
        if (!this.#vault.isUnlocked()) {
          return {
            ok: false,
            status: 423,
            error: `${VAULT_LOCKED_ERROR} (action "${actionName}" also requires stored secret "${otherSecrets[0]}")`,
          };
        }
        for (const extra of otherSecrets) {
          if (!this.#hasSecretRef(extra)) {
            return { ok: false, status: 404, error: `required secret "${extra}" is not in vault` };
          }
        }
      }

      return {
        ok: true,
        target: `action:${actionName}`,
        actionSpec,
        consumer: {
          kind: 'action',
          action: actionName,
          secretName,
          args: cleanArgs,
        },
      };
    }

    if (consumerKind === 'claude-login' || consumerKind === 'gh-login') {
      if (caller !== 'daemon-owner') {
        return {
          ok: false,
          status: 403,
          error: `${consumerKind} drop must be initiated via daemon owner DM (/secret once ${consumerKind})`,
        };
      }
      if (consumerKind === 'claude-login') {
        if (typeof consumer.target !== 'string' || !consumer.target.trim()) {
          return { ok: false, status: 400, error: 'claude-login requires a tmux target' };
        }
        return {
          ok: true,
          target: 'claude-login',
          consumer: { kind: 'claude-login', target: consumer.target },
        };
      }
      const hostname = consumer.hostname === undefined
        ? 'github.com'
        : (typeof consumer.hostname === 'string' ? consumer.hostname : '');
      if (!hostname) {
        return { ok: false, status: 400, error: 'invalid gh-login hostname' };
      }
      return {
        ok: true,
        target: `gh-login:${hostname.trim().toLowerCase()}`,
        consumer: { kind: 'gh-login', hostname },
      };
    }

    return { ok: false, status: 400, error: `unsupported once drop consumer: ${consumerKind || '(missing)'}` };
  }

  #isUnlockAuthError(err) {
    if (!err) return false;
    if (err.invalidPassphrase === true) return true;
    if (typeof err.code === 'string' && /^E(?:NOENT|ACCES|PERM|IO|ISDIR|NOTDIR|LOOP|MFILE|NFILE|NOSPC|ROFS|BUSY|AGAIN)$/.test(err.code)) {
      return false;
    }
    if (err.name === 'SyntaxError') return false;
    if (err.code === 'ERR_OSSL_EVP_BAD_DECRYPT') return true;
    return /unable to authenticate data|bad decrypt|invalid passphrase|wrong passphrase|incorrect passphrase|authentication failed|passphrase is required/i.test(
      String(err.message || ''),
    );
  }

  #authorizeOwnerDrop({
    approvalId,
    kind,
    action = null,
    target,
    profile,
    ownerId,
    args = [],
    scriptHash = '',
    requiredGates,
    noticeType,
    auditPrefix,
    preConsumeCheck = null,
  }) {
    if (requiredGates.includes('ask-2fa') && !this.#twoFactorStore?.hasEnrolledFactors()) {
      return {
        ok: false,
        response: {
          status: 403,
          json: {
            ok: false,
            error: 'operation over chat requires enrolled 2FA; enroll 2FA or use angelia-secrets-admin',
          },
        },
      };
    }

    if (!approvalId) {
      let pending;
      try {
        pending = this.#approvalEngine.createPending({
          kind,
          action,
          target,
          profile,
          chatKey: ownerId,
          args,
          // How the form for the secret travels ("via=") goes to the audit log.
          view: { type: 'run', args: kind === 'once-drop' ? args.map((a, i) => ({ n: i, text: a })).slice(1) : [] },
          scriptHash,
          required: requiredGates,
        });
      } catch (err) {
        return { ok: false, response: { status: err?.status ?? 429, json: { ok: false, error: err.message } } };
      }

      if (requiredGates.includes('owner-turn') && !pending.satisfied.includes('owner-turn')) {
        this.#approvalEngine.satisfyOwnerTurn(pending.id);
      }

      if (!pending.reused) {
        const notice = this.#approvalEngine.noticeFor(pending.id, {
          base2faUrl: this.#auth2faServer?.baseUrl ?? this.#policy.transport?.tailnet_origin,
        });
        this.emitNotice({ type: noticeType, ...notice, approvalId: pending.id });
      }
      const updated = this.#approvalEngine.getPending(pending.id);
      const pendingAudit = {
        op: auditPrefix,
        caller: ownerId,
        target,
        approval: requiredGates.join('+'),
        verdict: pending.reused ? 'approval_reused' : 'approval_required',
        ...(pending.reused ? {} : { request: `approvalId=${pending.id} args: ${argsAuditText(args)}` }),
      };
      if (pending.reused) {
        this.#recordThrottledAudit(`${auditPrefix}:reused`, pendingAudit);
      } else {
        this.#recordPostMutationAudit(pendingAudit);
      }
      return {
        ok: false,
        response: {
          status: 202,
          json: {
            ok: false,
            status: 'approval_required',
            approvalId: pending.id,
            required: updated.required,
            satisfied: updated.satisfied,
            hasNoticeChannel: this.#hasNoticeChannel(),
          },
        },
      };
    }

    const existing = this.#approvalEngine.getPending(approvalId);
    if (!existing) {
      return { ok: false, response: { status: 403, json: { ok: false, error: `unknown approval id: ${approvalId}` } } };
    }
    if (requiredGates.includes('owner-turn') && !existing.satisfied.includes('owner-turn')) {
      try {
        this.#approvalEngine.satisfyOwnerTurn(approvalId);
      } catch (err) {
        return { ok: false, response: { status: 403, json: { ok: false, error: err.message } } };
      }
    }
    if (typeof preConsumeCheck === 'function') {
      const preErr = preConsumeCheck();
      if (preErr) {
        return { ok: false, response: preErr };
      }
    }

    try {
      this.#approvalEngine.consumeApproval(approvalId, {
        kind,
        action,
        target,
        profile,
        chatKey: ownerId,
        argHash: hashActionArgs(args),
        scriptHash,
        requiredGates,
      });
    } catch (err) {
      this.#recordThrottledAudit(`${auditPrefix}:denied`, {
        op: auditPrefix,
        caller: ownerId,
        target,
        approval: requiredGates.join('+'),
        verdict: 'denied',
        detail: err.message,
      });
      return { ok: false, response: { status: 403, json: { ok: false, error: err.message } } };
    }

    return { ok: true };
  }

  /** Names only: which pinned actions need a secret that is not in the vault. Never values. */
  #ownerStatusPayload() {
    const unlocked = this.#vault.isUnlocked();
    const actions = this.#policy.actions ?? {};
    const actionNames = Object.keys(actions).sort();
    if (!unlocked) {
      return { unlocked: false, missing: null };
    }
    const missing = [];
    for (const actionName of actionNames) {
      for (const ref of actions[actionName]?.secrets ?? []) {
        if (parseEntryRef(ref)) continue;
        let present = false;
        try {
          present = this.#hasSecretRef(ref);
        } catch {
          present = false;
        }
        if (!present) missing.push({ action: actionName, secret: ref });
      }
    }
    return { unlocked: true, actionCount: actionNames.length, missing };
  }

  #readOnlyRefusal(op, caller) {
    if (!this.#policy.vault?.read_only) return null;
    this.#recordThrottledAudit(`${op}:read-only`, { op, caller: caller || 'unknown', verdict: 'denied', detail: 'vault is read-only' });
    return {
      status: 403,
      json: { ok: false, readOnly: true, error: 'vault is read-only (policy vault.read_only: true); change it in the vault app itself' },
    };
  }

  /**
   * Entry-parametric action: read every `$ENTRY` ref of the named entry. Returns
   * { ok, map } (ref -> Buffer; a missing optional field gives an empty Buffer) or
   * { ok: false, status, error } without any value. Caller must zero the buffers.
   */
  #readEntryRefs(actionSpec, { title = null, uuid = null, aliases = [], pageUrl = '' } = {}) {
    const map = new Map();
    const fail = (status, error) => {
      for (const b of map.values()) zeroBuffer(b);
      map.clear();
      return { ok: false, status, error };
    };
    const byUuid = typeof uuid === 'string' && uuid.length > 0;
    if (typeof this.#vault[byUuid ? 'getEntryFieldBuffersByUuid' : 'getEntryFieldBuffersByTitle'] !== 'function') {
      return fail(400, 'vault backend does not support entry-parametric actions');
    }
    const refs = actionSpec.secrets.map((ref) => parseEntryRef(ref)).filter(Boolean);
    let bufs;
    try {
      const want = refs.map((er) => ({ fieldName: er.fieldName, optional: er.optional }));
      bufs = byUuid ? this.#vault.getEntryFieldBuffersByUuid(uuid, want) : this.#vault.getEntryFieldBuffersByTitle(title, want);
    } catch (err) {
      // One answer for the agent (no oracle over titles or fields); the audit row says why.
      const why = err?.code === 'ENTRY_NOT_FOUND' ? 'not found'
        : err?.code === 'ENTRY_AMBIGUOUS' ? 'title shared by several entries'
          : err?.code === 'ENTRY_FIELD_MISSING' ? 'required field missing'
            : 'read failed';
      const r = fail(404, ENTRY_UNUSABLE_ERROR);
      r.reason = why;
      return r;
    }
    refs.forEach((er, i) => {
      if (er.fieldName === ENTRY_ALIASES_FIELD || er.fieldName === ENTRY_PAGE_FIELD) {
        // Always from the policy or the tab, never from a vault field with this name.
        if (bufs[i]) zeroBuffer(bufs[i]);
        map.set(er.ref, Buffer.from(er.fieldName === ENTRY_PAGE_FIELD ? pageUrl : aliases.join(','), 'utf8'));
      } else {
        map.set(er.ref, bufs[i] ?? Buffer.alloc(0));
      }
    });
    // Nothing usable: every $ENTRY ref other than URL is optional and empty (a TOTP action on
    // an entry without TOTP). Refuse before the owner is asked.
    const useful = [...map.entries()].filter(([ref]) => !ENTRY_ROUTING_FIELDS.has(parseEntryRef(ref).fieldName));
    if (useful.length > 0 && useful.every(([ref, b]) => parseEntryRef(ref).optional && b.length === 0)) {
      const r = fail(404, ENTRY_UNUSABLE_ERROR);
      r.reason = 'no usable field';
      return r;
    }
    return { ok: true, map };
  }

  /** Alias domains of an entry title, for an action whose script gets them (`$ENTRY#AngeliaAliases?`). */
  #hostAliases(actionSpec, title) {
    const map = this.#policy.host_aliases;
    const key = String(title ?? '').normalize('NFC');
    if (!map || !Object.hasOwn(map, key)) return [];
    return actionSpec.secrets.some((r) => parseEntryRef(r)?.fieldName === ENTRY_ALIASES_FIELD) ? map[key] : [];
  }

  #hostFit(actionSpec, c, host) {
    return hostFit(c, this.#hostAliases(actionSpec, c.title), host);
  }

  #entryMissKey(profile) {
    return String(profile).slice(0, 64);
  }

  #entryMissLimited(profile) {
    const t = this.#now();
    const key = this.#entryMissKey(profile);
    const list = (this.#entryMisses.get(key) ?? []).filter((ts) => t - ts < ENTRY_MISS_WINDOW_MS);
    if (list.length) this.#entryMisses.set(key, list);
    else this.#entryMisses.delete(key);
    return list.length >= ENTRY_MISS_LIMIT;
  }

  #recordEntryMiss(profile, actionName, reason) {
    // Direct audit (not the shared throttled pool), written before any bookkeeping limit.
    try {
      this.#audit?.record({
        op: 'action-run', caller: 'agent', profile, target: actionName, verdict: 'denied', detail: `vault entry refused: ${reason}`,
      });
    } catch (err) {
      // Audit failure must not turn a refusal into a run.
      logMetadataOnly('core', 'action-run-audit-failed', err);
    }
    const t = this.#now();
    const key = this.#entryMissKey(profile);
    if (!this.#entryMisses.has(key) && this.#entryMisses.size >= MAX_RATE_HISTORY_KEYS) return;
    const list = (this.#entryMisses.get(key) ?? []).filter((ts) => t - ts < ENTRY_MISS_WINDOW_MS);
    list.push(t);
    this.#entryMisses.set(key, list);
    if (list.length === ENTRY_MISS_LIMIT) {
      this.emitNotice({
        type: 'entry-miss-limit',
        text: `Profile "${profile}" asked action "${actionName}" for ${ENTRY_MISS_LIMIT} vault entries that do not fit in 10 minutes; further entry lookups are refused for 10 minutes.`,
      });
    }
  }

  #hasSecretRef(secretRef) {
    const { entryName, fieldName } = parseSecretRef(secretRef);
    if (!this.#vault.has(entryName)) return false;
    if (fieldName !== null && typeof this.#vault.getEntryInfo === 'function') {
      try {
        const info = this.#vault.getEntryInfo(entryName);
        return Array.isArray(info?.allFieldNames) ? info.allFieldNames.includes(fieldName) : true;
      } catch {
        return false;
      }
    }
    return true;
  }

  #checkUnlockLockout() {
    const t = this.#now();
    this.#unlockFailureTimestamps = this.#unlockFailureTimestamps.filter((ts) => t - ts < UNLOCK_LOCKOUT_WINDOW_MS);
    this.#bootstrapUnlockFailureTimestamps = this.#bootstrapUnlockFailureTimestamps.filter(
      (ts) => t - ts < UNLOCK_LOCKOUT_WINDOW_MS,
    );
    if (this.#unlockLockedUntil > t) {
      return {
        locked: true,
        bootstrap: false,
        retryAfterSeconds: Math.max(1, Math.ceil((this.#unlockLockedUntil - t) / 1000)),
      };
    }
    if (this.#unlockLockedUntil !== 0 && this.#unlockLockedUntil <= t) {
      this.#unlockLockedUntil = 0;
      this.#unlockFailureTimestamps = [];
    }
    if (this.#vault.hasBootstrapPending?.()) {
      if (this.#bootstrapUnlockLockedUntil > t) {
        return {
          locked: true,
          bootstrap: true,
          retryAfterSeconds: Math.max(1, Math.ceil((this.#bootstrapUnlockLockedUntil - t) / 1000)),
        };
      }
      if (this.#bootstrapUnlockLockedUntil !== 0 && this.#bootstrapUnlockLockedUntil <= t) {
        this.#bootstrapUnlockLockedUntil = 0;
        this.#bootstrapUnlockFailureTimestamps = [];
      }
    }
    return { locked: false, bootstrap: false, retryAfterSeconds: 0 };
  }

  #resetUnlockLockout() {
    this.#unlockFailureTimestamps = [];
    this.#unlockLockedUntil = 0;
    this.#bootstrapUnlockFailureTimestamps = [];
    this.#bootstrapUnlockLockedUntil = 0;
    this.#unlockDropCreateTimestamps = [];
  }

  #prunePending2faDrops() {
    for (const id of this.#pending2faDrops.keys()) {
      const pending = this.#approvalEngine.getPending(id);
      if (
        !pending ||
        pending.status === 'expired' ||
        pending.status === 'denied' ||
        pending.status === 'consumed' ||
        pending.status === 'locked'
      ) {
        this.#pending2faDrops.delete(id);
      }
    }
  }

  async #handle2faApproved(approval) {
    if (!approval?.id) return null;
    this.#prunePending2faDrops();
    const spec = this.#pending2faDrops.get(approval.id);
    if (!spec) return null;

    if (spec.kind === 'set') {
      if (!this.#vault.isUnlocked()) {
        const err = new Error(VAULT_LOCKED_ERROR);
        err.status = 423;
        throw err;
      }
    } else if (spec.kind === 'once' && spec.consumer?.kind === 'action') {
      const actionName = spec.consumer.action;
      const actionSpec = this.#policy.actions?.[actionName];
      if (!actionSpec) {
        const err = new Error(`action "${actionName}" is no longer configured`);
        err.status = 404;
        throw err;
      }
      if (spec.transport === 'cloudflared' && actionSpec.approval.includes('ask-2fa')) {
        const err = new Error(`policy denies ask-2fa action "${actionName}" over cloudflared`);
        err.status = 403;
        throw err;
      }
      if (actionSpec.sha256 !== spec.approvedScriptHash) {
        const err = new Error(`action "${actionName}" script hash changed since request`);
        err.status = 403;
        throw err;
      }
      if (actionSpec.entry_arg !== null && actionSpec.entry_arg !== undefined) {
        const err = new Error(`action "${actionName}" takes a vault entry argument and cannot consume a one-time drop`);
        err.status = 403;
        throw err;
      }
      try {
        validateActionArgs(spec.consumer.args ?? [], actionSpec.allow_args);
      } catch (argErr) {
        const err = new Error(argErr.message);
        err.status = 403;
        throw err;
      }
      const otherSecrets = actionSpec.secrets.filter((s) => s !== spec.consumer.secretName);
      if (otherSecrets.length > 0) {
        if (!this.#vault.isUnlocked()) {
          const err = new Error(VAULT_LOCKED_ERROR);
          err.status = 423;
          throw err;
        }
        for (const s of otherSecrets) {
          if (!this.#hasSecretRef(s)) {
            const err = new Error(`required secret "${s}" is not in vault`);
            err.status = 404;
            throw err;
          }
        }
      }
      const runProfileKey = `__drop__:${spec.callerId}`;
      const capErr = this.#checkRunCapacity(runProfileKey);
      if (capErr) {
        const err = new Error(capErr.json?.error || 'too many concurrent action runs');
        err.status = capErr.status;
        throw err;
      }
      const rateErr = this.#checkRunRateLimit(runProfileKey, { record: false });
      if (rateErr) {
        const err = new Error(rateErr.json?.error || 'action run rate limit exceeded');
        err.status = rateErr.status;
        throw err;
      }
    }

    try {
      this.#approvalEngine.consumeApproval(approval.id, {
        kind: spec.approvalKind,
        action: spec.approvalAction,
        target: spec.approvalTarget,
        profile: spec.approvalProfile,
        chatKey: spec.callerId,
        argHash: hashActionArgs(spec.approvalArgs),
        scriptHash: spec.approvedScriptHash,
        requiredGates: spec.requiredGates,
      });
    } catch (consumeErr) {
      const err = new Error(consumeErr.message);
      err.status = 403;
      throw err;
    } finally {
      this.#pending2faDrops.delete(approval.id);
    }

    const dropRecord = this.#dropStore.createDrop({
      kind: spec.kind,
      target: spec.target,
      transport: spec.transport,
      ttlSeconds: spec.ttlSeconds,
      consumer: spec.consumer,
      ownerId: spec.callerId,
      forbidCloudflared: true,
      callerKind: 'daemon-owner',
      approved2fa: true,
      approvedAsk: spec.requiredGates.includes('ask'),
      approvedOwnerTurn: true,
      approvedScriptHash: spec.approvedScriptHash,
      overwriteApproved: spec.kind === 'set',
      setApprovalMode: spec.setApprovalMode ?? null,
      form: spec.form ?? null,
    });

    let transportInfo;
    try {
      transportInfo = await this.#dropServer.openDropTransport(dropRecord, spec.transport);
    } catch (openErr) {
      this.#dropStore.cancel(dropRecord.id);
      const err = new Error(openErr?.message || 'failed to start drop transport');
      err.status = openErr?.status ?? 502;
      throw err;
    }

    this.#recordPostMutationAudit(
      {
        op: 'drop-create',
        caller: spec.callerId,
        target: dropRecord.target,
        verdict: 'created',
        detail: `id=${dropRecord.id} kind=${dropRecord.kind}${spec.form ? ` form=${spec.form}` : ''} transport=${dropRecord.transport} delivery=2fa-page`,
      },
      { nonCritical: true },
    );

    return {
      dropUrl: transportInfo.url,
      dropId: dropRecord.id,
      dropExpiresAt: dropRecord.expiresAt,
    };
  }

  async #handleDropCreate({ caller, callerId, kind, target, transport, ttlSeconds, consumer, form = null, approvalId = null }) {
    if (!isValidDropKind(kind)) {
      return { status: 400, json: { ok: false, error: 'drop kind must be "set", "unlock", or "once"' } };
    }
    if (!isValidDropForm(form) || (form && kind !== 'set')) {
      return { status: 400, json: { ok: false, error: 'drop form must be "login" and is only allowed on set drops' } };
    }
    const dropForm = form || null;
    if (kind === 'set') {
      const roDrop = this.#readOnlyRefusal('drop-create', callerId);
      if (roDrop) return roDrop;
    }
    if (dropForm === 'login' && this.#policy.vault?.backend !== 'kdbx') {
      return {
        status: 400,
        json: {
          ok: false,
          error: 'login drops need the kdbx vault backend; local-aes stores only Password and Notes (use /secret set <name> for the password alone)',
        },
      };
    }
    const formArgs = dropForm ? [`form=${dropForm}`] : [];
    const effectiveTransport = transport === undefined || transport === null
      ? (this.#policy.transport?.drop_default ?? 'tailscale')
      : transport;
    if (!isValidDropTransport(effectiveTransport)) {
      return { status: 400, json: { ok: false, error: 'drop transport must be "localhost", "tailscale", or "cloudflared"' } };
    }

    if (isVaultPasswordKind(kind) && effectiveTransport === 'cloudflared') {
      this.#recordThrottledAudit('drop-create:h8-denied', {
        op: 'drop-create',
        caller: callerId,
        target: 'vault',
        verdict: 'denied',
        detail: 'unlock forbidden over cloudflared (H8)',
      });
      return {
        status: 403,
        json: {
          ok: false,
          error: 'vault unlock is forbidden over cloudflared (H8); use via:tailscale, via:localhost, or terminal angelia-secrets-admin unlock',
        },
      };
    }

    if (dropForm === 'login' && effectiveTransport === 'cloudflared') {
      this.#recordThrottledAudit('drop-create:login-cloudflared-denied', {
        op: 'drop-create',
        caller: callerId,
        target: 'login-form',
        verdict: 'denied',
        detail: 'login form forbidden over cloudflared',
      });
      return { status: 403, json: { ok: false, error: LOGIN_OVER_CLOUDFLARED } };
    }

    let ttl;
    try {
      ttl = this.#parseDropTtlSeconds(ttlSeconds);
    } catch (err) {
      return { status: 400, json: { ok: false, error: err.message } };
    }

    let resolvedTarget;
    let resolvedConsumer = null;
    let forbidCloudflared = false;
    let approved2fa = false;
    let approvedAsk = false;
    let approvedOwnerTurn = true;
    let approvedScriptHash = '';
    let overwriteApproved = caller === 'admin';

    if (kind === 'set') {
      try {
        resolvedTarget = assertValidSecretName(target, 'secret name');
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR, locked: true } };
      }
      const secretExists = this.#vault.has(resolvedTarget);
      const require2faForSet = secretExists || this.#policy.vault?.require_2fa_for_new_set === true;
      if (caller === 'daemon-owner' && require2faForSet) {
        forbidCloudflared = true;
        if (effectiveTransport === 'cloudflared') {
          this.#recordThrottledAudit('drop-create:h8-denied', {
            op: 'drop-create',
            caller: callerId,
            target: resolvedTarget,
            verdict: 'denied',
            detail: secretExists
              ? 'set overwrite requiring ask-2fa is forbidden over cloudflared (H8)'
              : 'new secret set requiring ask-2fa is forbidden over cloudflared (H8)',
          });
          return {
            status: 403,
            json: {
              ok: false,
              error: `${secretExists ? `overwriting existing secret "${resolvedTarget}"` : `setting new secret "${resolvedTarget}"`} requires 2FA (ask-2fa) and is forbidden over cloudflared (H8); use via:tailscale or via:localhost`,
            },
          };
        }
        if (!this.#auth2faServer) {
          return {
            status: 403,
            json: {
              ok: false,
              error: '2FA-gated drops require the broker 2FA web server; use angelia-secrets-admin',
            },
          };
        }
        const closed = await this.#funnelProblem();
        if (closed) return { status: 403, json: { ok: false, error: closed } };
        if (approvalId) {
          return {
            status: 403,
            json: {
              ok: false,
              error: '2FA-gated drop links are delivered only on the broker 2FA page and never over agent.sock',
            },
          };
        }
        const approvalKind = secretExists ? 'set-overwrite' : 'set-create';
        const noticeType = secretExists ? 'set-overwrite-approval' : 'set-create-approval';
        const auditPrefix = secretExists ? 'owner-drop-set-overwrite' : 'owner-drop-set-create';
        const gateRes = this.#authorizeOwnerDrop({
          approvalId: null,
          kind: approvalKind,
          target: resolvedTarget,
          profile: '__owner_set__',
          ownerId: callerId,
          args: [`via=${effectiveTransport}`, ...formArgs],
          scriptHash: '',
          requiredGates: ['ask-2fa'],
          noticeType,
          auditPrefix,
        });
        if (!gateRes.ok) {
          if (gateRes.response.status === 202 && gateRes.response.json?.approvalId) {
            this.#prunePending2faDrops();
            const pendingSummary = this.#approvalEngine.getPending(gateRes.response.json.approvalId);
            this.#pending2faDrops.set(gateRes.response.json.approvalId, {
              callerId,
              kind: 'set',
              target: resolvedTarget,
              transport: effectiveTransport,
              ttlSeconds: ttl,
              consumer: null,
              form: dropForm,
              setApprovalMode: secretExists ? 'overwrite' : 'create',
              approvalKind,
              approvalAction: null,
              approvalTarget: resolvedTarget,
              approvalProfile: '__owner_set__',
              approvalArgs: [`via=${effectiveTransport}`, ...formArgs],
              requiredGates: ['ask-2fa'],
              approvedScriptHash: '',
              expiresAt: pendingSummary?.expiresAt ?? (this.#now() + 15 * 60_000),
            });
            return {
              status: 202,
              json: {
                ...gateRes.response.json,
                delivery: '2fa_page',
              },
            };
          }
          return gateRes.response;
        }
      }
    } else if (isVaultPasswordKind(kind)) {
      if (kind === 'auto-unlock') {
        // Only for an owner in the chat, who saw the warning there.
        if (!this.#keychain || caller !== 'daemon-owner') return { status: 400, json: { ok: false, error: NO_KEYCHAIN_ERROR } };
        try {
          this.#prepareKeychainEdit(this.#policyKeychainItem() ?? this.#chatKeychainItem());
        } catch (err) {
          return { status: 400, json: { ok: false, error: err?.message || 'the policy cannot be changed' } };
        }
      }
      if (this.#unlockManager.mode !== 'sealed') {
        return {
          status: 400,
          json: { ok: false, error: 'vault unlock drops are only needed when policy.vault.unlock is "sealed"' },
        };
      }
      if (kind === 'unlock' && this.#vault.isUnlocked()) {
        return { status: 409, json: { ok: false, error: 'vault is already unlocked' } };
      }
      const lockout = this.#checkUnlockLockout();
      if (lockout.locked) {
        this.#recordThrottledAudit('drop-create:unlock-locked', {
          op: 'drop-create',
          caller: callerId,
          target: 'vault',
          verdict: 'locked',
          detail: `retryAfterSeconds=${lockout.retryAfterSeconds}`,
        });
        return {
          status: 429,
          json: {
            ok: false,
            error: `vault unlock is temporarily locked after repeated failed attempts; retry in ${lockout.retryAfterSeconds}s or use terminal angelia-secrets-admin unlock`,
          },
        };
      }
      const nowMs = this.#now();
      this.#unlockDropCreateTimestamps = this.#unlockDropCreateTimestamps.filter(
        (ts) => nowMs - ts < UNLOCK_LOCKOUT_WINDOW_MS,
      );
      if (this.#unlockDropCreateTimestamps.length >= this.#maxUnlockCreates) {
        this.#recordThrottledAudit('drop-create:unlock-rate-limited', {
          op: 'drop-create',
          caller: callerId,
          target: 'vault',
          verdict: 'rate_limited',
        });
        return {
          status: 429,
          json: {
            ok: false,
            error: 'too many unlock drops created recently; wait or use terminal angelia-secrets-admin unlock',
          },
        };
      }
      resolvedTarget = 'vault';
    } else {
      const onceRes = this.#resolveOnceConsumer(consumer, caller);
      if (!onceRes.ok) {
        return { status: onceRes.status, json: { ok: false, error: onceRes.error } };
      }
      resolvedTarget = onceRes.target;
      resolvedConsumer = onceRes.consumer;

      if (resolvedConsumer.kind === 'action') {
        const actionSpec = onceRes.actionSpec;
        const gates = actionSpec.approval;
        approvedScriptHash = actionSpec.sha256;
        forbidCloudflared = gates.includes('ask-2fa');

        if (forbidCloudflared && effectiveTransport === 'cloudflared') {
          this.#recordThrottledAudit('drop-create:h8-denied', {
            op: 'drop-create',
            caller: callerId,
            target: resolvedTarget,
            verdict: 'denied',
            detail: `once action "${resolvedConsumer.action}" requires ask-2fa and is forbidden over cloudflared (H8)`,
          });
          return {
            status: 403,
            json: {
              ok: false,
              error: `one-time action "${resolvedConsumer.action}" requires ask-2fa and is forbidden over cloudflared (H8); use via:tailscale or via:localhost`,
            },
          };
        }

        const runProfileKey = `__drop__:${callerId}`;
        const preCapErr = this.#checkRunCapacity(runProfileKey);
        if (preCapErr) return preCapErr;
        const preRateErr = this.#checkRunRateLimit(runProfileKey, { record: false });
        if (preRateErr) return preRateErr;

        if (caller === 'daemon-owner') {
          if (gates.includes('ask-2fa')) {
            if (!this.#auth2faServer) {
              return {
                status: 403,
                json: {
                  ok: false,
                  error: '2FA-gated drops require the broker 2FA web server; use angelia-secrets-admin',
                },
              };
            }
            const closed = await this.#funnelProblem();
            if (closed) return { status: 403, json: { ok: false, error: closed } };
            if (approvalId) {
              return {
                status: 403,
                json: {
                  ok: false,
                  error: '2FA-gated drop links are delivered only on the broker 2FA page and never over agent.sock',
                },
              };
            }
            const approvalTarget = `${resolvedConsumer.action}:${resolvedConsumer.secretName}`;
            const approvalArgs = [`via=${effectiveTransport}`, ...resolvedConsumer.args];
            const gateRes = this.#authorizeOwnerDrop({
              approvalId: null,
              kind: 'once-drop',
              action: resolvedConsumer.action,
              target: approvalTarget,
              profile: '__owner_once__',
              ownerId: callerId,
              args: approvalArgs,
              scriptHash: actionSpec.sha256,
              requiredGates: gates,
              noticeType: 'once-drop-approval',
              auditPrefix: 'owner-drop-once',
            });
            if (!gateRes.ok) {
              if (gateRes.response.status === 202 && gateRes.response.json?.approvalId) {
                this.#prunePending2faDrops();
                const pendingSummary = this.#approvalEngine.getPending(gateRes.response.json.approvalId);
                this.#pending2faDrops.set(gateRes.response.json.approvalId, {
                  callerId,
                  kind: 'once',
                  target: resolvedTarget,
                  transport: effectiveTransport,
                  ttlSeconds: ttl,
                  consumer: resolvedConsumer,
                  approvalKind: 'once-drop',
                  approvalAction: resolvedConsumer.action,
                  approvalTarget,
                  approvalProfile: '__owner_once__',
                  approvalArgs,
                  requiredGates: [...gates],
                  approvedScriptHash: actionSpec.sha256,
                  expiresAt: pendingSummary?.expiresAt ?? (this.#now() + 15 * 60_000),
                });
                return {
                  status: 202,
                  json: {
                    ...gateRes.response.json,
                    delivery: '2fa_page',
                  },
                };
              }
              return gateRes.response;
            }
          }
          if (gates.includes('ask')) {
            const gateRes = this.#authorizeOwnerDrop({
              approvalId,
              kind: 'once-drop',
              action: resolvedConsumer.action,
              target: `${resolvedConsumer.action}:${resolvedConsumer.secretName}`,
              profile: '__owner_once__',
              ownerId: callerId,
              args: [`via=${effectiveTransport}`, ...resolvedConsumer.args],
              scriptHash: actionSpec.sha256,
              requiredGates: gates,
              noticeType: 'once-drop-approval',
              auditPrefix: 'owner-drop-once',
              preConsumeCheck: () => {
                const cap = this.#checkRunCapacity(runProfileKey);
                if (cap) return cap;
                return this.#checkRunRateLimit(runProfileKey, { record: false });
              },
            });
            if (!gateRes.ok) return gateRes.response;
          }
          approvedAsk = gates.includes('ask');
          approved2fa = gates.includes('ask-2fa');
          approvedOwnerTurn = true;
        } else {
          approvedAsk = true;
          approved2fa = true;
          approvedOwnerTurn = true;
        }
      }
    }

    let dropRecord;
    try {
      dropRecord = this.#dropStore.createDrop({
        kind,
        target: resolvedTarget,
        transport: effectiveTransport,
        ttlSeconds: ttl,
        consumer: resolvedConsumer,
        ownerId: callerId,
        forbidCloudflared,
        callerKind: caller,
        approved2fa,
        approvedAsk,
        approvedOwnerTurn,
        approvedScriptHash,
        overwriteApproved,
        form: dropForm,
      });
    } catch (err) {
      return { status: err?.status ?? 400, json: { ok: false, error: err.message } };
    }
    if (isVaultPasswordKind(kind)) {
      this.#unlockDropCreateTimestamps.push(this.#now());
    }

    let transportInfo;
    try {
      transportInfo = await this.#dropServer.openDropTransport(dropRecord, effectiveTransport);
    } catch (err) {
      this.#dropStore.cancel(dropRecord.id);
      return { status: err?.status ?? 502, json: { ok: false, error: err.message } };
    }

    const dropCreateAuditEntry = {
      op: 'drop-create',
      caller: callerId,
      target: dropRecord.target,
      verdict: 'created',
      detail: `id=${dropRecord.id} kind=${dropRecord.kind}${dropForm ? ` form=${dropForm}` : ''} transport=${effectiveTransport}`,
    };
    this.#recordPostMutationAudit(dropCreateAuditEntry, caller === 'daemon-owner' ? { nonCritical: true } : {});

    return {
      status: 200,
      json: {
        ok: true,
        id: dropRecord.id,
        kind: dropRecord.kind,
        target: dropRecord.target,
        ...(dropForm ? { form: dropForm } : {}),
        transport: effectiveTransport,
        url: transportInfo.url,
        expiresAt: dropRecord.expiresAt,
        ...(dropRecord.claimToken ? { claimToken: dropRecord.claimToken } : {}),
      },
    };
  }

  /**
   * Leak guard: the daemon saw these 64-hex drop path ids in a chat message. Cancel every live drop
   * that matches, whoever made it (owner chat, 2FA page, or admin CLI). Ids that match nothing are
   * not an error (the text may hold any 64-hex string). Answers drop ids and targets, never links.
   */
  async #handleDropCancelLeaked(body) {
    const raw = body?.pathIds;
    if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_LEAKED_PATH_IDS) {
      return { status: 400, json: { ok: false, error: `pathIds must be an array of 1..${MAX_LEAKED_PATH_IDS} 64-hex ids` } };
    }
    const results = [];
    const seen = new Set();
    for (const item of raw) {
      if (typeof item !== 'string' || !/^[0-9a-f]{64}$/.test(item)) {
        return { status: 400, json: { ok: false, error: 'each path id must be 64 lowercase hex characters' } };
      }
      if (seen.has(item)) continue;
      seen.add(item);
      const drop = this.#dropStore.getByDropId(item);
      if (!drop) {
        const past = this.#dropStore.recentInactive(item);
        results.push(past ? { pathId: item, status: 'not-active', reason: past.reason, id: past.id, kind: past.kind, target: past.target } : { pathId: item, status: 'not-active', reason: 'unknown' });
        continue;
      }
      const meta = { id: drop.id, kind: drop.kind, target: drop.target };
      const inFlight = Boolean(drop.submitting);
      const done = this.#dropStore.cancel(drop.id);
      // A drop in submission is not cancelled: its value was already sent, so it counts as used.
      const reason = inFlight ? 'consumed' : 'unknown';
      results.push({ pathId: item, status: done ? 'cancelled' : 'not-active', ...(done ? {} : { reason }), ...meta });
    }
    const cancelled = results.filter((r) => r.status === 'cancelled');
    if (cancelled.length > 0) {
      await this.#dropServer?.waitForIdle();
      this.#recordPostMutationAudit(
        {
          op: 'drop-cancel-leaked',
          caller: typeof body.ownerId === 'string' ? body.ownerId : 'daemon',
          target: cancelled.map((r) => r.id).join(','),
          verdict: 'ok',
          detail: `cancelled=${cancelled.length} reason=link-seen-in-chat`,
        },
        { nonCritical: true },
      );
    }
    return { status: 200, json: { ok: true, results } };
  }

  async #handleDropCancel({ callerId, callerKind = null, id, all }) {
    let cancelled = 0;
    if (all) {
      cancelled = this.#dropStore.cancelAll({ callerKind });
    } else {
      if (typeof id !== 'string' || !/^[0-9a-f]{16}$/.test(id)) {
        return { status: 400, json: { ok: false, error: 'valid 16-hex drop id or all=true is required' } };
      }
      cancelled = this.#dropStore.cancel(id, { callerKind }) ? 1 : 0;
    }
    await this.#dropServer?.waitForIdle();
    const cancelAuditEntry = {
      op: 'drop-cancel',
      caller: callerId,
      target: all ? 'all' : id,
      verdict: 'ok',
      detail: `cancelled=${cancelled}`,
    };
    this.#recordPostMutationAudit(cancelAuditEntry, callerKind === 'daemon-owner' ? { nonCritical: true } : {});
    return { status: 200, json: { ok: true, cancelled } };
  }

  async #handleDaemonDropClaim(body) {
    const id = typeof body?.id === 'string' ? body.id : '';
    const claimToken = typeof body?.claimToken === 'string' ? body.claimToken : '';
    const waitMs = body?.waitMs === undefined ? 15_000 : parseWaitMs(body.waitMs, 0);
    const res = await this.#dropStore.claimDaemonHandoff({ id, claimToken, waitMs });
    if (res.ok && res.status === 'ready') {
      let payload = '';
      try {
        payload = res.secretBuf.toString('utf8');
      } finally {
        zeroBuffer(res.secretBuf);
      }
      this.#recordPostMutationAudit({
        op: 'daemon-drop-claim',
        caller: 'daemon',
        target: res.consumer?.kind ?? 'login',
        verdict: 'claimed',
      });
      return {
        status: 200,
        json: {
          ok: true,
          status: 'ready',
          consumer: res.consumer,
          payload,
        },
      };
    }
    if (res.ok && res.status === 'pending') {
      return {
        status: 202,
        json: { ok: true, status: 'pending', consumer: res.consumer },
      };
    }
    if (res.status === 'forbidden') {
      this.#recordThrottledAudit('daemon-drop-claim:denied', {
        op: 'daemon-drop-claim',
        caller: 'agent',
        verdict: 'denied',
        detail: res.error,
      });
      return { status: 403, json: { ok: false, status: 'forbidden', error: res.error } };
    }
    if (res.status === 'expired' || res.status === 'cancelled' || res.status === 'burned') {
      return { status: 410, json: { ok: false, status: res.status, error: res.error } };
    }
    return { status: 404, json: { ok: false, status: 'not_found', error: res.error } };
  }

  async #handleDropSubmission(drop, { secretBuf, notes, userName, url, otpBuf }) {
    if (drop.kind === 'set') {
      const isLogin = drop.form === 'login';
      if (!isLogin && (userName !== undefined || url !== undefined || otpBuf !== undefined)) {
        return { status: 400, json: { ok: false, error: 'login fields are only accepted on a login drop' } };
      }
      if (isLogin && this.#policy.vault?.backend !== 'kdbx') {
        return { status: 400, json: { ok: false, error: 'login drops need the kdbx vault backend' } };
      }
      if (!this.#vault.isUnlocked()) {
        // Nothing was stored: the drop server keeps the drop for one more try.
        return { status: 423, retryable: true, json: { ok: false, error: VAULT_LOCKED_ERROR } };
      }
      const existsNow = this.#vault.has(drop.target);
      if (drop.callerKind === 'daemon-owner' && drop.setApprovalMode === 'create' && existsNow) {
        this.#recordThrottledAudit('drop-set:create-race-denied', {
          op: 'drop-set',
          caller: drop.ownerId,
          target: drop.target,
          verdict: 'denied',
          detail: 'set-create approval cannot overwrite secret created concurrently',
        });
        return {
          status: 409,
          json: {
            ok: false,
            error: `secret "${drop.target}" already exists; request a new 2FA overwrite approval`,
          },
        };
      }
      const needs2faSet = existsNow || this.#policy.vault?.require_2fa_for_new_set === true;
      if (drop.callerKind === 'daemon-owner' && needs2faSet && !drop.overwriteApproved) {
        this.#recordThrottledAudit('drop-set:overwrite-denied', {
          op: 'drop-set',
          caller: drop.ownerId,
          target: drop.target,
          verdict: 'denied',
          detail: 'secret write via chat drop requires ask-2fa approval under policy',
        });
        return {
          status: 409,
          json: {
            ok: false,
            error: `writing secret "${drop.target}" via chat drop requires ask-2fa approval`,
          },
        };
      }
      const setMeta = notes ? { notes } : {};
      if (isLogin) {
        setMeta.loginReplace = true;
        if (userName !== undefined) setMeta.userName = userName;
        if (url !== undefined) setMeta.url = url;
        if (otpBuf !== undefined) setMeta.otpBuf = otpBuf;
      }
      try {
        await this.#vault.set(drop.target, secretBuf, setMeta);
      } catch (err) {
        logMetadataOnly('core', 'drop-set-store-failed', err);
        // The store failed, so nothing was written. A locked or busy vault can
        // succeed on a retry; a read-only vault or an ambiguous title cannot.
        const permanent = err?.readOnly === true || /ambiguous|read-only|invalid/i.test(String(err?.message));
        return { status: 500, retryable: !permanent, json: { ok: false, error: 'storing the secret failed' } };
      }
      // The secret is stored: nothing below may throw into the drop server,
      // which would otherwise restore a used drop.
      try {
        this.#afterDropSet(drop, isLogin, userName, url, otpBuf);
      } catch (err) {
        logMetadataOnly('core', 'drop-set-after-store-failed', err);
      }
      return { status: 200, json: { ok: true, status: 'stored', name: drop.target } };
    }

    return this.#handleNonSetDrop(drop, { secretBuf });
  }

  #afterDropSet(drop, isLogin, userName, url, otpBuf) {
    this.#unlockManager.touch();
    // Field names only, never values (zero values in audit).
    const loginFields = isLogin
      ? ['Password', ...(userName !== undefined ? ['UserName'] : []), ...(url !== undefined ? ['URL'] : []), ...(otpBuf !== undefined ? ['otp'] : [])]
      : null;
    this.#recordPostMutationAudit({
      op: 'drop-set',
      caller: drop.ownerId,
      target: drop.target,
      verdict: 'ok',
      detail: `transport=${drop.transport}${loginFields ? ` form=login fields=${loginFields.join(',')}` : ''}`,
    });
    this.#scheduleAutoSync('drop-set', drop.ownerId);
    this.emitNotice({
      type: 'drop-set',
      text: `Stored secret "${drop.target}" via one-time ${drop.transport} drop.`,
    });
  }

  /** The answer when too many wrong vault passwords came in, else null. */
  #vaultPasswordLockout() {
    const lockout = this.#checkUnlockLockout();
    if (!lockout.locked) return null;
    return {
      ok: false,
      invalidPassphrase: false,
      status: 429,
      json: {
        ok: false,
        error: `vault unlock is temporarily locked after repeated failed attempts; retry in ${lockout.retryAfterSeconds}s`,
      },
    };
  }

  /** The password of a form did not open the vault: counted, and the answer. */
  #vaultPasswordFailed(drop, err) {
    const isAuthFail = this.#isUnlockAuthError(err);
    this.#recordThrottledAudit(`drop-${drop.kind}:failed`, {
      op: `drop-${drop.kind}`,
      caller: drop.ownerId,
      target: 'vault',
      verdict: isAuthFail ? 'failed' : 'error',
      detail: err?.message || String(err),
    });
    if (isAuthFail && err?.unverifiedBootstrap === true) {
      const t = this.#now();
      this.#bootstrapUnlockFailureTimestamps = this.#bootstrapUnlockFailureTimestamps.filter(
        (ts) => t - ts < UNLOCK_LOCKOUT_WINDOW_MS,
      );
      this.#bootstrapUnlockFailureTimestamps.push(t);
      if (this.#bootstrapUnlockFailureTimestamps.length >= this.#maxBootstrapUnlockFailures) {
        this.#bootstrapUnlockLockedUntil = t + UNLOCK_LOCKOUT_DURATION_MS;
        for (const kind of ['unlock', 'auto-unlock']) this.#dropStore.cancelByKind(kind);
        try {
          this.#audit?.record({
            op: 'drop-bootstrap-unlock-lockout',
            caller: drop.ownerId,
            target: 'vault-bootstrap',
            verdict: 'locked',
            detail: `threshold=${this.#maxBootstrapUnlockFailures}`,
          });
        } catch (err) {
          // Best-effort security alert audit.
          logMetadataOnly('core', 'drop-bootstrap-unlock-lockout-audit-failed', err);
        }
        this.emitNotice({
          type: 'security-alert',
          text: 'SECURITY ALERT: Repeated failed unlock attempts against unverified bootstrapped vault; unlock drops locked for 15 minutes. Run angelia-secrets-admin rebootstrap (or restart the broker after offline rebootstrap) to reset.',
        });
      }
      return {
        ok: false,
        invalidPassphrase: true,
        unverifiedBootstrap: true,
        status: 403,
        json: {
          ok: false,
          error:
            'passphrase did not decrypt unverified bootstrapped vault; verify passphrase or run angelia-secrets-admin rebootstrap',
          unverifiedBootstrap: true,
        },
      };
    }
    if (isAuthFail) {
      const t = this.#now();
      this.#unlockFailureTimestamps = this.#unlockFailureTimestamps.filter(
        (ts) => t - ts < UNLOCK_LOCKOUT_WINDOW_MS,
      );
      this.#unlockFailureTimestamps.push(t);
      if (this.#unlockFailureTimestamps.length >= this.#maxUnlockFailures) {
        this.#unlockLockedUntil = t + UNLOCK_LOCKOUT_DURATION_MS;
        for (const kind of ['unlock', 'auto-unlock']) this.#dropStore.cancelByKind(kind);
        try {
          this.#audit?.record({
            op: 'drop-unlock-lockout',
            caller: drop.ownerId,
            target: 'vault',
            verdict: 'locked',
            detail: `threshold=${this.#maxUnlockFailures}`,
          });
        } catch (err) {
          // Best-effort security alert audit.
          logMetadataOnly('core', 'drop-unlock-lockout-audit-failed', err);
        }
        this.emitNotice({
          type: 'security-alert',
          text: 'SECURITY ALERT: Repeated failed vault unlock attempts via drop; unlock drops locked for 15 minutes. Unlock via terminal angelia-secrets-admin unlock to reset.',
        });
      }
      return {
        ok: false,
        invalidPassphrase: true,
        status: 403,
        json: { ok: false, error: 'invalid vault passphrase' },
      };
    }
    return {
      ok: false,
      invalidPassphrase: false,
      status: err?.status ?? 500,
      json: { ok: false, error: err?.vaultMissing ? err.message : 'vault unlock failed due to storage or internal error' },
    };
  }

  async #handleNonSetDrop(drop, { secretBuf }) {
    if (drop.kind === 'auto-unlock') return this.#turnAutoUnlockOn(drop, secretBuf);
    if (drop.kind === 'unlock') {
      const lockout = this.#vaultPasswordLockout();
      if (lockout) return lockout;
      try {
        await this.#unlockManager.unlock(secretBuf);
      } catch (err) {
        return this.#vaultPasswordFailed(drop, err);
      }
      this.#resetUnlockLockout();
      this.#recordPostMutationAudit({
        op: 'drop-unlock',
        caller: drop.ownerId,
        target: 'vault',
        verdict: 'ok',
        detail: `transport=${drop.transport}`,
      });
      this.emitNotice({
        type: 'drop-unlock',
        text: `Secrets vault unlocked via ${drop.transport} drop.`,
      });
      return { ok: true, status: 200, json: { ok: true, status: 'unlocked' } };
    }

    if (drop.kind === 'once' && drop.consumer?.kind === 'action') {
      const actionName = drop.consumer.action;
      const actionSpec = this.#policy.actions?.[actionName];
      if (!actionSpec) {
        return { status: 404, json: { ok: false, error: `action "${actionName}" is no longer configured` } };
      }
      if (drop.transport === 'cloudflared' && actionSpec.approval.includes('ask-2fa')) {
        return {
          status: 403,
          json: { ok: false, error: `policy denies ask-2fa action "${actionName}" over cloudflared` },
        };
      }
      if (drop.approvedScriptHash && drop.approvedScriptHash !== actionSpec.sha256) {
        return {
          status: 403,
          json: { ok: false, error: `action "${actionName}" script hash changed since drop creation` },
        };
      }
      if (actionSpec.entry_arg !== null && actionSpec.entry_arg !== undefined) {
        return { status: 403, json: { ok: false, error: `action "${actionName}" takes a vault entry argument and cannot consume a one-time drop` } };
      }
      try {
        validateActionArgs(drop.consumer.args ?? [], actionSpec.allow_args);
      } catch (err) {
        return { status: 403, json: { ok: false, error: err.message } };
      }
      if (drop.callerKind === 'daemon-owner') {
        if (actionSpec.approval.includes('ask-2fa') && !drop.approved2fa) {
          return { status: 403, json: { ok: false, error: `policy requires ask-2fa for action "${actionName}"` } };
        }
        if (actionSpec.approval.includes('ask') && !drop.approvedAsk) {
          return { status: 403, json: { ok: false, error: `policy requires ask approval for action "${actionName}"` } };
        }
        if (actionSpec.approval.includes('owner-turn') && !drop.approvedOwnerTurn) {
          return { status: 403, json: { ok: false, error: `policy requires owner-turn for action "${actionName}"` } };
        }
      }
      const otherSecrets = actionSpec.secrets.filter((s) => s !== drop.consumer.secretName);
      if (otherSecrets.length > 0) {
        if (!this.#vault.isUnlocked()) {
          return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR } };
        }
        for (const s of otherSecrets) {
          if (!this.#hasSecretRef(s)) {
            return { status: 404, json: { ok: false, error: `required secret "${s}" is not in vault` } };
          }
        }
      }
      const runProfileKey = `__drop__:${drop.ownerId}`;
      const capErr = this.#checkRunCapacity(runProfileKey);
      if (capErr) return capErr;
      const rateErr = this.#checkRunRateLimit(runProfileKey);
      if (rateErr) return rateErr;
      this.#unlockManager.touch();

      let daemonUid;
      try {
        daemonUid = this.#resolveDaemonUid();
      } catch (err) {
        return { status: 403, json: { ok: false, error: err.message } };
      }

      const runId = randomBytes(16).toString('hex');
      try {
        this.#audit?.record({
          op: 'drop-once-start',
          caller: drop.ownerId,
          target: actionName,
          verdict: 'starting',
          detail: `id=${drop.id} run=${runId}`,
        });
      } catch {
        return { status: 503, json: { ok: false, error: 'audit log write failed; refusing to execute action' } };
      }

      const rec = {
        id: runId,
        profile: runProfileKey,
        chatKey: drop.ownerId,
        action: actionName,
        createdAt: this.#now(),
        completedAt: null,
        outcome: null,
        donePromise: null,
      };
      this.#runs.set(runId, rec);

      const secretCopy = Buffer.from(secretBuf);
      const secretsMap = new Map([[drop.consumer.secretName, secretCopy]]);
      try {
        const res = await runPinnedAction({
          actionName,
          action: actionSpec,
          args: drop.consumer.args ?? [],
          secretsMap,
          vault: this.#vault,
          runnerConfig: this.#policy.runner,
          stagingRoot: this.#stagingRoot,
          enforceRootOwnership: this.#enforceRootOwnership,
          enforceDistinctRunnerUid: this.#enforceDistinctRunnerUid,
          allowSameUidFallback: this.#allowSameUidFallback,
          allowNoCgroup: this.#allowNoCgroup,
          forbiddenRunnerUids: daemonUid ? [daemonUid] : [],
          onSecurityAlert: (alert) => this.emitNotice(alert),
        });
        this.#recordPostMutationAudit({
          op: 'drop-once-action',
          caller: drop.ownerId,
          target: actionName,
          verdict: res.timedOut ? 'timeout' : res.exitCode === 0 ? 'ok' : 'failed',
          exitCode: res.exitCode ?? undefined,
        });
        this.emitNotice({
          type: 'drop-once-action',
          text: `One-time action "${actionName}" completed (exit=${res.exitCode ?? 'null'}, timedOut=${res.timedOut}).`,
        });
        return {
          status: 200,
          json: {
            ok: res.exitCode === 0 && !res.timedOut,
            status: 'executed',
            action: actionName,
            exitCode: res.exitCode,
            timedOut: res.timedOut,
          },
        };
      } catch (err) {
        this.#recordPostMutationAudit({
          op: 'drop-once-action',
          caller: drop.ownerId,
          target: actionName,
          verdict: 'error',
          detail: err?.message || 'action failed',
        });
        return { status: 500, json: { ok: false, error: 'one-time action execution failed' } };
      } finally {
        this.#runs.delete(runId);
        zeroBuffer(secretCopy);
        secretsMap.clear();
      }
    }

    if (drop.kind === 'once' && (drop.consumer?.kind === 'claude-login' || drop.consumer?.kind === 'gh-login')) {
      this.#dropStore.storeDaemonHandoff(drop.id, secretBuf);
      this.#recordPostMutationAudit({
        op: 'drop-once-login',
        caller: drop.ownerId,
        target: drop.consumer.kind,
        verdict: 'queued_for_daemon',
        detail: `id=${drop.id}`,
      });
      return {
        status: 200,
        json: { ok: true, status: 'accepted', consumer: drop.consumer.kind },
      };
    }

    return { status: 400, json: { ok: false, error: 'unsupported drop submission' } };
  }

  async #handleAgentSecretRequest(body) {
    const profile = typeof body?.profile === 'string' ? body.profile : '';
    const auth = await this.#authenticateChatCaller(profile, body);
    if (!auth.ok) {
      this.#recordThrottledAudit('agent-request:denied', { op: 'agent-request', caller: 'agent', profile, verdict: 'denied', detail: auth.reason });
      return { status: auth.status, json: { ok: false, error: auth.reason } };
    }
    const profPolicy = getProfilePolicy(this.#policy, profile);
    if (!profPolicy || !profPolicy.allow_request) {
      this.#recordThrottledAudit('agent-request:denied', { op: 'agent-request', caller: 'agent', profile, verdict: 'denied' });
      return { status: 403, json: { ok: false, error: `profile "${profile}" is not permitted to request secrets` } };
    }
    let target;
    try {
      target = assertValidSecretName(body?.target, 'target secret name');
    } catch (err) {
      return { status: 400, json: { ok: false, error: err.message } };
    }

    const t = this.#now();
    for (const [k, list] of this.#requestHistory.entries()) {
      const kept = list.filter((ts) => t - ts < REQUEST_RATE_WINDOW_MS);
      if (kept.length === 0) this.#requestHistory.delete(k);
      else if (kept.length !== list.length) this.#requestHistory.set(k, kept);
    }
    const rateKey = String(profile).slice(0, 64);
    if (!this.#requestHistory.has(rateKey) && this.#requestHistory.size >= MAX_RATE_HISTORY_KEYS) {
      return { status: 429, json: { ok: false, error: 'too many tracked request rate buckets; try again later' } };
    }
    const recent = (this.#requestHistory.get(rateKey) ?? []).filter((ts) => t - ts < REQUEST_RATE_WINDOW_MS);
    if (recent.length >= REQUEST_RATE_LIMIT) {
      this.#requestHistory.set(rateKey, recent);
      this.#recordThrottledAudit('agent-request:rate_limited', { op: 'agent-request', caller: 'agent', profile, target, verdict: 'rate_limited' });
      return { status: 429, json: { ok: false, error: 'rate limit exceeded for secret requests' } };
    }
    recent.push(t);
    this.#requestHistory.set(rateKey, recent);

    const noticeText = this.#policy.vault?.read_only
      ? `Secret request: profile "${profile}" asked for "${target}". The vault is read-only: add it in the vault app, then lock and unlock, or send /secret once in owner DM.`
      : `Secret request: profile "${profile}" asked for "${target}". To provide it, send /secret set ${target} (or /secret once) in owner DM.`;
    this.emitNotice({ type: 'secret-request', text: noticeText });
    this.#recordPostMutationAudit({ op: 'agent-request', caller: 'agent', profile, target, verdict: 'notified' });
    return {
      status: 202,
      json: {
        ok: true,
        requested: target,
      },
    };
  }

  async #handleAgentRun(body) {
    const profile = typeof body?.profile === 'string' ? body.profile : '';
    const actionName = typeof body?.action === 'string' ? body.action : '';
    const chatKey = typeof body?.chatKey === 'string' ? body.chatKey : '';
    const args = body?.args ?? [];
    const approvalId = typeof body?.approvalId === 'string' && body.approvalId ? body.approvalId : null;

    const auth = await this.#authenticateChatCaller(profile, body);
    if (!auth.ok) {
      this.#recordThrottledAudit('action-run:denied', {
        op: 'action-run',
        caller: 'agent',
        profile: profile || '(none)',
        target: actionName || '(none)',
        verdict: 'denied',
        detail: auth.reason,
      });
      return { status: auth.status, json: { ok: false, error: auth.reason } };
    }

    const profPolicy = getProfilePolicy(this.#policy, profile);
    if (!profPolicy || !profPolicy.allow_actions.includes(actionName) || !Object.hasOwn(this.#policy.actions, actionName)) {
      this.#recordThrottledAudit('action-run:denied', {
        op: 'action-run',
        caller: 'agent',
        profile: profile || '(none)',
        target: actionName || '(none)',
        verdict: 'denied',
        detail: 'profile ACL denied action',
      });
      return { status: 403, json: { ok: false, error: `action "${actionName}" is not allowed for profile "${profile}"` } };
    }

    const actionSpec = this.#policy.actions[actionName];
    // A website login: its own checks of the two arguments, with an error that says what is wrong.
    let address = null;
    if (actionSpec.builtin) {
      if (!Array.isArray(args) || args.length !== 2 || args.some((a) => typeof a !== 'string')) {
        return { status: 400, json: { ok: false, error: `action "${actionName}" takes two arguments: <entry|auto> <address of the login page>` } };
      }
      address = parseLoginAddress(args[actionSpec.url_arg]);
      if (!address.ok) return { status: 400, json: { ok: false, error: address.error } };
    }
    let cleanArgs;
    try {
      cleanArgs = validateActionArgs(args, actionSpec.allow_args);
    } catch (err) {
      this.#recordThrottledAudit('action-run:denied', {
        op: 'action-run',
        caller: 'agent',
        profile,
        target: actionName,
        verdict: 'denied',
        detail: err.message,
      });
      return { status: 400, json: { ok: false, error: err.message } };
    }
    const entryArg = actionSpec.entry_arg ?? null;
    const hostArg = actionSpec.host_arg ?? null;
    // After the host, a login on a tab takes only the ids of boxes: any other text would only reach the owner's message.
    if ((actionSpec.tab_arg ?? null) !== null && cleanArgs.some((a, i) => i > hostArg && !this.#shownArgPositions(actionSpec).includes(i) && !BOX_REF_RE.test(a))) {
      this.#recordThrottledAudit('action-run:denied', {
        op: 'action-run', caller: 'agent', profile, target: actionName, verdict: 'denied', detail: 'an argument after the host is not a box id',
      });
      return { status: 400, json: { ok: false, error: `action "${actionName}" takes only box ids (such as e12) or "-" after the site host` } };
    }
    if (actionSpec.builtin) {
      // Before the vault lookup and the ask: these say nothing about entries.
      if (!this.#loginSocket || !existsSync(this.#loginSocket)) return { status: 503, json: { ok: false, error: NO_LOGIN_SERVICE_ERROR } };
      const busy = approvalId ? null : this.#checkWebLogins(actionSpec, profile);
      if (busy) return busy;
    }
    let entryRaw = null;
    let hostValue = null;
    if (entryArg !== null) {
      try {
        if (entryArg >= cleanArgs.length) throw new Error('missing');
        entryRaw = cleanArgs[entryArg] === AUTO_ENTRY
          ? AUTO_ENTRY
          : assertValidEntryTitle(cleanArgs[entryArg], `vault entry argument [${entryArg + 1}]`);
      } catch {
        this.#recordThrottledAudit('action-run:denied', {
          op: 'action-run', caller: 'agent', profile, target: actionName, verdict: 'denied', detail: 'bad entry argument',
        });
        return { status: 400, json: { ok: false, error: `action "${actionName}" needs a valid vault entry title as argument [${entryArg + 1}]` } };
      }
      if (hostArg !== null) {
        hostValue = hostOfArgs(actionSpec, cleanArgs, address);
        if (!hostValue) {
          return { status: 400, json: { ok: false, error: `action "${actionName}" needs the page's site host as argument [${hostArg + 1}], for example accounts.example.com; "angelia-secrets login <entry|auto> <tab>" adds it for you` } };
        }
      } else if (entryRaw === AUTO_ENTRY) {
        return {
          status: 400,
          json: { ok: false, error: `action "${actionName}" has no host_arg, so "auto" cannot pick an entry (a vault entry titled "auto" cannot be used: rename it)` },
        };
      }
    }

    // A request the owner was already asked about: wait for its own run (started on approval).
    this.#pruneIntents();
    const intent = approvalId ? this.#actionIntents.get(approvalId) : null;
    if (intent) {
      const bound = intent.profile === profile && intent.chatKey === chatKey && intent.actionName === actionName &&
        intent.argHash === hashActionArgs(cleanArgs);
      if (!bound) {
        if (entryArg !== null) {
          this.#recordEntryMiss(profile, actionName, 'unbound approval id');
          return { status: 404, json: { ok: false, error: ENTRY_UNUSABLE_ERROR } };
        }
        return { status: 403, json: { ok: false, error: 'approval argument binding mismatch' } };
      }
      // Long-poll a pending approval only when the caller asked to wait; otherwise answer as before.
      const poll = body?.pollApproval === true || (body?.pollApproval === undefined && body?.waitMs !== undefined);
      return this.#awaitActionIntent(intent, body?.waitMs, { poll });
    }

    if (!this.#vault.isUnlocked()) {
      const notifyLocked = this.#unlockManager.shouldNotifyLocked();
      if (notifyLocked) {
        this.emitNotice({
          type: 'vault-locked',
          text: `Secrets: the vault is locked, send /secret unlock. Profile "${profile}" could not run "${actionName}".`,
        });
      }
      this.#recordThrottledAudit('action-run:locked', {
        op: 'action-run',
        caller: 'agent',
        profile,
        target: actionName,
        verdict: 'locked',
      });
      return {
        status: 423,
        json: {
          ok: false,
          error: VAULT_LOCKED_ERROR,
          locked: true,
        },
      };
    }

    for (const secretName of actionSpec.secrets) {
      if (parseEntryRef(secretName)) continue;
      if (!this.#hasSecretRef(secretName)) {
        return { status: 404, json: { ok: false, error: `required secret "${secretName}" is not in vault` } };
      }
    }
    let candidates = null;
    let page = null;
    if (entryArg !== null) {
      // Capacity and rate first, so a full queue answers the same for a hit and a miss.
      const capFirst = this.#checkRunCapacity(profile);
      if (capFirst) return capFirst;
      const rateFirst = this.#checkRunRateLimit(profile, { record: false });
      if (rateFirst) return rateFirst;
      // Presence check before any approval is asked; the values are read again at run time.
      if (this.#entryMissLimited(profile)) {
        this.#recordThrottledAudit('action-run:entry-miss-limited', {
          op: 'action-run', caller: 'agent', profile, target: actionName, verdict: 'rate_limited', detail: 'entry miss limit',
        });
        return { status: 429, json: { ok: false, error: 'too many refused vault entry lookups; try again later' } };
      }
      if (approvalId) {
        // An approval id with no waiting request of this broker: resolve it before the vault is
        // touched, so an unknown or unbound id does not tell an existing entry from a missing one.
        const ap = this.#approvalEngine.getPending(approvalId);
        const bound = ap && ap.kind === 'action' && ap.action === actionName && ap.profile === profile &&
          ap.argHash === hashActionArgs(cleanArgs) && ap.scriptHash === actionSpec.sha256 &&
          (ap.status === 'pending' || ap.status === 'approved') && !ap.choices;
        if (!bound) {
          this.#recordEntryMiss(profile, actionName, 'unknown or unbound approval id');
          return { status: 404, json: { ok: false, error: ENTRY_UNUSABLE_ERROR } };
        }
      }
      if (!approvalId && this.#approvalEngine.createLimited?.(profile)) {
        // Before the vault lookup, so it says nothing about entries.
        return { status: 429, json: { ok: false, error: 'too many approval requests from this profile; try again in a few minutes' } };
      }
      if (checksPage(actionSpec)) {
        // Before the vault lookup, so a page error says nothing about entries.
        // Each read counts before it starts, apart from the runs.
        const readRateErr = actionSpec.tab_arg !== null ? this.#checkRunRateLimit(profile, { bucket: 'tab-read\0' }) : null;
        if (readRateErr) return readRateErr;
        page = address ?? await this.#readLoginPage(profile, actionSpec, cleanArgs, hostValue);
        if (!page.ok) {
          this.#recordThrottledAudit('action-run:page-refused', {
            op: 'action-run', caller: 'agent', profile, target: actionName, verdict: 'denied', detail: `page refused: ${page.error}`,
          });
          return { status: page.status, json: { ok: false, error: page.error } };
        }
        // The read took time: the policy or the vault may have changed.
        if (this.#policy.actions[actionName] !== actionSpec || !this.#vault.isUnlocked()) {
          return { status: 409, json: { ok: false, error: 'the policy or the vault changed during the request; try again' } };
        }
      }
      const sel = this.#selectEntryCandidates(actionSpec, entryRaw, hostValue);
      if (!sel.ok) {
        this.#recordEntryMiss(profile, actionName, sel.reason ?? 'refused');
        return sel.status === 404 ? this.#entryUnusable(profile) : { status: sel.status, json: { ok: false, error: sel.error } };
      }
      candidates = sel.candidates;
    }

    const preCapErr = this.#checkRunCapacity(profile);
    if (preCapErr) return preCapErr;
    const preRateErr = this.#checkRunRateLimit(profile, { record: false });
    if (preRateErr) return preRateErr;

    const pageNewFor = page ? candidates.filter((c) => !this.#loginPages.has(c.uuid, actionName, page)).map((c) => c.uuid) : [];
    const pageNew = pageNewFor.length > 0;
    const gateInfo = this.#gatesFor(actionName, actionSpec, candidates, hostValue, pageNew);
    if (gateInfo.ambiguous2fa) {
      // Same answer as a refused lookup (no oracle); the audit row says why.
      this.#recordEntryMiss(profile, actionName, 'several entries fit and the level is 2fa');
      return this.#entryUnusable(profile);
    }
    const { level, ambiguous } = gateInfo;
    let gates = gateInfo.gates;
    let windowKey = null;
    let viaWindow = false;
    if (level?.level === 'window' && !ambiguous) {
      windowKey = this.#windowKey(profile, actionName, candidates ? candidates[0] : null, cleanArgs, actionSpec, hostValue);
      const g = this.#windowGrants.get(windowKey);
      if (!gateInfo.mustAsk && g && g.expiresAt > this.#now() && g.level === level.text && g.scriptHash === actionSpec.sha256) {
        viaWindow = true;
        gates = gates.includes('owner-turn') ? ['owner-turn'] : ['auto'];
      } else if (g && !gateInfo.mustAsk) {
        this.#windowGrants.delete(windowKey);
      }
    }
    const gatesLabel = viaWindow ? `window(${level.text})${gates.includes('owner-turn') ? '+owner-turn' : ''}` : gates.join('+');

    const checkOwnerTurnNow = async () => {
      return verifyOwnerTurn({
        policy: this.#policy,
        profile,
        chatKey,
        turnGrant: body?.turnGrant,
        turnSecret: body?.turnSecret,
        chatToken: body?.chatToken,
        requireChatBinding: this.#effectiveRequireChatAuth() || Boolean(profPolicy.chats?.length),
        originAsk: (req) => this.#originAsk(req),
      });
    };

    if (gates.length === 1 && gates[0] === 'owner-turn') {
      const turnRes = await checkOwnerTurnNow();
      if (!turnRes.ok) {
        this.#recordThrottledAudit('action-run:owner-turn-denied', {
          op: 'action-run',
          caller: 'agent',
          profile,
          target: actionName,
          approval: 'owner-turn',
          verdict: 'denied',
          detail: turnRes.reason,
        });
        return { status: 403, json: { ok: false, error: turnRes.reason } };
      }
    } else if (!(gates.length === 1 && gates[0] === 'auto')) {
      if (!approvalId) {
        const no2fa = gates.includes('ask-2fa') ? await this.#twoFactorProblem() : null;
        if (no2fa) {
          const error = `the owner must approve this with 2FA, and that does not work here: ${no2fa}. Tell the owner`;
          // It counts like a refused lookup, so it cannot be used to find out which entries there are.
          if (entryArg !== null) this.#recordEntryMiss(profile, actionName, error);
          else this.#recordThrottledAudit('action-run:2fa-off', { op: 'action-run', caller: 'agent', profile, target: actionName, approval: gates.join('+'), verdict: 'denied', detail: error });
          return { status: 403, json: { ok: false, error } };
        }
        let ownerTurnVerified = false;
        if (gates.includes('owner-turn')) {
          const turnRes = await checkOwnerTurnNow();
          if (!turnRes.ok) {
            this.#recordThrottledAudit('action-run:owner-turn-denied', {
              op: 'action-run',
              caller: 'agent',
              profile,
              target: actionName,
              approval: gates.join('+'),
              verdict: 'denied',
              detail: turnRes.reason,
            });
            return { status: 403, json: { ok: false, error: turnRes.reason } };
          }
          ownerTurnVerified = true;
        }
        // The owner already said yes to this request, but it could not run yet: use that yes.
        const live = page || !candidates ? this.#approvedIntentFor({ profile, chatKey, actionName, argHash: hashActionArgs(cleanArgs), scriptHash: actionSpec.sha256, pageKey: page?.key }) : null;
        if (live) {
          this.#recordThrottledAudit('action-run:approval_reused', {
            op: 'action-run', caller: 'agent', profile, target: actionName, approval: gates.join('+'), verdict: 'approval_reused',
          });
          return this.#awaitActionIntent(live, body?.waitMs ?? 0);
        }
        // Known now, so the owner is not asked for a login that cannot run.
        if (actionSpec.builtin && candidates.length === 1 && codeIsLate(this.#codesUsedUntil.get(candidates[0].uuid) ?? 0, this.#now())) {
          this.#recordThrottledAudit('action-run:code_later', { op: 'action-run', caller: 'agent', profile, target: actionName, approval: gates.join('+'), verdict: 'denied', detail: 'code_later' });
          return { status: 200, json: { ok: false, error: 'code_later' } };
        }
        const view = this.#approvalView({ actionName, actionSpec, cleanArgs, candidates, gateInfo, pageHost: hostValue, page, pageNew });
        // Members of the profile's chat may read the site and the name of the entry, but no user name and no group of the vault.
        const pg = view.page;
        const wantedChat = view.entries?.some((e) => e.user || e.group) || (page && mayHoldToken(page)) || pg?.unread || pg?.moreHosts || pg?.hosts.some((x) => isMoneyHost(x, this.#policy.money_hosts ?? null)) ? null
          : this.#ownApprovalChat({ profile, actionName, actionSpec, cleanArgs, candidates, gateInfo, host: hostValue });
        const dayFull = wantedChat !== null && this.#approvalEngine.sharedDayFull(profile);
        const ownChat = dayFull ? null : wantedChat;
        const here = ownChat !== null && ownChat === chatKey;
        let pending;
        try {
          pending = this.#approvalEngine.createPending({
            kind: 'action',
            ...(actionSpec.approval_ttl_seconds ? { ttlMs: actionSpec.approval_ttl_seconds * 1000, named: true } : {}),
            shared: ownChat !== null,
            action: actionName,
            target: actionName,
            profile,
            chatKey,
            args: cleanArgs,
            // The message shows the address better.
            ...(actionSpec.builtin ? { argsShown: [cleanArgs[entryArg]] } : {}),
            scriptHash: actionSpec.sha256,
            required: gates,
            choices: ambiguous ? candidates.length : 0,
            view,
          });
        } catch (err) {
          if (entryArg !== null) {
            // Same answer as a refused lookup: a full approval queue must not tell a hit from a miss.
            return this.#entryUnusable(profile);
          }
          return { status: err?.status ?? 429, json: { ok: false, error: err.message } };
        }
        if (!this.#actionIntents.has(pending.id)) {
          this.#actionIntents.set(pending.id, {
            id: pending.id,
            profile,
            chatKey,
            actionName,
            argHash: hashActionArgs(cleanArgs),
            scriptHash: actionSpec.sha256,
            cleanArgs,
            gates: [...gates],
            candidates: candidates ? candidates.map((c) => ({ uuid: c.uuid, title: c.title, userName: c.userName, groupPath: c.groupPath, tags: c.tags })) : null,
            hostValue,
            page,
            pageNewFor,
            tabUnread: false,
            ownChat,
            here, // asked in the chat of the agent, so that chat may read how it ended
            startedAt: null,
            levelText: level?.text ?? null,
            createdAt: this.#now(),
            windowKey,
            windowLevel: level?.level === 'window' ? level.text : null,
            windowMs: level?.level === 'window' ? level.windowMs : 0,
            state: 'pending',
            blocked: null,
            rec: null,
            outcome: null,
            completedAt: null,
            waiters: new Set(),
            // The answer can come when no agent waits any more: its chat gets a line at the end.
            late: Boolean(actionSpec.approval_ttl_seconds),
            approved: false,
            timer: null,
          });
          this.#saveOpen(() => this.#openRequests.add({ id: pending.id, profile, chatKey, action: actionName, createdAt: this.#now(), here }, this.#approvalEngine.sharedAskTimes()));
          this.#watchIntent(this.#actionIntents.get(pending.id));
        }
        if (ownerTurnVerified && !pending.satisfied.includes('owner-turn')) {
          this.#approvalEngine.satisfyOwnerTurn(pending.id);
        }
        if (!pending.reused) {
          const notice = this.#approvalEngine.noticeFor(pending.id, {
            base2faUrl: this.#auth2faServer?.baseUrl ?? this.#policy.transport?.tailnet_origin,
            chat: ownChat ? { key: ownChat, profile } : null,
            moved: dayFull ? { profile, why: 'day-full' } : null,
          });
          this.emitNotice({ type: 'approval-required', ...notice, approvalId: pending.id });
        }
        const updated = this.#approvalEngine.getPending(pending.id);
        const pendingAudit = {
          op: 'action-run',
          caller: 'agent',
          profile,
          target: actionName,
          approval: gates.join('+'),
          verdict: pending.reused ? 'approval_reused' : 'approval_required',
          ...(pending.reused ? {} : { request: this.#requestAuditText(pending.id, actionSpec, cleanArgs, candidates, hostValue, page) }),
        };
        if (pending.reused) {
          this.#recordThrottledAudit('action-run:approval_reused', pendingAudit);
        } else {
          this.#recordPostMutationAudit(pendingAudit);
        }
        return {
          status: 202,
          json: {
            ok: false,
            status: 'approval_required',
            approvalId: pending.id,
            required: updated.required,
            satisfied: updated.satisfied,
            hasNoticeChannel: this.#hasNoticeChannel(),
            runsOnApproval: true,
            ...(this.#actionIntents.get(pending.id)?.ownChat ? { asksInChat: true } : {}),
            ...(actionSpec.approval_ttl_seconds ? { expiresAt: updated.expiresAt, ...(this.#actionIntents.get(pending.id)?.here ? { resultInChat: true } : {}) } : {}),
          },
        };
      }

      // An approval id this broker holds no waiting request for (created another way).
      const existing = this.#approvalEngine.getPending(approvalId);
      if (!existing) {
        return { status: 403, json: { ok: false, error: `unknown approval id: ${approvalId}` } };
      }
      if (ambiguous || existing.choices || page) {
        // It binds the arguments only, not the entry the owner picks or the page the owner saw.
        return { status: 409, json: { ok: false, error: 'this approval picks an entry or a page; wait on the original request' } };
      }
      if (gates.includes('owner-turn') && !existing.satisfied.includes('owner-turn')) {
        const turnRes = await checkOwnerTurnNow();
        if (!turnRes.ok) {
          this.#recordThrottledAudit('action-run:owner-turn-denied', {
            op: 'action-run',
            caller: 'agent',
            profile,
            target: actionName,
            approval: gates.join('+'),
            verdict: 'denied',
            detail: turnRes.reason,
          });
          return { status: 403, json: { ok: false, error: turnRes.reason } };
        }
        try {
          this.#approvalEngine.satisfyOwnerTurn(approvalId);
        } catch (err) {
          return { status: 403, json: { ok: false, error: err.message } };
        }
      }

      const capBeforeConsume = this.#checkRunCapacity(profile);
      if (capBeforeConsume) return capBeforeConsume;
      const rateBeforeConsume = this.#checkRunRateLimit(profile, { record: false });
      if (rateBeforeConsume) return rateBeforeConsume;

      try {
        this.#approvalEngine.consumeApproval(approvalId, {
          kind: 'action',
          action: actionName,
          target: actionName,
          profile,
          chatKey,
          argHash: hashActionArgs(cleanArgs),
          scriptHash: actionSpec.sha256,
          requiredGates: gates,
        });
      } catch (err) {
        this.#recordThrottledAudit('action-run:approval-denied', {
          op: 'action-run',
          caller: 'agent',
          profile,
          target: actionName,
          approval: gates.join('+'),
          verdict: 'denied',
          detail: err.message,
        });
        return { status: 403, json: { ok: false, error: err.message } };
      }
    }

    const started = await this.#startActionRun({
      profile,
      chatKey,
      actionName,
      actionSpec,
      cleanArgs,
      gatesLabel,
      entryUuid: candidates ? candidates[0].uuid : null,
      entryTitle: candidates ? candidates[0].title : null,
      entryInfo: candidates ? this.#entryAuditInfo(candidates[0], hostValue, null, page) : '',
      pageUrl: page?.url ?? '',
      touchUnlock: !viaWindow && !(level?.level === 'none'),
    });

    if (started.error) return started.error;
    const rec = started.rec;

    if (body?.waitMs === undefined) {
      const outcome = await rec.donePromise;
      this.#runs.delete(rec.id);
      return outcome;
    }

    const waitMs = parseWaitMs(body.waitMs, 0);
    const settled = await Promise.race([
      rec.donePromise.then(() => true),
      new Promise((resolveWait) => {
        const t = setTimeout(() => resolveWait(false), waitMs);
        t.unref?.();
      }),
    ]);
    if (settled) {
      const outcome = rec.outcome;
      this.#runs.delete(rec.id);
      return outcome;
    }
    return {
      status: 202,
      json: {
        ok: true,
        status: 'running',
        runId: rec.id,
        action: actionName,
      },
    };
  }

  /** Start one approved (or approval-free) run. Returns { rec } or { error: { status, json } }. */
  async #startActionRun({ profile, chatKey, actionName, actionSpec, cleanArgs, gatesLabel, entryUuid, entryTitle = null, entryInfo = '', pageUrl = '', touchUnlock = true }) {
    const capErr = this.#checkWebLogins(actionSpec, profile) ?? this.#checkRunCapacity(profile);
    if (capErr) return { error: capErr };
    const rateErr = this.#checkRunRateLimit(profile);
    if (rateErr) return { error: rateErr };
    // A run with no fresh owner approval (window or none) must not keep the vault from relocking.
    if (touchUnlock) this.#unlockManager.touch();

    let daemonUid;
    try {
      daemonUid = this.#resolveDaemonUid();
    } catch (err) {
      return { error: { status: 403, json: { ok: false, error: err.message } } };
    }

    const runId = randomBytes(16).toString('hex');
    try {
      this.#audit?.record({
        op: 'action-start',
        caller: 'agent',
        profile,
        target: actionName,
        approval: gatesLabel,
        verdict: 'starting',
        detail: entryInfo ? `${runId} ${entryInfo}` : runId,
      });
    } catch {
      return {
        error: {
          status: 503,
          json: { ok: false, error: 'audit log write failed; refusing to execute action' },
        },
      };
    }

    const rec = {
      id: runId,
      profile,
      chatKey,
      action: actionName,
      createdAt: this.#now(),
      completedAt: null,
      outcome: null,
      donePromise: null,
    };

    let entrySecrets = null;
    if (actionSpec.entry_arg !== null && actionSpec.entry_arg !== undefined) {
      const read = this.#vault.isUnlocked()
        ? this.#readEntryRefs(actionSpec, { uuid: entryUuid, aliases: this.#hostAliases(actionSpec, entryTitle), pageUrl })
        : { ok: false, status: 423, error: VAULT_LOCKED_ERROR, reason: 'vault locked' };
      if (!read.ok) {
        try {
          this.#audit?.record({
            op: 'action-run', caller: 'agent', profile, target: actionName, approval: gatesLabel,
            verdict: 'error', detail: `${runId}: vault entry refused at run time: ${read.reason ?? 'refused'}`,
          });
        } catch (err) {
          // Intent audit row already recorded.
          logMetadataOnly('core', 'action-run-audit-failed', err);
        }
        return { error: { status: read.status, json: { ok: false, error: read.error } } };
      }
      entrySecrets = read.map;
      if (actionSpec.builtin) {
        // It may wait for another login: its values are read when its turn comes.
        for (const b of entrySecrets.values()) zeroBuffer(b);
        entrySecrets = null;
      }
    }

    rec.donePromise = (async () => {
      try {
        if (actionSpec.builtin) {
          const result = await this.#webLogin({ profile, actionSpec, uuid: entryUuid, title: entryTitle, pageUrl });
          try {
            this.#audit?.record({
              op: 'action-run', caller: 'agent', profile, target: actionName, approval: gatesLabel,
              verdict: result.ok ? 'ok' : 'failed', detail: result.ok ? `${runId}${result.confirmed ? '' : ' not confirmed'}` : `${runId} ${result.error}`,
            });
          } catch (err) {
            // Intent audit row already recorded before execution.
            logMetadataOnly('core', 'action-run-audit-failed', err);
          }
          rec.outcome = { status: 200, json: result };
          return rec.outcome;
        }
        const result = await runPinnedAction({
          actionName,
          action: actionSpec,
          args: cleanArgs,
          ...(entrySecrets ? { secretsMap: entrySecrets } : {}),
          vault: this.#vault,
          runnerConfig: this.#policy.runner,
          stagingRoot: this.#stagingRoot,
          enforceRootOwnership: this.#enforceRootOwnership,
          enforceDistinctRunnerUid: this.#enforceDistinctRunnerUid,
          allowSameUidFallback: this.#allowSameUidFallback,
          allowNoCgroup: this.#allowNoCgroup,
          forbiddenRunnerUids: daemonUid ? [daemonUid] : [],
          onSecurityAlert: (alert) => this.emitNotice(alert),
        });
        try {
          this.#audit?.record({
            op: 'action-run',
            caller: 'agent',
            profile,
            target: actionName,
            approval: gatesLabel,
            verdict: result.timedOut ? 'timeout' : result.exitCode === 0 ? 'ok' : 'failed',
            exitCode: result.exitCode ?? undefined,
          });
        } catch (err) {
          // Intent audit row already recorded before execution.
          logMetadataOnly('core', 'action-run-audit-failed', err);
        }
        rec.outcome = {
          status: 200,
          json: {
            ok: result.exitCode === 0 && !result.timedOut,
            exitCode: result.exitCode,
            signal: result.signal,
            timedOut: result.timedOut,
            stdout: result.stdout,
            stderr: result.stderr,
            durationMs: result.durationMs,
          },
        };
      } catch (err) {
        try {
          this.#audit?.record({
            op: 'action-run',
            caller: 'agent',
            profile,
            target: actionName,
            approval: gatesLabel,
            verdict: 'error',
            detail: err?.message || 'action execution failed',
          });
        } catch (err) {
          // Intent audit row already recorded.
          logMetadataOnly('core', 'action-run-audit-failed', err);
        }
        rec.outcome = err?.code === 'PIN_MISMATCH'
          ? { status: 409, json: { ok: false, error: SCRIPT_CHANGED_ERROR } }
          : { status: 500, json: { ok: false, error: 'action execution failed' } };
      } finally {
        if (entrySecrets) {
          for (const b of entrySecrets.values()) zeroBuffer(b);
          entrySecrets.clear();
        }
        rec.completedAt = this.#now();
      }
      return rec.outcome;
    })();

    this.#runs.set(runId, rec);
    return { rec };
  }

  /** The rule of entry-select.mjs for one entry, action and page host, from the CURRENT policy. */
  #levelForLogin(actionName, actionSpec, c, host) {
    const title = String(c.title ?? '').normalize('NFC');
    const all = this.#policy.host_aliases;
    return levelForLogin({
      levels: this.#policy.approval_levels ?? null, moneyHosts: this.#policy.money_hosts ?? null, actionName, approval: actionSpec.approval,
      candidate: c, aliases: all && Object.hasOwn(all, title) ? all[title] : [], pageHost: host, fit: host ? this.#hostFit(actionSpec, c, host) : 'own',
    });
  }

  /**
   * Gates for one request from the CURRENT policy. Several candidates need the ask gate (a pick).
   * A page that is new for the entry, a login script that does not check the page, and a money login in a
   * policy without approval_levels always need the owner (mustAsk). `weak`: see levelForLogin.
   */
  #gatesFor(actionName, actionSpec, candidates, host, pageNew) {
    const levels = this.#policy.approval_levels ?? null;
    let level = null;
    let weak = false;
    let money = false;
    let mustAsk = pageNew || Boolean(candidates && ['unchecked', 'unknown'].includes(pageCheckState(actionSpec)));
    if (candidates) {
      for (const c of candidates) {
        const own = this.#levelForLogin(actionName, actionSpec, c, host);
        level = stricterLevel(level, own.level);
        weak ||= own.weak;
        money ||= own.money;
        if (!levels && own.asksEachTime) mustAsk = true;
      }
    } else if (levels) {
      level = resolveApprovalLevel(levels, actionName, null);
      if (level && actionSpec.approval.includes('ask-2fa') && !Object.hasOwn(levels.actions, actionName)) {
        level = stricterLevel(level, parseApprovalLevel('2fa'));
      }
    }
    let gates = level ? gatesForLevel(level, actionSpec.approval) : [...actionSpec.approval];
    const ambiguous = Boolean(candidates && candidates.length > 1);
    if (ambiguous) {
      if (gates.includes('ask-2fa')) return { ambiguous2fa: true, gates, level, ambiguous, weak, money };
    }
    if ((ambiguous || mustAsk) && !gates.includes('ask') && !gates.includes('ask-2fa')) {
      gates = gates.includes('owner-turn') ? ['owner-turn', 'ask'] : ['ask'];
    }
    return { gates, level, ambiguous, ambiguous2fa: false, mustAsk, weak, money };
  }

  /**
   * The profile's own approval chat for this request, or null: the owner's private chat. Others can read that chat, so
   * a bank, card or broker, a 2FA, and everything that is not certain stay private.
   */
  #ownApprovalChat({ profile, actionName, actionSpec, cleanArgs, candidates, gateInfo, host }) {
    const chat = getProfilePolicy(this.#policy, profile)?.approval_chat;
    if (!chat || gateInfo.money || !gateInfo.gates.includes('ask') || gateInfo.gates.includes('ask-2fa')) return null;
    if (!candidates && actionSpec.money_in_approval_chat) return chat;
    const moneyHosts = this.#policy.money_hosts ?? null;
    const moneyTags = this.#policy.approval_levels?.money_tags;
    const decoded = cleanArgs.map((a) => { try { return decodeURIComponent(a); } catch { return ''; } });
    // A plain action has no entry that says what it is for: its names and arguments may.
    const words = [actionName, ...actionSpec.secrets, ...cleanArgs, ...decoded].flatMap((s) => s.split(/[^\p{L}\p{N}.-]+/u));
    if (words.some((w) => isMoneyHost(w.replace(/^[.-]+/, ''), moneyHosts))) return null;
    const aliasesOf = (title) => {
      const all = this.#policy.host_aliases;
      const t = String(title ?? '').normalize('NFC');
      return all && Object.hasOwn(all, t) ? all[t] : [];
    };
    try {
      for (const ref of actionSpec.secrets) {
        if (parseEntryRef(ref)) continue;
        const stored = this.#vault.listEntryCandidates?.({ title: parseSecretRef(ref).entryName }) ?? [];
        if (stored.some((c) => hasMoneyTag(c, moneyTags) || isMoneyLogin(c, { aliases: aliasesOf(c.title), moneyHosts }))) return null;
      }
    } catch {
      return null;
    }
    // An entry with no site at all can be a bank too.
    if (candidates && !host && candidates.some((c) => !entryUrlHost(c.url) && !c.angeliaHosts && aliasesOf(c.title).length === 0)) return null;
    return chat;
  }

  /**
   * Angelia started again: it cannot take a swipe on a message from before, and such a message has no code. So each
   * open request that was asked in a profile's own chat is asked again in the private chat. One that still waits in the
   * queue was not sent, and goes out as usual.
   */
  /** The plugin could not ask this request in the profile's own chat: that chat has not seen it. */
  #askedInPrivate(id) {
    const intent = typeof id === 'string' ? this.#actionIntents.get(id) : null;
    if (!intent?.ownChat) return;
    intent.ownChat = null;
    intent.here = false;
    this.#approvalEngine.notShared(id);
    this.#saveOpen(() => this.#openRequests.notHere(id, this.#approvalEngine.sharedAskTimes()));
  }

  #askAgainInPrivate() {
    const waiting = new Set(this.#daemonNotices.map((n) => n.approvalId));
    for (const intent of this.#actionIntents.values()) {
      if (!intent.ownChat || waiting.has(intent.id) || this.#approvalEngine.getPending(intent.id)?.status !== 'pending') continue;
      intent.ownChat = null;
      const notice = this.#approvalEngine.noticeFor(intent.id, { moved: { profile: intent.profile, why: 'restart' } });
      this.emitNotice({ type: 'approval-required', ...notice, approvalId: intent.id });
    }
  }

  /** A request with the owner's yes that has not run, for the same arguments and page. */
  #approvedIntentFor({ profile, chatKey, actionName, argHash, scriptHash, pageKey }) {
    for (const intent of this.#actionIntents.values()) {
      if (intent.state !== 'pending' && intent.state !== 'starting') continue;
      if (intent.profile !== profile || intent.chatKey !== chatKey || intent.actionName !== actionName || intent.argHash !== argHash ||
        intent.scriptHash !== scriptHash || intent.page?.key !== pageKey) continue;
      const ap = this.#approvalEngine.getPending(intent.id);
      if (ap?.status === 'approved' && this.#now() <= ap.expiresAt) return intent;
    }
    return null;
  }

  /** Start the next waiting tab reads: MAX_TAB_READS in all, one per profile, profiles in turn. */
  #nextTabReads() {
    while (this.#tabReaders.size < MAX_TAB_READS) {
      let next = null;
      for (const w of this.#tabReadQueue) {
        if (this.#tabReaders.has(w.profile)) continue;
        if (!next || (this.#tabReadTurns.get(w.profile) ?? 0) < (this.#tabReadTurns.get(next.profile) ?? 0)) next = w;
      }
      if (!next) return;
      this.#tabReadQueue.splice(this.#tabReadQueue.indexOf(next), 1);
      this.#tabReaders.add(next.profile);
      this.#tabReadTurns.set(next.profile, ++this.#tabReadTurn);
      next.start();
    }
  }

  async #readTabInTurn(profile, tab) {
    await new Promise(/** @param {(value?: any) => void} resolve */ (resolve, reject) => {
      const waiter = { profile, start: () => { clearTimeout(timer); resolve(); } };
      const timer = setTimeout(() => {
        this.#tabReadQueue.splice(this.#tabReadQueue.indexOf(waiter), 1);
        reject(new Error('too many tab reads are waiting'));
      }, this.#tabReadWaitMs);
      this.#tabReadQueue.push(waiter);
      this.#nextTabReads();
    });
    try {
      return await this.#readTabUrl(tab);
    } finally {
      this.#tabReaders.delete(profile);
      this.#nextTabReads();
    }
  }

  /** A profile may have one website login that runs and one that waits, so it cannot hold up the others for long. */
  #checkWebLogins(actionSpec, profile) {
    if (!actionSpec.builtin || (this.#webLoginCount.get(profile) ?? 0) < 2) return null;
    return { status: 429, json: { ok: false, error: 'this profile already has a login that runs and one that waits; try again when one of them has ended' } };
  }

  /** One login by the service, after the ones that already wait. Remembers who may list the session. */
  async #webLogin({ profile, actionSpec, uuid, title, pageUrl }) {
    const before = this.#webLoginTail;
    const policy = this.#policy;
    const count = (n) => { const c = (this.#webLoginCount.get(profile) ?? 0) + n; if (c > 0) this.#webLoginCount.set(profile, c); else this.#webLoginCount.delete(profile); };
    count(1);
    const login = (async () => {
      await before;
      if (this.#shuttingDown) return { ok: false, error: 'login_service_failed' };
      // The wait can take minutes: what was true at the yes must still be true.
      if (this.#policy !== policy) return { ok: false, error: 'the policy changed while this login waited; ask again' };
      return this.#webLoginNow({ actionSpec, uuid, title, pageUrl });
    })();
    this.#webLoginTail = login.catch(() => {});
    try {
      const result = await login;
      this.#dropEndedWebSessions(this.#now());
      if (result.ok) this.#webSessions.set(result.session, { profile, host: new URL(pageUrl).hostname, expiresAt: this.#now() + result.expiresInMs });
      return result;
    } finally {
      count(-1);
    }
  }

  async #webLoginNow({ actionSpec, uuid, title, pageUrl }) {
    if (!this.#vault.isUnlocked()) return { ok: false, error: VAULT_LOCKED_ERROR };
    const entry = this.#vault.listEntryCandidates().find((c) => c.uuid === uuid);
    const read = entry && this.#hostFit(actionSpec, entry, isValidHostArg(new URL(pageUrl).hostname))
      ? this.#readEntryRefs(actionSpec, { uuid, aliases: this.#hostAliases(actionSpec, title), pageUrl }) : null;
    if (!read?.ok) return { ok: false, error: ENTRY_UNUSABLE_ERROR };
    try {
      const { codesUsedUntil, ...result } = await runWebLogin({
        secrets: read.map, title, pageUrl, socketPath: this.#loginSocket, now: this.#now, request: this.#loginRequest, codesUsedUntil: this.#codesUsedUntil.get(uuid) ?? 0,
      });
      for (const [k, until] of this.#codesUsedUntil) if (until <= this.#now()) this.#codesUsedUntil.delete(k);
      if (codesUsedUntil > this.#now()) this.#codesUsedUntil.set(uuid, codesUsedUntil);
      return result;
    } finally {
      for (const b of read.map.values()) zeroBuffer(b);
    }
  }

  #dropEndedWebSessions(t) {
    for (const [id, s] of this.#webSessions) if (s.expiresAt <= t) this.#webSessions.delete(id);
  }

  /**
   * The signed-in browsers that this profile asked for. The id is what opens a session, so another profile
   * never gets it here. The CLI asks the service which of them are still open.
   */
  async #handleAgentSessions(body) {
    const profile = typeof body?.profile === 'string' ? body.profile : '';
    const auth = await this.#authenticateChatCaller(profile, body);
    if (!auth.ok) {
      this.#recordThrottledAudit('agent-sessions:denied', { op: 'agent-sessions', caller: 'agent', profile: profile || '(none)', verdict: 'denied', detail: auth.reason });
      return { status: auth.status, json: { ok: false, error: auth.reason } };
    }
    const t = this.#now();
    this.#dropEndedWebSessions(t);
    const own = [...this.#webSessions].filter(([, s]) => s.profile === profile);
    return { status: 200, json: { ok: true, sessions: own.map(([id, s]) => ({ id, host: s.host, expiresInMs: s.expiresAt - t })) } };
  }

  /** The page the tab is on now, read by the broker itself; the agent only names the tab. On Linux: the page address that it names. */
  async #readLoginPage(profile, actionSpec, cleanArgs, host) {
    const no = (status, error) => ({ ok: false, status, error });
    if ((actionSpec.url_arg ?? null) !== null) {
      // Nothing is open yet. The service opens exactly this address, and compares it again just before the fill.
      const named = parseLoginAddress(cleanArgs[actionSpec.url_arg]);
      return named.ok ? named : no(400, named.error);
    }
    const tab = cleanArgs[actionSpec.tab_arg];
    if (!TAB_ID_RE.test(tab ?? '')) return no(400, `the tab id (argument [${actionSpec.tab_arg + 1}]) must be a number`);
    if (!this.#readTabUrl) return no(400, 'this broker cannot read the page of a browser tab on this system');
    let raw;
    try {
      const readKey = `${profile}\0${tab}`;
      let read = this.#tabReads.get(readKey);
      if (!read) {
        read = this.#readTabInTurn(profile, tab).finally(() => this.#tabReads.delete(readKey));
        this.#tabReads.set(readKey, read);
      }
      raw = await read;
    } catch (err) {
      logMetadataOnly('core', 'tab-read-failed', err);
      return { ...no(503, 'Chrome did not say which page the tab is on; try again'), unread: true };
    }
    const page = parseLoginPage(raw);
    if (!page.ok) return no(409, `${page.error}; open the login page in the tab first`);
    if (page.host !== host && page.host !== `www.${host}`) return no(409, 'the tab is not on the given site host; open the login page in the tab first');
    return page;
  }

  /** The owner saw this page and said yes. A failed save only means it asks again after a restart. */
  #rememberPage(entry, actionName, page) {
    try {
      if (!this.#loginPages.remember(entry.uuid, entry.title, actionName, page)) return;
    } catch (err) {
      logMetadataOnly('core', 'login-page-save-failed', err);
      this.emitNotice({ type: 'login-page-save-failed', text: 'Secrets: an approved login page could not be saved. After a restart it asks again.' });
    }
    this.#recordPostMutationAudit({
      op: 'login-page', caller: 'owner', target: actionName, verdict: 'approved', detail: this.#entryAuditInfo(entry, page.host, null, page),
    }, { nonCritical: true });
  }

  /** Owner-only list of approved login pages (/secret pages ...). */
  #handleOwnerPages(body) {
    if (body?.op === 'list') return { status: 200, json: { ok: true, pages: this.#loginPages.list() } };
    if (body?.op !== 'forget' || !/^(?:all|[0-9a-f]{12})$/.test(body?.id ?? '')) {
      return { status: 400, json: { ok: false, error: 'give the 12-character page id, or all' } };
    }
    let forgotten = 0;
    let error = null;
    try {
      forgotten = this.#loginPages.forget(body.id);
    } catch (err) {
      logMetadataOnly('core', 'login-page-save-failed', err);
      error = 'the page is forgotten now, but the list could not be saved: it comes back after a restart';
    }
    this.#recordPostMutationAudit({
      op: 'owner-pages', caller: body.ownerId, target: body.id, verdict: error ? 'failed' : 'ok', detail: error ?? `${forgotten} forgotten`,
    }, { nonCritical: true });
    return error ? { status: 500, json: { ok: false, error } } : { status: 200, json: { ok: true, forgotten } };
  }

  #entryAuditInfo(c, host, choice, page = null) {
    const cut = (v) => JSON.stringify(String(v ?? '')).slice(0, 48);
    return `entry=${cut(c.title)} user=${cut(c.userName)}${host ? ` host=${host}` : ''}${page ? ` page=${page.id}` : ''}${choice ? ` choice=${choice}` : ''}`;
  }

  #windowKey(profile, actionName, entry, cleanArgs, actionSpec, host) {
    // Per entry and profile for an entry action (tab ids change); per exact arguments otherwise.
    // A host that is not the entry's own (a subdomain, an alias) has its own window: the owner
    // approved that one page host, not every host below the site.
    const scope = entry && host && this.#hostFit(actionSpec, entry, host) !== 'own' ? `\0h:${host}` : '';
    return entry ? `${profile}\0${actionName}\0e:${entry.uuid}${scope}` : `${profile}\0${actionName}\0a:${hashActionArgs(cleanArgs)}`;
  }

  /** What the approval message says about one run (approval-text.mjs puts it into words). */
  #approvalView({ actionName, actionSpec, cleanArgs, candidates, gateInfo, pageHost, page, pageNew }) {
    const { level, weak } = gateInfo;
    // Text from the vault: one line, no invisible or direction characters, and no ` that opens a code block.
    const show = (s) => (hasForbiddenDisplayChar(String(s)) ? '(unusual characters hidden)' : String(s).replaceAll('`', "'"));
    // The entry, the tab and the address are in the message already. Any other argument is not, so it is shown.
    const check = candidates ? pageCheckState(actionSpec) : 'none';
    const unchecked = check === 'unchecked' || check === 'unknown';
    const known = this.#shownArgPositions(actionSpec);
    const args = cleanArgs.map((a, i) => ({ n: i + 1, text: a }))
      .filter((a) => !known.includes(a.n - 1) && !(check === 'unchecked' && TAB_ID_RE.test(a.text)));
    if (!candidates) {
      const scope = level?.level === 'window' ? { type: 'window', ms: level.windowMs, command: true } : { type: 'once' };
      return { type: 'run', args, scope };
    }
    const several = candidates.length > 1;
    const count = (list, c, keys) => list.filter((x) => keys.every((k) => (x[k] ?? '') === (c[k] ?? ''))).length;
    let sameTitle = candidates;
    if (!several) {
      try {
        sameTitle = this.#vault.listEntryCandidates({ title: candidates[0].title });
      } catch { /* the user name is then shown only when several entries fit */ }
    }
    const sites = candidates.map((c) => entryUrlHost(c.url));
    const entries = candidates.map((c, i) => ({
      title: show(c.title),
      user: c.userName && (several || sameTitle.length > 1) ? show(c.userName) : '',
      group: c.groupPath && count(sameTitle, c, ['title', 'userName']) > 1 ? show(c.groupPath) : '',
      site: new Set(sites).size > 1 ? sites[i] : '',
    }));
    const fields = actionSpec.secrets.map((r) => parseEntryRef(r)?.fieldName);
    const login = actionSpec.builtin || fields.includes('Password');
    const type = !page && !unchecked ? 'entry' : login ? 'login' : 'otp';
    // Does the same login ask again once this page is approved? The same rule, for the entry the owner picks.
    const free = pageNew && !unchecked && candidates.some((c) => {
      const next = this.#gatesFor(actionName, actionSpec, [c], pageHost, false);
      return next.level?.level !== 'window' && !next.gates.includes('ask') && !next.gates.includes('ask-2fa');
    });
    let scope = { type: 'once' };
    if (free) {
      scope = { type: 'free' };
    } else if (level?.level === 'window' && !several && !unchecked) {
      scope = { type: 'window', ms: level.windowMs, host: Boolean(pageHost) && this.#hostFit(actionSpec, candidates[0], pageHost) !== 'own', pages: Boolean(page) };
    }
    return {
      type,
      host: page?.host ?? pageHost ?? (several ? null : entryUrlHost(candidates[0].url) || null),
      args,
      entries,
      page: page ? pageForMessage(page, { isNew: pageNew, full: Boolean(actionSpec.builtin), isTopLevel: isTopLevelDomain }) : null,
      check,
      weakLevel: weak && level ? level.text : null,
      scope: actionSpec.builtin ? { ...scope, browserMs: WEB_SESSION_MS } : scope,
    };
  }

  /** Arguments that the message and the audit text show in another form. */
  #shownArgPositions(actionSpec) {
    return [actionSpec.entry_arg, actionSpec.host_arg, actionSpec.url_arg, actionSpec.tab_arg].filter((n) => Number.isInteger(n));
  }

  /** For the audit log: the id of the request and what the message leaves out. Masked in login-pages.mjs. */
  #requestAuditText(approvalId, actionSpec, cleanArgs, candidates, host, page) {
    const skip = page && Number.isInteger(actionSpec.url_arg) ? [actionSpec.url_arg] : [];
    const fit = host && candidates?.length === 1 ? this.#hostFit(actionSpec, candidates[0], host) : null;
    return [
      `approvalId=${approvalId}`, `args: ${argsAuditText(cleanArgs, skip)}`, ...(fit && fit !== 'own' ? [`host fits as: ${fit}`] : []),
      ...(page ? [pageAuditText(page)] : []),
    ].join(' ');
  }

  /**
   * Entries an entry action may use: by exact title, by "title/username", or (auto) by the host.
   * With a host argument, only entries that fit it (hostFit), so a wrong host is refused before the
   * owner is asked; entries that hold the exact host win over subdomain fits. Every refusal gives
   * the same 404 text.
   */
  #selectEntryCandidates(actionSpec, entryRaw, host) {
    const miss = (reason) => ({ ok: false, status: 404, error: ENTRY_UNUSABLE_ERROR, reason });
    if (typeof this.#vault.listEntryCandidates !== 'function') {
      return { ok: false, status: 400, error: 'vault backend does not support entry-parametric actions' };
    }
    let list;
    try {
      if (entryRaw === AUTO_ENTRY) {
        list = this.#vault.listEntryCandidates();
      } else {
        list = this.#vault.listEntryCandidates({ title: entryRaw });
        const k = entryRaw.lastIndexOf('/');
        if (list.length === 0 && k > 0 && k < entryRaw.length - 1) {
          const title = entryRaw.slice(0, k).trimEnd();
          const user = entryRaw.slice(k + 1).trimStart();
          let okTitle = true;
          try {
            assertValidEntryTitle(title);
          } catch {
            okTitle = false;
          }
          if (okTitle && user) list = this.#vault.listEntryCandidates({ title }).filter((c) => c.userName === user);
        }
      }
    } catch {
      return miss('read failed');
    }
    // "auto" is the keyword: an entry with that exact title is never used.
    list = list.filter((c) => c.title !== AUTO_ENTRY);
    if (list.length === 0) return miss('not found');
    if (host) {
      const named = list;
      list = list.filter((c) => this.#hostFit(actionSpec, c, host));
      if (list.length === 0) {
        const other = named.find((c) => portThatBlocks(c.url, host));
        if (!other) return miss('host does not fit the entry');
        const port = portThatBlocks(other.url, host);
        // The owner hears why, once for each entry; the agent gets the common answer.
        if (!this.#portNoticed.has(other.uuid)) {
          this.#portNoticed.add(other.uuid);
          this.emitNotice({ type: 'entry-port', ...entryPortNotice({ title: other.title, port }) });
        }
        return miss(`the address of the entry has port ${port}, and logins work only on 443`);
      }
    }
    let usable = [];
    let lastReason = 'no usable field';
    for (const c of list) {
      const probe = this.#readEntryRefs(actionSpec, { uuid: c.uuid, aliases: this.#hostAliases(actionSpec, c.title) });
      if (probe.ok) {
        for (const b of probe.map.values()) zeroBuffer(b);
        usable.push(c);
      } else {
        lastReason = probe.reason ?? lastReason;
      }
    }
    if (usable.length === 0) return miss(lastReason);
    const exact = host ? usable.filter((c) => isExactFit(this.#hostFit(actionSpec, c, host))) : [];
    if (exact.length > 0) usable = exact;
    if (usable.length > MAX_ENTRY_CANDIDATES) return miss(`too many entries fit (${usable.length})`);
    usable.sort((a, b) => (a.title < b.title ? -1 : a.title > b.title ? 1 : a.userName < b.userName ? -1 : a.userName > b.userName ? 1 : 0));
    return { ok: true, candidates: usable };
  }

  /**
   * Entries that fit a site host, by title and user name only (never a value), for a profile that
   * may run an entry action with a host argument.
   */
  async #handleAgentMatch(body) {
    const profile = typeof body?.profile === 'string' ? body.profile : '';
    const auth = await this.#authenticateChatCaller(profile, body);
    if (!auth.ok) {
      this.#recordThrottledAudit('agent-match:denied', { op: 'agent-match', caller: 'agent', profile: profile || '(none)', verdict: 'denied', detail: auth.reason });
      return { status: auth.status, json: { ok: false, error: auth.reason } };
    }
    const profPolicy = getProfilePolicy(this.#policy, profile);
    const usable = (profPolicy?.allow_actions ?? []).filter((a) => {
      const spec = Object.hasOwn(this.#policy.actions, a) ? this.#policy.actions[a] : null;
      return spec && spec.entry_arg !== null && spec.host_arg !== null;
    });
    if (usable.length === 0) {
      this.#recordThrottledAudit('agent-match:denied', { op: 'agent-match', caller: 'agent', profile: profile || '(none)', verdict: 'denied', detail: 'no entry action with host_arg' });
      return { status: 403, json: { ok: false, error: `profile "${profile}" has no entry action with a host argument: the owner must set host_arg on the action in the policy and allow it for this profile` } };
    }
    const host = isValidHostArg(body?.host);
    if (!host) return { status: 400, json: { ok: false, error: 'a valid site host is required' } };
    if (!this.#vault.isUnlocked()) return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR, locked: true } };
    const rate = this.#checkRunRateLimit(`match:${profile}`);
    if (rate) return rate;
    if (typeof this.#vault.listEntryCandidates !== 'function') {
      return { status: 400, json: { ok: false, error: 'vault backend does not support entry matching' } };
    }
    let list;
    try {
      list = [];
      for (const c of this.#vault.listEntryCandidates()) {
        const fits = usable.map((a) => this.#hostFit(this.#policy.actions[a], c, host)).filter(Boolean);
        if (fits.length > 0) list.push({ ...c, exact: fits.some(isExactFit) });
      }
    } catch {
      return { status: 500, json: { ok: false, error: 'vault read failed' } };
    }
    // Entries that need a fresh owner approval every time (every, 2fa, money) are not listed by
    // name: only their count. The same rule as for the ask, also without approval_levels.
    const strict = (c) => usable.some((a) => this.#levelForLogin(a, this.#policy.actions[a], c, host).asksEachTime);
    const hidden = list.filter(strict).length;
    list = list.filter((c) => !strict(c));
    const total = list.length;
    const entries = list
      .sort((a, b) => Number(b.exact) - Number(a.exact) || (a.title < b.title ? -1 : a.title > b.title ? 1 : a.userName < b.userName ? -1 : a.userName > b.userName ? 1 : 0))
      .slice(0, MAX_ENTRY_CANDIDATES)
      .map((c) => ({ title: c.title, userName: c.userName }));
    this.#recordThrottledAudit('agent-match:ok', { op: 'agent-match', caller: 'agent', profile, verdict: 'ok', detail: `host=${host} ${total} listed ${hidden} not listed` });
    return { status: 200, json: { ok: true, host, entries, total, notListed: hidden, actions: usable } };
  }

  /** Owner-only policy edits from the chat (/secret policy ...): validate, write atomically, reload. */
  async #handleOwnerPolicy(body) {
    const op = typeof body?.op === 'string' ? body.op : '';
    if (op === 'show') {
      return { status: 200, json: { ok: true, summary: summarizePolicy(this.#policy) } };
    }
    if (!this.#policyPath) {
      return { status: 400, json: { ok: false, error: 'no policy file configured; edit the policy by hand' } };
    }
    const missing = op === 'set' && String(body.level ?? '').trim().toLowerCase() === '2fa' ? this.#twoFactorMissing() : null;
    if (missing) {
      return { status: 400, json: { ok: false, error: `the level 2fa cannot work here: ${TWO_FACTOR_OFF[missing].en}. "every" asks you each time` } };
    }
    return this.#oneAtATime(() => {
      const res = this.#writePolicyEdit({
        caller: body.ownerId,
        op,
        prepare: () => this.#preparePolicyEdit((text) => applyPolicyEdit(text, body), (next, edited) => {
          if (vaultCoreChanged(this.#policy.vault, next.vault)) throw new Error('a policy edit may not change the vault settings');
          assertPinsKept(this.#policy, next, edited.removedAction ?? null);
        }),
      });
      return res.ok
        ? { status: 200, json: { ok: true, changed: res.summary, summary: summarizePolicy(this.#policy) } }
        : { status: 400, json: { ok: false, error: res.error } };
    });
  }

  /** Policy edits and changes of the auto-unlock wait for each other. */
  #oneAtATime(run) {
    const next = this.#policyEditTail.then(run, run);
    this.#policyEditTail = next.catch(() => {});
    return next;
  }

  /** The edited policy, checked by `check(nextPolicy, edited)`. Nothing is written. Throws when the edit is refused. */
  #preparePolicyEdit(edit, check) {
    if (!this.#policyPath) throw new Error('no policy file configured; edit the policy by hand');
    const { bytes } = readFileSafe(this.#policyPath, { maxBytes: 256 * 1024 });
    const beforeText = bytes.toString('utf8');
    // The file must hold exactly the policy now in force: an edit must never also switch on
    // changes someone else staged in the file (Mode A: a same-user agent can write it).
    let onDisk;
    try {
      onDisk = parseAndValidatePolicy(beforeText, this.#policyLoadOpts);
    } catch {
      onDisk = null;
    }
    if (!onDisk || JSON.stringify(onDisk) !== JSON.stringify(this.#policy)) {
      throw new Error('the policy file differs from the loaded policy; review it and run reload-policy');
    }
    const edited = edit(beforeText);
    if (edited.noop) return { beforeText, edited, nextPolicy: this.#policy };
    const nextPolicy = parseAndValidatePolicy(edited.text, this.#policyLoadOpts);
    check(nextPolicy, edited);
    return { beforeText, edited, nextPolicy };
  }

  /** @returns {{ ok: boolean, summary?: string, error?: string }} */
  #writePolicyEdit({ caller, op, prepare }) {
    let edited;
    try {
      const prepared = prepare();
      edited = prepared.edited;
      if (edited.noop) return { ok: true, summary: edited.summary };
      const { beforeText, nextPolicy } = prepared;
      const st = lstatSync(this.#policyPath);
      const again = readFileSafe(this.#policyPath, { maxBytes: 256 * 1024 }).bytes.toString('utf8');
      if (again !== beforeText) throw new Error('the policy file changed during the edit; try again');
      const writeOpts = {
        mode: st.mode & 0o777,
        forbidGit: false,
        workspaceDirs: this.#policyLoadOpts?.workspaceDirs ?? [],
        rejectGroupOrWorldWritable: true,
      };
      writeFileAtomicSafe(`${this.#policyPath}.prev`, beforeText, writeOpts);
      writeFileAtomicSafe(this.#policyPath, edited.text, writeOpts);
      // The validated policy, not a fresh read of the file (it could be swapped after the rename).
      this.#policy = nextPolicy;
      // Any change of who may do what without asking starts every approval window again.
      this.#windowGrants.clear();
    } catch (err) {
      const msg = err?.code === 'EACCES' || err?.code === 'EPERM'
        ? 'the broker cannot write its policy file (Mode C: edit it as root, then reload-policy)'
        : err?.message || 'policy edit failed';
      this.#recordPostMutationAudit({ op: 'owner-policy', caller, target: op, verdict: 'failed', detail: msg }, { nonCritical: true });
      return { ok: false, error: msg };
    }
    this.#recordPostMutationAudit({ op: 'owner-policy', caller, target: op, verdict: 'ok', detail: edited.summary });
    return { ok: true, summary: edited.summary };
  }

  // ---- auto-unlock: the vault password in the login Keychain of a Mac ----

  /** The item that the policy names, or null: auto-unlock is off. */
  #policyKeychainItem() {
    const v = this.#policy.vault;
    return v?.keychain_service ? { service: v.keychain_service, account: v.keychain_account } : null;
  }

  #chatKeychainItem() {
    return chatItem(this.#policy.vault.path);
  }

  #prepareKeychainEdit(item) {
    return this.#preparePolicyEdit((text) => applyKeychainEdit(text, item), (next) => assertOnlyKeychainChanged(this.#policy, next, item));
  }

  /** The only way to a policy with other Keychain keys; a policy edit from the chat and a reload refuse them. */
  #writeKeychainEdit(caller, item) {
    return this.#writePolicyEdit({ caller, op: 'auto-unlock', prepare: () => this.#prepareKeychainEdit(item) });
  }

  async #autoUnlockState() {
    const item = this.#policyKeychainItem();
    return { on: item !== null, unlockMode: this.#unlockManager.mode, password: (await this.#keychain.has(item ?? this.#chatKeychainItem())).state };
  }

  /** First the password goes, then the policy. A stop between the two leaves a policy without its item: "off" again ends it. */
  #turnAutoUnlockOff(caller) {
    this.#dropStore.cancelByKind('auto-unlock');
    return this.#oneAtATime(async () => {
      const named = this.#policyKeychainItem();
      const own = this.#chatKeychainItem();
      let removed = false;
      // The second one is there when a power cut stopped an "on" before the policy named it.
      for (const item of named && !sameItem(named, own) ? [named, own] : [own]) {
        const r = await this.#keychain.remove(item);
        removed ||= r.seen;
        if (r.gone) continue;
        this.#recordPostMutationAudit({ op: 'auto-unlock-off', caller, target: 'vault', verdict: 'failed', detail: r.text });
        return {
          status: 409,
          json: {
            ok: false,
            error: `${r.seen ? 'the vault password is still in your Keychain' : 'the vault password can still be in your Keychain'}: ${r.text}. Unlock the Mac and send /secret auto-unlock off again. Or delete it by hand: in the app Keychain Access, delete the item "${item.service}" (account "${item.account}"), then send the command again`,
          },
        };
      }
      const res = named ? this.#writeKeychainEdit(caller, null) : { ok: true };
      this.#recordPostMutationAudit({ op: 'auto-unlock-off', caller, target: 'vault', verdict: res.ok ? 'ok' : 'failed', detail: res.ok ? (removed ? 'password deleted' : 'no password was there') : res.error });
      if (!res.ok) {
        return { status: 409, json: { ok: false, error: `the vault password is gone from your Keychain, but the policy still says "on": ${res.error}. Correct that, then send /secret auto-unlock off again` } };
      }
      this.#autoUnlock = null; // what the last start said is about the item that is gone
      return { status: 200, json: { ok: true, on: false, changed: removed || named !== null, unlocked: this.#vault.isUnlocked() } };
    });
  }

  /** The form of /secret auto-unlock on: check the password, store it, read it back, then the policy. */
  #turnAutoUnlockOn(drop, password) {
    const refuse = (error, status = 409) => {
      this.#recordPostMutationAudit({ op: 'auto-unlock-on', caller: drop.ownerId, target: 'vault', verdict: 'failed', detail: error });
      return { ok: false, status, json: { ok: false, error } };
    };
    return this.#oneAtATime(async () => {
      const lockout = this.#vaultPasswordLockout();
      if (lockout) return lockout;
      // Its own read-only copy: the vault that is in use stays as it is, open or locked.
      let probe;
      try {
        probe = createVaultFromPolicy({ vault: { ...this.#policy.vault, read_only: true } }, { workspaceDirs: this.#workspaceDirs });
        await probe.open(password);
      } catch (err) {
        return this.#vaultPasswordFailed(drop, err);
      } finally {
        probe?.lock();
      }
      this.#resetUnlockLockout();

      const named = this.#policyKeychainItem();
      const item = named ?? this.#chatKeychainItem();
      const problem = storeProblem(item, password);
      if (problem) return refuse(`auto-unlock cannot be turned on: ${problem}. Nothing was changed`, 400);
      try {
        this.#prepareKeychainEdit(item);
      } catch (err) {
        return refuse(`the policy cannot be changed: ${err?.message}. Nothing was changed`);
      }
      const before = await this.#keychain.read(item);
      try {
        if (before.state === 'unknown') return refuse(`${before.text}. Nothing was changed`);
        const stored = before.candidates.some((c) => c.equals(password));
        if (drop.inactive) return { ok: false, status: 410, json: { ok: false, error: 'this link was cancelled. Nothing was changed' } };
        // From here a cancel comes too late (drops.mjs).
        drop.submitting = true;
        if (!stored) {
          const cleared = before.state === 'found' ? await this.#keychain.remove(item) : { gone: true, text: '' };
          if (!cleared.gone) return refuse(`the old password in your Keychain cannot be replaced: ${cleared.text}`);
          const r = await this.#keychain.store(item, password);
          if (!r.ok) return refuse(`${r.text}. ${await this.#putKeychainBack(item, before)}`);
        }
        if (!named) {
          const res = this.#writeKeychainEdit(drop.ownerId, item);
          if (!res.ok) return refuse(`the policy could not be changed: ${res.error}. ${await this.#putKeychainBack(item, before)}`);
        }
      } finally {
        for (const c of before.candidates) zeroBuffer(c);
      }
      this.#autoUnlock = null;
      this.#recordPostMutationAudit({ op: 'auto-unlock-on', caller: drop.ownerId, target: 'vault', verdict: 'ok', detail: `transport=${drop.transport}` });
      this.emitNotice({
        type: 'auto-unlock',
        text: `Auto-unlock is on: the vault opens by itself after a restart.${this.#vault.isUnlocked() ? '' : ' It is locked now; /secret unlock opens it.'} To turn it off: /secret auto-unlock off.`,
      });
      return { ok: true, status: 200, json: { ok: true, status: 'auto-unlock is on' } };
    });
  }

  /** The Keychain as it was before a failed "on", and that in words. */
  async #putKeychainBack(item, before) {
    const gone = await this.#keychain.remove(item);
    if (!gone.gone) {
      const text = `The vault password can still be in your Keychain (${gone.text}): send /secret auto-unlock off`;
      this.emitNotice({ type: 'auto-unlock', text: `Auto-unlock was not turned on. ${text}.` });
      return text;
    }
    if (before.state !== 'found' || before.candidates.length === 0) return 'Nothing was changed';
    const back = await this.#keychain.store(item, before.candidates[0]);
    return back.ok ? 'Nothing was changed' : 'The old password in your Keychain is gone too: send /secret auto-unlock on again';
  }

  #notifyIntent(intent) {
    const ws = [...intent.waiters];
    intent.waiters.clear();
    for (const w of ws) w();
  }

  #finishIntent(intent, outcome) {
    if (intent.state === 'done') return;
    intent.state = 'done';
    intent.outcome = outcome;
    intent.completedAt = this.#now();
    clearTimeout(intent.timer);
    // The owner heard how it ended, so its approval is over too: the same id can never start a run.
    this.#approvalEngine.end(intent.id);
    this.#notifyIntent(intent);
    if (!intent.late) {
      this.#saveOpen(() => this.#openRequests.remove([intent.id]));
      return;
    }
    // Nobody may ever fetch it, so it must not count as an uncollected run.
    if (intent.rec) this.#runs.delete(intent.rec.id);
    const kept = [...this.#actionIntents.values()].filter((x) => x.late && x.state === 'done' && x.profile === intent.profile)
      .sort((a, b) => a.completedAt - b.completedAt);
    for (const x of kept.slice(0, -MAX_LATE_RESULTS_PER_PROFILE)) this.#actionIntents.delete(x.id);
    this.emitNotice({
      type: 'request-ended',
      ...requestEndNotice({ action: intent.actionName, ref: requestRef(intent.id), how: this.#howEnded(intent), exitCode: outcome.json?.exitCode ?? null, profile: intent.here ? null : intent.profile }),
      // `here` false: the chat of the agent may read it only when it is the owner's private chat, which the plugin knows.
      post: { key: intent.chatKey, profile: intent.profile, here: intent.here },
      endOf: [intent.id],
    });
  }

  /** The one answer for every vault entry that cannot be asked about. At the limit of the profile's own chat it says so, for a miss too. */
  #entryUnusable(profile) {
    // After the limit of a day an entry that is there is asked in private, so a miss gets the usual answer.
    const limit = getProfilePolicy(this.#policy, profile)?.approval_chat && !this.#approvalEngine.sharedDayFull(profile) ? this.#approvalEngine.sharedLimit(profile) : null;
    return limit ? { status: 429, json: { ok: false, error: limit } } : { status: 404, json: { ok: false, error: ENTRY_UNUSABLE_ERROR } };
  }

  /** The end of a request in one word of requestEndNotice. */
  #howEnded({ outcome: { status, json }, approved, rec }) {
    if (status === 200) return json.ok ? 'done' : json.timedOut ? 'timeout' : 'failed';
    if (json.status === 'denied') return 'denied';
    if (status === 410) return approved ? 'unused' : 'expired';
    if (status === 423) return 'locked';
    if (status === 409) return 'changed';
    return rec ? 'unknown' : 'not-run';
  }

  /** After a failed write a restart cannot name the request: the owner hears it once. @returns {boolean} is it on disk? */
  #saveOpen(change) {
    try {
      change();
      this.#openRequestsUnsaved = false;
      return true;
    } catch (err) {
      logMetadataOnly('core', 'open-requests-save-failed', err);
      if (this.#openRequestsUnsaved) return false;
      this.#openRequestsUnsaved = true;
      this.emitNotice({ type: 'open-requests-save-failed', text: 'Secrets: the list of open requests could not be saved. After a restart of the service nobody hears which requests were lost. Until it can, no approved request runs.' });
      return false;
    }
  }

  /** These lines are out, so a restart need not say them again. */
  #linesOut(notices) {
    const ids = notices.flatMap((n) => n.endOf ?? []);
    if (ids.length > 0) this.#saveOpen(() => this.#openRequests.remove(ids));
  }

  /** Once at the start: what the broker before this one left open. A chat hears of what was asked in it; the owner's private chat, of the rest. */
  reportLostRequests() {
    const chats = new Map();
    for (const r of this.#openRequests.list()) {
      const k = r.here ? JSON.stringify([r.profile, r.chatKey]) : '';
      chats.set(k, [...(chats.get(k) ?? []), { ...r, ref: requestRef(r.id) }]);
    }
    for (const [k, all] of chats) {
      const post = k ? { key: all[0].chatKey, profile: all[0].profile, here: true } : null;
      const list = post ? all.map(({ profile: _said, ...r }) => r) : all;
      this.emitNotice({
        type: 'requests-lost',
        ...lostRequestsNotice({ waiting: list.filter((r) => !r.started), running: list.filter((r) => r.started) }),
        ...(post ? { post } : {}),
        endOf: list.map((r) => r.id),
      });
    }
  }

  /** Nobody may be waiting for this request: look again when its time ends, or soon when it could not start yet. */
  #watchIntent(intent) {
    clearTimeout(intent.timer);
    if (intent.state !== 'pending' || this.#shuttingDown) return;
    const ap = this.#approvalEngine.getPending(intent.id);
    const retry = intent.late && ap?.status === 'approved';
    const ms = retry ? START_RETRY_MS : Math.max(0, (ap?.expiresAt ?? 0) - this.#now()) + 1_000;
    intent.timer = setTimeout(() => {
      if (this.#shuttingDown) return;
      this.#refreshIntent(intent);
      const now = intent.state === 'pending' && intent.late ? this.#approvalEngine.getPending(intent.id) : null;
      if (now?.status === 'approved') void this.#onActionApproved(now);
      else this.#watchIntent(intent);
    }, ms);
    intent.timer.unref?.();
  }

  #pruneIntents() {
    const t = this.#now();
    for (const [id, intent] of this.#actionIntents.entries()) {
      if (intent.state === 'done' && t - intent.completedAt > (intent.late ? LATE_RESULT_MS : RUN_RETENTION_MS)) {
        this.#actionIntents.delete(id);
      } else if (intent.state === 'pending') {
        this.#refreshIntent(intent);
      } else if (intent.state !== 'done' && !intent.rec && t - (intent.startedAt ?? intent.createdAt) > RUN_RETENTION_MS) {
        // Started but never got a run record (should not happen): do not keep it forever.
        this.#finishIntent(intent, { status: 500, json: { ok: false, error: 'action execution failed' } });
        this.#actionIntents.delete(id);
      }
    }
  }

  #refreshIntent(intent) {
    if (intent.state !== 'pending') return;
    const ap = this.#approvalEngine.getPending(intent.id);
    if (!ap) {
      this.#finishIntent(intent, { status: 410, json: { ok: false, error: 'approval expired', status: 'expired' } });
    } else if (ap.status === 'denied') {
      this.#finishIntent(intent, { status: 403, json: { ok: false, error: 'the owner denied this request', status: 'denied' } });
    } else if (ap.status === 'expired' || (ap.status === 'approved' && this.#now() > ap.expiresAt)) {
      this.#finishIntent(intent, { status: 410, json: { ok: false, error: 'approval expired', status: 'expired' } });
    } else if (ap.status === 'locked' || ap.status === 'consumed') {
      this.#finishIntent(intent, { status: 403, json: { ok: false, error: `approval ${ap.status}`, status: ap.status } });
    }
  }

  async #awaitActionIntent(intent, waitMsRaw, { poll = true } = {}) {
    const deadline = waitMsRaw === undefined ? Infinity : Date.now() + parseWaitMs(waitMsRaw, 0);
    let tabTried = false;
    for (;;) {
      this.#refreshIntent(intent);
      if (intent.state === 'pending') {
        const ap = this.#approvalEngine.getPending(intent.id);
        // When the tab could not be read, one new try per call: no loop on a Chrome that does not answer.
        if (ap?.status === 'approved' && !(intent.tabUnread && tabTried)) {
          await this.#onActionApproved(ap);
          tabTried = intent.tabUnread;
        }
        // Approved but the run queue is full: a polling caller keeps waiting (queued).
        if (intent.state === 'pending' && intent.blocked && !poll) return intent.blocked;
        if (intent.state === 'pending' && !poll) {
          const missing = ap ? ap.required.filter((g) => !ap.satisfied.includes(g)).join(', ') : '';
          return { status: 403, json: { ok: false, error: `approval is still pending (missing: ${missing})`, status: 'approval_pending', approvalId: intent.id } };
        }
      }
      if (intent.state === 'done') {
        this.#actionIntents.delete(intent.id);
        if (intent.rec) this.#runs.delete(intent.rec.id);
        return intent.outcome;
      }
      const remaining = deadline - Date.now();
      if (remaining <= 0 || this.#shuttingDown) {
        return {
          status: 202,
          json: intent.state === 'running'
            ? { ok: true, status: 'running', approvalId: intent.id, action: intent.actionName }
            : { ok: false, status: 'approval_pending', approvalId: intent.id, action: intent.actionName, ...(intent.blocked ? { queued: true } : {}) },
        };
      }
      await new Promise(/** @param {(value?: any) => void} resolveWait */ (resolveWait) => {
        const done = () => {
          clearTimeout(t);
          intent.waiters.delete(done);
          resolveWait();
        };
        const t = setTimeout(done, Math.min(remaining, 1000));
        t.unref?.();
        intent.waiters.add(done);
      });
    }
  }

  /** Approved by the owner (code, 2FA or owner turn): run the request on its own, once. */
  async #onActionApproved(summary) {
    if (summary?.kind !== 'action') return;
    const intent = this.#actionIntents.get(summary.id);
    if (!intent || intent.state !== 'pending') return;
    intent.state = 'starting';
    intent.approved = true;
    intent.startedAt = this.#now();
    try {
      await this.#runApprovedIntent(intent, summary);
    } catch (err) {
      logMetadataOnly('core', 'approved-run-failed', err);
      this.#finishIntent(intent, { status: 500, json: { ok: false, error: 'action execution failed' } });
    }
  }

  async #runApprovedIntent(intent, summary) {
    const fail = (status, error) => this.#finishIntent(intent, { status, json: { ok: false, error } });
    const changed = () => fail(409, 'the policy or the vault entry changed after the request; ask again');
    // Not now: keep the approval (status "approved") for a later try. Nothing is consumed.
    const putBack = (blocked) => {
      intent.state = 'pending';
      intent.blocked = blocked;
      this.#notifyIntent(intent);
      this.#watchIntent(intent);
    };
    const busyFirst = this.#checkRunCapacity(intent.profile) ?? this.#checkRunRateLimit(intent.profile, { record: false });
    if (busyFirst) {
      putBack(busyFirst);
      return;
    }
    // First the slow part (where the tab is now), then every check in one go.
    const tabSpec = intent.page && Object.hasOwn(this.#policy.actions, intent.actionName) ? this.#policy.actions[intent.actionName] : null;
    const reads = tabSpec !== null && checksPage(tabSpec);
    const readRateErr = reads && tabSpec.tab_arg !== null ? this.#checkRunRateLimit(intent.profile, { bucket: 'tab-read\0' }) : null;
    if (readRateErr) {
      intent.tabUnread = true;
      putBack(readRateErr);
      return;
    }
    const pageNow = reads ? await this.#readLoginPage(intent.profile, tabSpec, intent.cleanArgs, intent.hostValue) : null;
    if (intent.state !== 'starting') return; // denied or ended during the read
    intent.tabUnread = pageNow?.unread === true;
    if (intent.tabUnread) {
      // Nobody knows where the tab is. A waiting caller tries again (#awaitActionIntent), within the time of the ask.
      putBack({ status: pageNow.status, json: { ok: false, error: pageNow.error } });
      return;
    }
    const actionSpec = Object.hasOwn(this.#policy.actions, intent.actionName) ? this.#policy.actions[intent.actionName] : null;
    const profPolicy = getProfilePolicy(this.#policy, intent.profile);
    if (!actionSpec || actionSpec.sha256 !== intent.scriptHash || !profPolicy?.allow_actions.includes(intent.actionName)) {
      fail(409, 'the action changed or was removed after the request; ask again');
      return;
    }
    // Everything the request was checked against must still hold under the CURRENT policy.
    try {
      validateActionArgs(intent.cleanArgs, actionSpec.allow_args);
    } catch {
      changed();
      return;
    }
    if (Boolean(intent.page) !== checksPage(actionSpec) || (intent.page && actionSpec !== tabSpec)) {
      changed();
      return;
    }
    let fresh = null;
    if (intent.candidates) {
      if (actionSpec.entry_arg === null || (actionSpec.host_arg ?? null) === null) {
        if (intent.hostValue) {
          changed();
          return;
        }
      } else if (hostOfArgs(actionSpec, intent.cleanArgs) !== intent.hostValue) {
        changed();
        return;
      }
      let all = [];
      try {
        all = this.#vault.isUnlocked() ? this.#vault.listEntryCandidates() : [];
      } catch {
        all = [];
      }
      fresh = intent.candidates.map((c) => all.find((x) => x.uuid === c.uuid) ?? null);
      if (fresh.some((c) => !c || (intent.hostValue && !this.#hostFit(actionSpec, c, intent.hostValue)))) {
        if (!this.#vault.isUnlocked()) fail(423, VAULT_LOCKED_ERROR);
        else changed();
        return;
      }
    }
    const now = this.#gatesFor(intent.actionName, actionSpec, fresh, intent.hostValue, intent.pageNewFor.length > 0);
    if (now.ambiguous2fa || now.gates.join(',') !== intent.gates.join(',') || (now.level?.text ?? null) !== intent.levelText) {
      changed();
      return;
    }
    // Hours can lie between the request and the yes. Before the next check, which reads the vault.
    if (!this.#vault.isUnlocked()) {
      fail(423, VAULT_LOCKED_ERROR);
      return;
    }
    // Asked in a chat that this request may not go to any more: the yes may come from there.
    if (intent.ownChat && this.#ownApprovalChat({ profile: intent.profile, actionName: intent.actionName, actionSpec, cleanArgs: intent.cleanArgs, candidates: fresh, gateInfo: now, host: intent.hostValue }) !== intent.ownChat) {
      changed();
      return;
    }
    // Again: another run may have started during the read.
    const busy = this.#checkWebLogins(actionSpec, intent.profile) ?? this.#checkRunCapacity(intent.profile) ?? this.#checkRunRateLimit(intent.profile, { record: false });
    if (busy) {
      putBack(busy);
      return;
    }
    intent.blocked = null;
    let entryUuid = null;
    let chosen = null;
    if (intent.candidates) {
      const idx = intent.candidates.length > 1 ? (summary.choice ?? 0) - 1 : 0;
      chosen = fresh[idx] ?? null;
      entryUuid = chosen?.uuid ?? null;
      if (!entryUuid) {
        fail(409, 'no vault entry was chosen');
        return;
      }
    }
    try {
      this.#approvalEngine.consumeApproval(summary.id, {
        kind: 'action',
        action: intent.actionName,
        target: intent.actionName,
        profile: intent.profile,
        chatKey: intent.chatKey,
        argHash: intent.argHash,
        scriptHash: intent.scriptHash,
        requiredGates: intent.gates,
      });
    } catch (err) {
      fail(403, err?.message || 'approval cannot be used');
      return;
    }
    if (intent.page) {
      // The yes is for the page in the message, also when the tab has moved on since. Only a yes for
      // a new page is remembered: a page the owner forgot while an ask was open stays forgotten.
      if (intent.pageNewFor.includes(chosen.uuid)) this.#rememberPage(chosen, intent.actionName, intent.page);
      if (!pageNow.ok || pageNow.key !== intent.page.key) {
        fail(409, pageNow.ok ? 'the tab is not on the approved page any more; nothing was filled. Open that page and ask again' : pageNow.error);
        return;
      }
    }
    intent.state = 'running';
    // Before the start: after a crash it must never read as "did not run".
    if (!this.#saveOpen(() => this.#openRequests.start(intent.id))) {
      fail(503, 'the state folder of the secrets service cannot be written, so nothing runs; tell the owner');
      return;
    }
    const started = await this.#startActionRun({
      profile: intent.profile,
      chatKey: intent.chatKey,
      actionName: intent.actionName,
      actionSpec,
      cleanArgs: intent.cleanArgs,
      gatesLabel: intent.gates.join('+'),
      entryUuid,
      entryTitle: chosen?.title ?? null,
      entryInfo: chosen ? this.#entryAuditInfo(chosen, intent.hostValue, intent.candidates.length > 1 ? summary.choice : null, intent.page) : '',
      pageUrl: pageNow?.url ?? '',
    });
    if (started.error) {
      this.#finishIntent(intent, started.error);
      return;
    }
    // The window opens only once the entry was read and the run started.
    if (intent.windowKey && intent.windowMs > 0) {
      // Keyed on how the host fits the entry now, not at the request.
      intent.windowKey = this.#windowKey(intent.profile, intent.actionName, chosen, intent.cleanArgs, actionSpec, intent.hostValue);
      const approvedAt = summary.approvedAt ?? this.#now();
      this.#windowGrants.set(intent.windowKey, {
        expiresAt: approvedAt + intent.windowMs,
        level: intent.windowLevel,
        scriptHash: intent.scriptHash,
      });
      this.#pruneWindowGrants();
      try {
        this.#audit?.record({
          op: 'approval-window', caller: 'owner', profile: intent.profile, target: intent.actionName,
          approval: intent.windowLevel, verdict: 'granted',
          detail: chosen ? this.#entryAuditInfo(chosen, intent.hostValue, null) : 'plain action',
        });
      } catch (err) {
        logMetadataOnly('core', 'window-audit-failed', err);
      }
    }
    intent.rec = started.rec;
    this.#notifyIntent(intent);
    void started.rec.donePromise.then((outcome) => this.#finishIntent(intent, outcome));
  }

  #pruneWindowGrants() {
    const t = this.#now();
    for (const [k, g] of this.#windowGrants.entries()) {
      if (g.expiresAt <= t) this.#windowGrants.delete(k);
    }
    while (this.#windowGrants.size > MAX_WINDOW_GRANTS) {
      const oldest = this.#windowGrants.keys().next().value;
      this.#windowGrants.delete(oldest);
    }
  }

  #checkRunCapacity(profile) {
    this.#pruneRuns();
    if (this.#runs.size >= MAX_RUN_RECORDS) {
      return { status: 429, json: { ok: false, error: 'too many tracked action runs; try again later' } };
    }
    let activeForProfile = 0;
    let retainedForProfile = 0;
    for (const r of this.#runs.values()) {
      if (r.profile === profile) {
        retainedForProfile++;
        if (r.outcome === null) activeForProfile++;
      }
    }
    if (activeForProfile >= MAX_ACTIVE_RUNS_PER_PROFILE) {
      return { status: 429, json: { ok: false, error: `profile "${profile}" has too many concurrent action runs` } };
    }
    if (retainedForProfile >= MAX_RUNS_PER_PROFILE) {
      return { status: 429, json: { ok: false, error: `profile "${profile}" has too many uncollected action results` } };
    }
    return null;
  }

  #pruneRuns() {
    const t = this.#now();
    for (const [id, rec] of this.#runs.entries()) {
      if (rec.completedAt !== null && t - rec.completedAt > RUN_RETENTION_MS) {
        this.#runs.delete(id);
      }
    }
  }

  async #handleAgentRunResult(body) {
    this.#pruneRuns();
    const profile = typeof body?.profile === 'string' ? body.profile : '';
    const chatKey = typeof body?.chatKey === 'string' ? body.chatKey : '';
    const runId = typeof body?.runId === 'string' ? body.runId : '';

    const auth = await this.#authenticateChatCaller(profile, body);
    if (!auth.ok) {
      this.#recordThrottledAudit('action-run-result:denied', { op: 'action-run-result', caller: 'agent', profile: profile || '(none)', verdict: 'denied', detail: auth.reason });
      return { status: auth.status, json: { ok: false, error: auth.reason } };
    }
    if (!/^[0-9a-f]{32}$/.test(runId)) {
      return { status: 400, json: { ok: false, error: 'valid runId is required' } };
    }
    const rec = this.#runs.get(runId);
    if (!rec || rec.profile !== profile || rec.chatKey !== chatKey) {
      return { status: 404, json: { ok: false, error: `unknown runId: ${runId}` } };
    }

    if (rec.outcome !== null) {
      const out = rec.outcome;
      this.#runs.delete(runId);
      return out;
    }

    const waitMs = parseWaitMs(body?.waitMs, MAX_PLUGIN_WAIT_MS);
    const settled = await Promise.race([
      rec.donePromise.then(() => true),
      new Promise((resolveWait) => {
        const t = setTimeout(() => resolveWait(false), waitMs);
        t.unref?.();
      }),
    ]);
    if (settled) {
      const out = rec.outcome;
      this.#runs.delete(runId);
      return out;
    }
    return {
      status: 202,
      json: {
        ok: true,
        status: 'running',
        runId,
        action: rec.action,
      },
    };
  }

  async handleAdminRequest(method, path, body = {}) {
    const m = String(method || 'GET').toUpperCase();

    if (m === 'GET' && path === '/admin/status') {
      return { status: 200, json: this.#adminStatusPayload() };
    }

    if (m === 'GET' && path === '/admin/list') {
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR } };
      }
      this.#unlockManager.touch();
      return { status: 200, json: { ok: true, entries: this.#vault.list() } };
    }

    if (m === 'GET' && path === '/admin/notices') {
      const drain = body?.drain === '1' || body?.drain === 'true' || body?.drain === true;
      const notices = [...this.#notices];
      if (drain) this.#notices = [];
      return { status: 200, json: { ok: true, notices } };
    }

    if (m === 'POST' && path === '/admin/set') {
      const roSet = this.#readOnlyRefusal('admin-set', 'admin');
      if (roSet) return roSet;
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR } };
      }
      if (typeof body?.value !== 'string') {
        return { status: 400, json: { ok: false, error: 'value string is required' } };
      }
      const valBuf = Buffer.from(body.value, 'utf8');
      try {
        await this.#vault.set(
          body.name,
          valBuf,
          body.notes !== undefined ? { notes: String(body.notes) } : {},
        );
        this.#unlockManager.touch();
        this.#recordPostMutationAudit({ op: 'admin-set', caller: 'admin', target: body.name, verdict: 'ok' });
        this.#scheduleAutoSync('admin-set', 'admin');
        return { status: 200, json: { ok: true, name: body.name } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      } finally {
        zeroBuffer(valBuf);
      }
    }

    if (m === 'POST' && path === '/admin/field') {
      const roField = this.#readOnlyRefusal('admin-field', 'admin');
      if (roField) return roField;
      if (!this.#vault.isUnlocked()) return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR } };
      if (typeof this.#vault.setLoginField !== 'function') return { status: 400, json: { ok: false, error: 'login fields need the kdbx vault backend' } };
      const { name, field, value } = body ?? {};
      if (typeof name !== 'string' || !name || typeof field !== 'string') return { status: 400, json: { ok: false, error: 'the entry and the field must be text' } };
      // Only fields that say where a value goes. They hold no secret, so the command may name them.
      if (field !== 'AngeliaHosts' && !Object.hasOwn(SELECTOR_FIELDS, field)) {
        return { status: 400, json: { ok: false, error: `the field must be one of: ${[...Object.keys(SELECTOR_FIELDS), 'AngeliaHosts'].join(', ')}` } };
      }
      if (typeof value !== 'string' || value.length > 300 || /\p{Cc}/u.test(value)) return { status: 400, json: { ok: false, error: 'the value must be one line of at most 300 characters' } };
      try {
        await this.#vault.setLoginField(name, field, value.trim());
        this.#unlockManager.touch();
        this.#recordPostMutationAudit({ op: 'admin-field', caller: 'admin', target: name, verdict: 'ok', detail: `${value.trim() ? 'set' : 'removed'} ${field}` });
        this.#scheduleAutoSync('admin-field', 'admin');
        return { status: 200, json: { ok: true, name, field, removed: !value.trim() } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/delete') {
      const roAdminDel = this.#readOnlyRefusal('admin-delete', 'admin');
      if (roAdminDel) return roAdminDel;
      if (!this.#vault.isUnlocked()) {
        return { status: 423, json: { ok: false, error: VAULT_LOCKED_ERROR } };
      }
      try {
        const deleted = await this.#vault.delete(body?.name);
        this.#unlockManager.touch();
        this.#recordPostMutationAudit({ op: 'admin-delete', caller: 'admin', target: body?.name, verdict: deleted ? 'ok' : 'not_found' });
        if (deleted) {
          this.#scheduleAutoSync('admin-delete', 'admin');
        }
        return { status: 200, json: { ok: true, deleted } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/sync') {
      return this.#executeVaultSync({ caller: 'admin', op: 'admin-sync' });
    }

    if (m === 'POST' && path === '/admin/rebootstrap') {
      if (!this.#syncAdapter) {
        return {
          status: 400,
          json: { ok: false, error: 'vault sync is not configured (policy.vault.sync.kind is "none")' },
        };
      }
      if (this.#vault.isUnlocked()) {
        return { status: 409, json: { ok: false, error: 'vault must be locked before rebootstrap' } };
      }
      if (this.#vault.exists()) {
        return {
          status: 409,
          json: {
            ok: false,
            error: 'local live vault already exists; move or remove it offline before rebootstrap',
          },
        };
      }
      try {
        const res = await this.#syncAdapter.bootstrapFromRemote({ force: true });
        this.#bootstrapUnlockFailureTimestamps = [];
        this.#bootstrapUnlockLockedUntil = 0;
        this.#unlockDropCreateTimestamps = [];
        this.#recordPostMutationAudit({ op: 'admin-rebootstrap', caller: 'admin', target: 'vault', verdict: 'ok' });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        const safeErr = this.#sanitizeSyncError(err);
        this.#recordPostMutationAudit(
          { op: 'admin-rebootstrap', caller: 'admin', target: 'vault', verdict: 'failed', detail: safeErr },
          { nonCritical: true },
        );
        return {
          status: err?.status === 409 ? 409 : err?.status === 504 ? 504 : 502,
          json: { ok: false, error: safeErr, ...(err?.authExpired ? { authExpired: true } : {}) },
        };
      }
    }

    if (m === 'POST' && path === '/admin/unlock') {
      if (typeof body?.passphrase !== 'string' || !body.passphrase.length) {
        return { status: 400, json: { ok: false, error: 'passphrase is required' } };
      }
      const passBuf = Buffer.from(body.passphrase, 'utf8');
      try {
        const res = await this.#unlockManager.unlock(passBuf, { create: body.create === true });
        this.#resetUnlockLockout();
        this.#recordPostMutationAudit({ op: 'admin-unlock', caller: 'admin', verdict: 'ok', ...(res.created ? { detail: 'a new vault was created' } : {}) });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        this.#recordPostMutationAudit({ op: 'admin-unlock', caller: 'admin', verdict: 'failed', detail: err.message });
        return { status: 403, json: { ok: false, error: err.message, ...(err.vaultMissing ? { vaultMissing: true } : {}) } };
      } finally {
        zeroBuffer(passBuf);
      }
    }

    if (m === 'POST' && path === '/admin/lock') {
      this.#unlockManager.lock();
      this.#recordPostMutationAudit({ op: 'admin-lock', caller: 'admin', verdict: 'ok' });
      return { status: 200, json: { ok: true, unlocked: false } };
    }

    if (m === 'POST' && path === '/admin/export-env') {
      try {
        const res = exportEnvTarget({
          policy: this.#policy,
          vault: this.#vault,
          targetName: body?.target,
          workspaceDirs: this.#workspaceDirs,
          requireWorkspaceDirs: this.#requireWorkspaceDirs,
          forbidGit: this.#forbidGit,
          lookupGroupGid: this.#lookupGroupGid,
        });
        this.#recordPostMutationAudit({ op: 'admin-export-env', caller: 'admin', target: body?.target, verdict: 'ok' });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/export-angelia-env') {
      try {
        const res = exportAngeliaEnv({
          vault: this.#vault,
          destPath: body?.destPath,
          keys: body?.keys,
          workspaceDirs: this.#workspaceDirs,
          requireWorkspaceDirs: this.#requireWorkspaceDirs,
          forbidGit: this.#forbidGit,
          targetUser: body?.targetUser ?? this.#policy.angelia_user ?? 'angelia',
          targetUid: body?.targetUid,
          targetGid: body?.targetGid,
          lookupUserIds: this.#lookupUserIds,
        });
        this.#recordPostMutationAudit({
          op: 'admin-export-angelia-env',
          caller: 'admin',
          target: Array.isArray(body?.keys) ? body.keys.join(',') : '',
          verdict: 'ok',
        });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/2fa/enroll-totp') {
      if (!this.#twoFactorStore) {
        return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      }
      const res = this.#twoFactorStore.beginTotpEnrollment({
        label: body?.label,
        issuer: body?.issuer,
      });
      this.#recordPostMutationAudit({ op: 'admin-2fa-begin-totp', caller: 'admin', verdict: 'ok' });
      return { status: 200, json: { ok: true, ...res } };
    }

    if (m === 'POST' && path === '/admin/2fa/confirm-totp') {
      if (!this.#twoFactorStore) {
        return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      }
      try {
        const res = this.#twoFactorStore.confirmTotpEnrollment({
          enrollmentId: body?.enrollmentId,
          code: body?.code,
        });
        this.#recordPostMutationAudit({ op: 'admin-2fa-confirm-totp', caller: 'admin', verdict: 'ok' });
        this.emitNotice({ type: '2fa-new-factor', ...newFactorNotice({ passkey: false, label: res.label }) });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/2fa/begin-passkey') {
      if (!this.#twoFactorStore) {
        return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      }
      try {
        const configuredOrigin = this.#policy.transport?.tailnet_origin ?? null;
        const rawOrigin = body?.origin ?? configuredOrigin;
        if (!rawOrigin) {
          throw new Error('passkey origin is required (pass --origin or set policy.transport.tailnet_origin)');
        }
        const parsedOrigin = new URL(String(rawOrigin));
        if (configuredOrigin && parsedOrigin.origin !== configuredOrigin) {
          throw new Error(
            `passkey origin (${parsedOrigin.origin}) conflicts with configured policy.transport.tailnet_origin (${configuredOrigin})`,
          );
        }
        if (!configuredOrigin && this.#auth2faServer) {
          const serverOrigin = this.#auth2faServer.effectiveOrigin;
          if (parsedOrigin.origin !== serverOrigin) {
            throw new Error(
              `passkey origin (${parsedOrigin.origin}) requires policy.transport.tailnet_origin to match Auth2faServer (${serverOrigin})`,
            );
          }
        }
        const configuredRpId = this.#policy.transport?.rp_id ?? null;
        const effectiveExpectedRpId = this.#auth2faServer?.effectiveRpId ?? configuredRpId;
        if (configuredRpId && body?.rpId && body.rpId !== configuredRpId) {
          throw new Error(
            `passkey rpId (${body.rpId}) conflicts with configured policy.transport.rp_id (${configuredRpId})`,
          );
        }
        if (this.#auth2faServer && body?.rpId && body.rpId !== effectiveExpectedRpId) {
          throw new Error(
            `passkey rpId (${body.rpId}) conflicts with Auth2faServer effective rpId (${effectiveExpectedRpId})`,
          );
        }
        const rpId = body?.rpId ?? effectiveExpectedRpId ?? parsedOrigin.hostname;
        const res = this.#twoFactorStore.beginPasskeyEnrollment({
          label: body?.label,
          origin: parsedOrigin.origin,
          rpId,
        });
        this.#recordPostMutationAudit({ op: 'admin-2fa-begin-passkey', caller: 'admin', target: res.enrollmentId, verdict: 'ok' });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    // The passkey that the page made: its state, and the yes or no of the admin who compared its id.
    if (m === 'POST' && path === '/admin/2fa/passkey-status') {
      if (!this.#twoFactorStore) return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      return { status: 200, json: { ok: true, ...this.#twoFactorStore.passkeyEnrollmentStatus(body?.enrollmentId) } };
    }

    if (m === 'POST' && path === '/admin/2fa/confirm-passkey') {
      if (!this.#twoFactorStore) return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      const enrollmentId = body?.enrollmentId;
      if (body?.accept !== true) {
        const res = this.#twoFactorStore.cancelPasskeyEnrollment(enrollmentId);
        this.#recordPostMutationAudit({ op: 'admin-2fa-enroll-passkey', caller: 'admin', target: String(enrollmentId ?? '').slice(0, 24), verdict: 'refused' });
        return { status: 200, json: { ok: true, ...res } };
      }
      try {
        const res = this.#twoFactorStore.confirmPasskeyEnrollment({ enrollmentId, credentialId: body?.credentialId });
        this.#recordPostMutationAudit({ op: 'admin-2fa-enroll-passkey', caller: 'admin', target: res.credentialId, verdict: 'ok' });
        this.emitNotice({ type: '2fa-new-factor', ...newFactorNotice({ passkey: true, label: res.label, id: res.credentialId }) });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/2fa/enroll-passkey') {
      if (!this.#twoFactorStore) {
        return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      }
      try {
        const defaultRpId = this.#policy.transport?.rp_id ??
          (this.#policy.transport?.tailnet_origin ? new URL(this.#policy.transport.tailnet_origin).hostname : null);
        const rpId = body?.rpId ?? defaultRpId;
        if (!rpId) {
          throw new Error('rpId or policy.transport.tailnet_origin is required for passkey enrollment');
        }
        const res = this.#twoFactorStore.registerPasskey({
          credentialId: body?.credentialId,
          publicKeyPem: body?.publicKeyPem,
          rpId,
          signCount: body?.signCount,
          label: body?.label,
        });
        this.#recordPostMutationAudit({ op: 'admin-2fa-enroll-passkey', caller: 'admin', target: res.credentialId, verdict: 'ok' });
        this.emitNotice({ type: '2fa-new-factor', ...newFactorNotice({ passkey: true, label: res.label, id: res.credentialId }) });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/2fa/reset-lockout') {
      if (!this.#twoFactorStore) {
        return { status: 501, json: { ok: false, error: '2FA store is not enabled' } };
      }
      const res = this.#twoFactorStore.resetLockout();
      this.#recordPostMutationAudit({ op: 'admin-2fa-reset-lockout', caller: 'admin', verdict: 'ok' });
      return { status: 200, json: { ok: true, ...res } };
    }

    if (m === 'GET' && path === '/admin/audit') {
      if (!this.#audit) return { status: 200, json: { ok: true, entries: [] } };
      return { status: 200, json: { ok: true, entries: this.#audit.tail(body?.limit ?? 50) } };
    }

    if (m === 'POST' && path === '/admin/audit/prune') {
      if (!this.#audit) return { status: 200, json: { ok: true, pruned: 0, remaining: 0 } };
      let keep = 4;
      if (body?.keep !== undefined) {
        if (!Number.isInteger(body.keep) || body.keep < 0 || body.keep > 100) {
          return { status: 400, json: { ok: false, error: 'keep must be an integer between 0 and 100' } };
        }
        keep = body.keep;
      }
      try {
        try {
          this.#audit.record({
            op: 'admin-audit-prune',
            caller: 'admin',
            verdict: 'starting',
            detail: `keep=${keep}`,
          });
        } catch (preAuditErr) {
          if (!String(preAuditErr?.message || '').includes('audit log archive limit')) {
            throw preAuditErr;
          }
        }
        const res = this.#audit.pruneArchives({ keep });
        this.#recordPostMutationAudit({
          op: 'admin-audit-prune',
          caller: 'admin',
          verdict: 'ok',
          detail: `pruned=${res.pruned} remaining=${res.remaining}`,
        });
        return { status: 200, json: { ok: true, ...res } };
      } catch (err) {
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/reload-policy') {
      if (!this.#policyPath) {
        return { status: 400, json: { ok: false, error: 'no policyPath configured for reload' } };
      }
      try {
        const nextPolicy = loadPolicy(this.#policyPath, this.#policyLoadOpts);
        const vaultChanged = vaultCoreChanged(this.#policy.vault, nextPolicy.vault);
        if (vaultChanged) {
          throw new Error(
            'vault backend, path, unlock, keyfile, cipher, kdf, group, or sync target/scope changed; broker restart is required',
          );
        }
        // A level that is new. One that was there before stays: the logins under it are refused with the reason.
        const missing = this.#twoFactorMissing();
        const before = twoFactorLevels(this.#policy);
        const added = missing ? twoFactorLevels(nextPolicy).filter((x) => !before.includes(x)) : [];
        if (added.length > 0) throw new Error(`2fa cannot work here (${added.join(', ')}): ${TWO_FACTOR_OFF[missing].en}`);
        this.#policy = nextPolicy;
        this.#windowGrants.clear();
        this.#tunnelManager?.updateConfig?.({
          tailscaleDropPort: this.#policy.transport?.tailscale_drop_port,
          tailscaleResetAll: this.#policy.transport?.tailscale_reset_all,
        });
        this.#auth2faServer?.updateConfig?.({
          origin: this.#policy.transport?.tailnet_origin ?? null,
          rpId: this.#policy.transport?.rp_id ?? null,
        });
        this.#recordPostMutationAudit({ op: 'admin-reload-policy', caller: 'admin', verdict: 'ok' });
        return { status: 200, json: { ok: true, actionsCount: Object.keys(this.#policy.actions).length } };
      } catch (err) {
        this.#recordPostMutationAudit({ op: 'admin-reload-policy', caller: 'admin', verdict: 'failed', detail: err.message });
        return { status: 400, json: { ok: false, error: err.message } };
      }
    }

    if (m === 'POST' && path === '/admin/drop/create') {
      return this.#handleDropCreate({
        caller: 'admin',
        callerId: 'admin',
        kind: body?.kind,
        target: body?.target,
        transport: body?.transport,
        ttlSeconds: body?.ttlSeconds,
        consumer: body?.consumer,
        form: body?.form ?? null,
      });
    }

    if (m === 'GET' && path === '/admin/drop/list') {
      return { status: 200, json: { ok: true, drops: this.#dropStore.listActiveMetadata() } };
    }

    if (m === 'POST' && path === '/admin/drop/cancel') {
      return this.#handleDropCancel({
        callerId: 'admin',
        id: body?.id,
        all: body?.all === true,
      });
    }

    return { status: 404, json: { ok: false, error: 'unknown admin route' } };
  }

  async startSocketServers({
    agentSocket,
    adminSocket,
    agentFd,
    adminFd,
    agentMode = 0o660,
    adminMode = 0o600,
    agentGid,
  }) {
    this.reportTwoFactor();
    const useAgentFd = Number.isInteger(agentFd) && agentFd >= 3;
    const useAdminFd = Number.isInteger(adminFd) && adminFd >= 3;
    if (!useAgentFd) safeUnlinkSocket(agentSocket, this.#enforceRootSocketParent);
    if (!useAdminFd) safeUnlinkSocket(adminSocket, this.#enforceRootSocketParent);

    const makeServer = (handler, sanitize500 = false, withPeerCred = false) => createServer((req, res) => {
      void (async () => {
        const url = new URL(req.url ?? '/', 'http://localhost');
        const body = req.method === 'GET' ? Object.fromEntries(url.searchParams) : await readJsonSocketBody(req);
        const meta = withPeerCred
          ? {
              // Read for each request (the last process that wrote on the connection), and
              // only trusted for a connection accepted after the broker first saw the
              // current daemon process (acceptedMono).
              getPeerCred: () => getAcceptedSocketPeerIdentity(req.socket),
              acceptedMono: req.socket[ACCEPTED_MONO],
              acceptedSeq: req.socket[ACCEPTED_SEQ],
              fromSocket: true,
              onClose: (fn) => req.socket.once('close', fn),
              isClosed: () => req.socket.destroyed || !req.socket.readable,
            }
          : null;
        const out = await handler(req.method, url.pathname, body, meta);
        sendSocketJson(res, out.status, out.json);
      })().catch((err) => {
        const status = err?.status ?? 500;
        const msg = sanitize500 && status >= 500 ? 'internal error' : (err?.message || 'internal error');
        sendSocketJson(res, status, { ok: false, error: msg });
      });
    });

    const agentServer = makeServer((m, p, b, meta) => this.handleAgentRequest(m, p, b, meta), true, true);
    agentServer.on('connection', (sock) => {
      sock[ACCEPTED_MONO] = this.#monoNow();
      this.#acceptSeq += 1;
      sock[ACCEPTED_SEQ] = this.#acceptSeq;
    });
    // Learn the daemon process before the first connection and keep watching it, so a new
    // daemon process is seen within about 2 s of its start.
    await this.#refreshDaemonIdentity();
    this.#identityRefreshTimer = setInterval(() => { void this.#refreshDaemonIdentity(); }, IDENTITY_REFRESH_MS);
    this.#identityRefreshTimer.unref?.();
    const adminServer = makeServer((m, p, b) => this.handleAdminRequest(m, p, b), false, false);

    const bindOne = (srv, sockPath, fd, mode, gid) => new Promise(/** @param {(value?: any) => void} resolveBind */ (resolveBind, rejectBind) => {
      if (Number.isInteger(fd) && fd >= 3) {
        try {
          const actual = getInheritedUnixSocketPath(fd);
          if (typeof actual !== 'string' || actual.length === 0) {
            rejectBind(new Error(`inherited fd ${fd} is not a bound Unix socket path`));
            return;
          }
          if (sockPath && canonicalSockPath(actual) !== canonicalSockPath(sockPath)) {
            rejectBind(new Error(`inherited fd ${fd} is bound to "${actual}", expected "${sockPath}"`));
            return;
          }
        } catch (err) {
          rejectBind(err);
          return;
        }
        srv.once('error', rejectBind);
        srv.listen({ fd }, () => resolveBind());
        return;
      }

      const prevUmask = process.umask(0o177);
      let restored = false;
      const restoreUmask = () => {
        if (!restored) {
          restored = true;
          process.umask(prevUmask);
        }
      };

      srv.once('error', (err) => {
        restoreUmask();
        rejectBind(err);
      });
      try {
        srv.listen(sockPath, () => {
          restoreUmask();
          try {
            if (gid !== undefined) {
              chownSync(sockPath, process.getuid?.() ?? -1, gid);
            }
            chmodSync(sockPath, mode);
            resolveBind();
          } catch (err) {
            rejectBind(err);
          }
        });
      } catch (err) {
        restoreUmask();
        rejectBind(err);
      }
    });

    try {
      // Socket activation (systemd) can hold connections in the listen
      // backlog while the broker is down. None of them may act as the daemon, since an
      // earlier process may have made them. Invariant: libuv accepts every pending connection
      // in one loop (until EAGAIN) on the first readable event after listen, which runs in the
      // poll phase before the setImmediate below. Every connection accepted until then gets a
      // sequence number <= the fence and is refused as the daemon (the plugin client then
      // retries once on a new connection). No time margin.
      this.#acceptFenceSeq = Number.MAX_SAFE_INTEGER;
      await bindOne(agentServer, agentSocket, useAgentFd ? agentFd : undefined, agentMode, agentGid);
      await bindOne(adminServer, adminSocket, useAdminFd ? adminFd : undefined, adminMode, undefined);
      await new Promise((r) => setImmediate(r));
      this.#acceptFenceSeq = this.#acceptSeq;
    } catch (err) {
      agentServer.close();
      adminServer.close();
      throw err;
    }

    const core = this;
    return {
      async close() {
        if (core.#identityRefreshTimer) {
          clearInterval(core.#identityRefreshTimer);
          core.#identityRefreshTimer = null;
        }
        await Promise.all([
          new Promise(/** @param {(value?: any) => void} r */ (r) => { agentServer.close(() => r()); agentServer.closeAllConnections?.(); }),
          new Promise(/** @param {(value?: any) => void} r */ (r) => { adminServer.close(() => r()); adminServer.closeAllConnections?.(); }),
        ]);
        if (core.#noticeTasks.size > 0) {
          await Promise.allSettled(Array.from(core.#noticeTasks));
        }
        if (!useAgentFd) {
          try { unlinkSync(agentSocket); } catch { /* ignore */ }
        }
        if (!useAdminFd) {
          try { unlinkSync(adminSocket); } catch { /* ignore */ }
        }
      },
    };
  }
}
