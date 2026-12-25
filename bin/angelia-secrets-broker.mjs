#!/usr/bin/env node
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { ApprovalEngine, TwoFactorStore } from '../src/broker/approvals.mjs';
import { LoginPageStore } from '../src/broker/login-pages.mjs';
import { OpenRequestStore } from '../src/broker/open-requests.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { loadPolicy } from '../src/broker/policy.mjs';
import { LOGIN_SOCKET } from '../src/login-browser/request.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { markInheritedListenFds } from '../src/broker/security/python-path.mjs';
import { ensurePrivateDir, ensureSafeStagingRoot, isInsidePath, resolveGroupGid } from '../src/broker/security/fs-safe.mjs';
import { createSyncAdapterFromPolicy, createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { UnlockManager, initVaultWithUnattendedRecovery } from '../src/broker/storage/unlock.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { TunnelManager } from '../src/broker/web/tunnels.mjs';

export function parseSystemdListenFds(env = process.env, pid = process.pid) {
  if (!env || String(env.LISTEN_PID ?? '') !== String(pid)) return null;
  const rawCount = env.LISTEN_FDS;
  if (rawCount === undefined || String(rawCount).trim() === '') return null;
  const count = Number.parseInt(String(rawCount), 10);
  if (count === 0) return null;
  if (!Number.isInteger(count) || count < 2) {
    throw new Error(`systemd socket activation requires at least 2 LISTEN_FDS (agent and admin), got "${rawCount}"`);
  }

  const names = String(env.LISTEN_FDNAMES ?? '')
    .split(':')
    .map((s) => s.trim())
    .filter(Boolean);

  if (names.length === 0) {
    throw new Error('systemd LISTEN_FDNAMES must explicitly name both agent and admin sockets (no positional fallback)');
  }

  let agentFd;
  let adminFd;
  for (let i = 0; i < count && i < names.length; i++) {
    const fd = 3 + i;
    const n = names[i];
    if (n === 'agent' || n === 'angelia-secrets-agent.socket') {
      if (agentFd !== undefined) {
        throw new Error(`duplicate systemd agent fd name in LISTEN_FDNAMES: "${n}"`);
      }
      agentFd = fd;
    } else if (n === 'admin' || n === 'angelia-secrets-admin.socket') {
      if (adminFd !== undefined) {
        throw new Error(`duplicate systemd admin fd name in LISTEN_FDNAMES: "${n}"`);
      }
      adminFd = fd;
    }
  }
  if (!Number.isInteger(agentFd) || !Number.isInteger(adminFd)) {
    throw new Error(
      `systemd LISTEN_FDNAMES must explicitly map both agent and admin sockets (got "${env.LISTEN_FDNAMES ?? ''}")`,
    );
  }
  return { agentFd, adminFd };
}

// Hardening: once the listening fds are taken, drop the LISTEN_* hand-off so no child process
// (or a later re-parse) sees it. The fds themselves are closed in action children by the
// runner's inherited-fd shim on Linux.
// Hardening: the installer may pin tailscale/cloudflared (root-owned path chain) so the root broker
// does not find them through PATH.
export function tunnelBinOptions(env = process.env) {
  const out = {};
  for (const [key, opt] of [['ANGELIA_SECRETS_TAILSCALE_BIN', 'tailscaleBin'], ['ANGELIA_SECRETS_CLOUDFLARED_BIN', 'cloudflaredBin']]) {
    const v = env?.[key];
    if (v === undefined || v === '') continue;
    if (!/^\/[A-Za-z0-9/_.,+@=-]+$/.test(v) || v.split('/').includes('..')) {
      throw new Error(`${key} must be a safe absolute path: ${v}`);
    }
    out[opt] = v;
  }
  return out;
}

export function clearListenEnv(env = process.env) {
  for (const k of ['LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES', 'LISTEN_PIDFDID']) delete env[k];
}

/** @type {import('node:util').ParseArgsConfig['options']} */
const BROKER_FLAGS = {
  policy: { type: 'string' },
  'state-dir': { type: 'string' },
  'agent-socket': { type: 'string' },
  'admin-socket': { type: 'string' },
  'staging-dir': { type: 'string' },
  'agent-group': { type: 'string' },
  'workspace-dir': { type: 'string', multiple: true },
  '2fa-port': { type: 'string' },
  'no-policy-root-check': { type: 'boolean' },
  'no-socket-parent-check': { type: 'boolean' },
  'no-main-pid-check': { type: 'boolean' },
  'insecure-no-chat-auth': { type: 'boolean' },
  'no-distinct-runner-check': { type: 'boolean' },
  'allow-no-cgroup': { type: 'boolean' },
  'allow-empty-workspace-dirs': { type: 'boolean' },
  'remove-serve': { type: 'boolean' },
};

// Whole decimal digits only ("123abc", "1e3", " 80" are refused), 0..65535 (0 = any free port).
export function parsePortValue(flag, raw) {
  const text = String(raw);
  if (!/^[0-9]{1,5}$/.test(text)) throw new Error(`${flag} must be a whole number 0-65535, got "${text}"`);
  const n = Number(text);
  if (n > 65535) throw new Error(`${flag} must be a whole number 0-65535, got "${text}"`);
  return n;
}

export function parseBrokerArgs(argv, env = process.env) {
  const envWs = (env.ANGELIA_SECRETS_WORKSPACE_DIRS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const out = {
    policy: env.ANGELIA_SECRETS_POLICY || '/etc/angelia-secrets/policy.yaml',
    stateDir: env.ANGELIA_SECRETS_STATE_DIR || '/var/lib/angelia-secrets',
    agentSocket: env.ANGELIA_SECRETS_AGENT_SOCKET || '/run/angelia-secrets/agent.sock',
    adminSocket: env.ANGELIA_SECRETS_ADMIN_SOCKET || '/run/angelia-secrets/admin.sock',
    stagingDir: env.ANGELIA_SECRETS_STAGING_DIR || '',
    agentGroup: env.ANGELIA_SECRETS_AGENT_GROUP || '',
    workspaceDirs: envWs,
    port2fa: undefined,
    noPolicyRootCheck: false,
    noSocketParentCheck: false,
    noMainPidCheck: false,
    insecureNoChatAuth: false,
    noDistinctRunnerCheck: false,
    allowNoCgroup: false,
    allowEmptyWorkspaceDirs: false,
    removeServe: false,
  };
  let parsed;
  try {
    parsed = parseArgs({ args: argv, options: BROKER_FLAGS, strict: true, allowPositionals: false });
  } catch (err) {
    throw new Error(`invalid broker arguments: ${err.message}`);
  }
  const v = parsed.values;
  for (const [flag, key] of [['policy', 'policy'], ['state-dir', 'stateDir'], ['agent-socket', 'agentSocket'], ['admin-socket', 'adminSocket'], ['staging-dir', 'stagingDir'], ['agent-group', 'agentGroup']]) {
    if (v[flag] === undefined) continue;
    if (v[flag] === '') throw new Error(`--${flag} needs a non-empty value`);
    out[key] = v[flag];
  }
  for (const dir of v['workspace-dir'] ?? []) {
    if (dir === '') throw new Error('--workspace-dir needs a non-empty value');
    out.workspaceDirs.push(dir);
  }
  if (v['2fa-port'] !== undefined) out.port2fa = parsePortValue('--2fa-port', v['2fa-port']);
  out.noPolicyRootCheck = v['no-policy-root-check'] === true;
  out.noSocketParentCheck = v['no-socket-parent-check'] === true;
  if (v['no-main-pid-check'] === true) {
    out.noMainPidCheck = true;
    process.stderr.write('angelia-secrets-broker: --no-main-pid-check has no effect (daemon routes are bound to the daemon process)\n');
  }
  out.insecureNoChatAuth = v['insecure-no-chat-auth'] === true;
  out.noDistinctRunnerCheck = v['no-distinct-runner-check'] === true;
  out.allowNoCgroup = v['allow-no-cgroup'] === true;
  out.allowEmptyWorkspaceDirs = v['allow-empty-workspace-dirs'] === true;
  out.removeServe = v['remove-serve'] === true;
  return out;
}

const serveNotePath = (opts) => join(opts.stateDir, 'tailscale-serve.json');

/**
 * `--remove-serve`, run by systemd after the broker ended (ExecStopPost): a broker that crashed with an open drop must not
 * leave `tailscale serve` on a port that another program can take. Only the broker's own entry goes.
 */
export async function removeServe(opts, env = process.env) {
  const manager = new TunnelManager({ ...tunnelBinOptions(env), serveNote: serveNotePath(opts), cmdTimeoutMs: 5_000, onLog: (line) => process.stderr.write(`${line}\n`) });
  await manager.removeLeftover();
}

export async function createBrokerFromOptions(opts, { env = process.env, pid = process.pid } = {}) {
  const currentUid = typeof process.getuid === 'function' ? process.getuid() : 0;
  ensurePrivateDir(opts.stateDir, 0o700);
  const stagingRoot = opts.stagingDir || join(dirname(opts.agentSocket), 'staging');
  if (!opts.noDistinctRunnerCheck && isInsidePath(stagingRoot, opts.stateDir)) {
    throw new Error(
      `stagingDir (${stagingRoot}) must not be inside 0700 stateDir (${opts.stateDir}); 3rd runner UID cannot traverse 0700 stateDir`,
    );
  }

  const policyLoadOpts = {
    enforceOwnership: !opts.noPolicyRootCheck,
    workspaceDirs: opts.workspaceDirs,
  };
  const policy = loadPolicy(opts.policy, policyLoadOpts);
  const stagingMode = opts.noDistinctRunnerCheck ? 0o700 : 0o711;
  ensureSafeStagingRoot(stagingRoot, {
    allowedOwnerUids: [currentUid, 0],
    mode: stagingMode,
  });
  const combinedWorkspaceDirs = Array.from(new Set([...(opts.workspaceDirs ?? []), ...(policy.workspace_dirs ?? [])]));
  if (!opts.allowEmptyWorkspaceDirs && combinedWorkspaceDirs.length === 0) {
    throw new Error(
      'workspaceDirs must be configured via policy.workspace_dirs or --workspace-dir so env_targets cannot target agent workspaces',
    );
  }
  if (!opts.insecureNoChatAuth && !policy.transport?.turn_origin_socket) {
    throw new Error(
      'transport.turn_origin_socket is required in policy for broker chat authentication (or pass --insecure-no-chat-auth explicitly)',
    );
  }

  let broker = null;
  const pendingStartupAlerts = [];
  const emitOrQueueAlert = (alert) => {
    if (broker) {
      broker.emitNotice(alert);
    } else if (alert) {
      pendingStartupAlerts.push(alert);
    }
  };
  const vault = createVaultFromPolicy(policy, {
    workspaceDirs: combinedWorkspaceDirs,
    onWarning: emitOrQueueAlert,
  });
  const syncAdapter = createSyncAdapterFromPolicy(
    policy,
    {
      vault,
      stateDir: opts.stateDir,
      workspaceDirs: combinedWorkspaceDirs,
      onSecurityAlert: emitOrQueueAlert,
    },
    opts.testSyncOverrides ?? null,
  );
  if (syncAdapter && !vault.exists() && !(/** @type {any} */ (vault)).hasBootstrapPending?.()) {
    try {
      await syncAdapter.bootstrapFromRemote();
    } catch (err) {
      for (const alert of pendingStartupAlerts) {
        if (alert?.text) {
          process.stderr.write(`angelia-secrets-broker startup alert: ${alert.text}\n`);
        }
      }
      throw err;
    }
  }
  const keyfilePath = policy.vault.keyfile ?? join(opts.stateDir, 'vault.key');
  if (policy.vault.keychain_service) {
    throw new Error(
      'policy.vault.keychain_service is a Mode A (mode="local") option; the separate-user broker has no login keychain, use vault.keyfile',
    );
  }
  const unlockManager = new UnlockManager({
    vault,
    mode: policy.vault.unlock,
    keyfilePath,
    autoRelockMinutes: policy.vault.auto_relock_minutes,
    allowCreate: policy.vault.sync?.kind !== 'gdrive',
    onLock: () => syncAdapter?.clearTokenCache?.(),
    workspaceDirs: combinedWorkspaceDirs,
  });
  const initUnlockRes = await initVaultWithUnattendedRecovery({
    policy,
    policyPath: opts.policy,
    stateDir: opts.stateDir,
    unlockManager,
    syncAdapter,
  });
  const audit = new AuditLogger(join(opts.stateDir, 'audit.jsonl'), {
    onArchiveWarning: ({ archiveCount, maxArchives }) => {
      broker?.emitNotice({
        type: 'audit-archive-warning',
        text: `Audit log archives reached ${archiveCount}/${maxArchives}. Archive off-host and run angelia-secrets-admin audit-prune to prevent action lockout.`,
      });
    },
  });
  if (initUnlockRes?.recoveredBootstrap) {
    audit.record({
      op: 'bootstrap-recovery',
      caller: 'broker',
      target: 'vault',
      verdict: 'ok',
      detail: 'recovered unverified unattended .bootstrap via forced Drive re-fetch',
    });
  }
  const twoFactorStore = new TwoFactorStore(join(opts.stateDir, '2fa.json'), {
    workspaceDirs: combinedWorkspaceDirs,
  });
  twoFactorStore.load();

  const loginPages = new LoginPageStore(join(opts.stateDir, 'login-pages.json'), { workspaceDirs: combinedWorkspaceDirs });
  const loginPagesProblem = loginPages.load({ actions: Object.keys(policy.actions) });

  const openRequests = new OpenRequestStore(join(opts.stateDir, 'open-requests.json'), { workspaceDirs: combinedWorkspaceDirs });
  const openRequestsProblem = openRequests.load();

  const approvalEngine = new ApprovalEngine({
    twoFactorStore,
    onSecurityAlert: (alert) => broker?.emitNotice(alert),
  });

  const auth2faServer = new Auth2faServer({
    approvalEngine,
    twoFactorStore,
    audit,
    host: '127.0.0.1',
    port: opts.port2fa ?? policy.transport.tailnet_2fa_port,
    rpId: policy.transport.rp_id,
    origin: policy.transport.tailnet_origin,
    onSecurityAlert: (alert) => broker?.emitNotice(alert),
  });
  await auth2faServer.start();

  const tunnelBins = tunnelBinOptions(env);
  const tunnelManager = new TunnelManager({
    ...tunnelBins,
    tailscaleDropPort: policy.transport?.tailscale_drop_port ?? 8443,
    tailscaleResetAll: policy.transport?.tailscale_reset_all ?? false,
    serveNote: serveNotePath(opts),
    onLog: (line) => process.stderr.write(`${line}\n`),
  });

  broker = new BrokerCore({
    policy,
    policyPath: opts.policy,
    policyLoadOpts,
    vault,
    unlockManager,
    syncAdapter,
    twoFactorStore,
    approvalEngine,
    audit,
    auth2faServer,
    loginPages,
    openRequests,
    loginSocket: env.ANGELIA_SECRETS_LOGIN_SOCKET || LOGIN_SOCKET,
    tunnelManager,
    stagingRoot,
    workspaceDirs: combinedWorkspaceDirs,
    requireWorkspaceDirs: !opts.allowEmptyWorkspaceDirs,
    enforceRootOwnership: !opts.noPolicyRootCheck,
    enforceRootSocketParent: !opts.noSocketParentCheck,
    requireChatAuth: !opts.insecureNoChatAuth,
    enforceDistinctRunnerUid: !opts.noDistinctRunnerCheck,
    allowNoCgroup: opts.allowNoCgroup,
  });
  for (const alert of pendingStartupAlerts) {
    broker.emitNotice(alert);
  }
  if (loginPagesProblem) broker.emitNotice({ type: 'login-pages-unusable', text: `Secrets: ${loginPagesProblem}. Each login page asks again.` });
  if (openRequestsProblem) broker.emitNotice({ type: 'open-requests-unusable', text: `Secrets: the service started again, and its list of open requests cannot be read (${openRequestsProblem}). Requests from before have ended; the agents must ask again.` });
  broker.reportLostRequests();

  const listenFds = parseSystemdListenFds(env, pid);
  clearListenEnv(env);
  if (listenFds) markInheritedListenFds(true);
  let agentGid;
  const groupName = opts.agentGroup || policy.transport?.agent_group;
  if (groupName && !listenFds) {
    agentGid = resolveGroupGid(groupName);
    if (currentUid !== 0) {
      const primaryGid = typeof process.getgid === 'function' ? process.getgid() : -1;
      const suppGids = typeof process.getgroups === 'function' ? process.getgroups() : [];
      if (primaryGid !== agentGid && !suppGids.includes(agentGid)) {
        throw new Error(
          `non-root broker uid ${currentUid} is not a member of agent_group "${groupName}" (gid ${agentGid}); add broker user to group or use systemd LISTEN_FDS`,
        );
      }
    }
  }

  return {
    broker,
    unlockManager,
    syncAdapter,
    auth2faServer,
    tunnelManager,
    agentGid,
    listenFds,
    stagingRoot,
    workspaceDirs: combinedWorkspaceDirs,
  };
}

async function main() {
  if (process.platform === 'darwin') {
    throw new Error('the separate-user broker is Linux only; macOS runs Mode A (plugins.secrets.config.mode: "local")');
  }
  const opts = parseBrokerArgs(process.argv.slice(2));
  if (opts.removeServe) {
    await removeServe(opts);
    return;
  }
  const { broker, unlockManager, auth2faServer, tunnelManager, agentGid, listenFds } = await createBrokerFromOptions(opts);
  await tunnelManager.cleanupStaleTailscale().catch(() => {});
  const sockets = await broker.startSocketServers({
    agentSocket: opts.agentSocket,
    adminSocket: opts.adminSocket,
    agentFd: listenFds?.agentFd,
    adminFd: listenFds?.adminFd,
    agentGid,
  });

  const shutdown = async () => {
    await broker.shutdown();
    unlockManager.lock();
    await auth2faServer.stop();
    await sockets.close();
    process.exit(0);
  };
  process.on('SIGINT', () => void shutdown());
  process.on('SIGTERM', () => void shutdown());

  process.stdout.write(`angelia-secrets-broker ready (agent=${opts.agentSocket}, admin=${opts.adminSocket}, 2fa=${auth2faServer.baseUrl})\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`angelia-secrets-broker fatal: ${err?.message || String(err)}\n`);
    process.exit(1);
  });
}
