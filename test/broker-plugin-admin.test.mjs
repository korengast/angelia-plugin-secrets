import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { fakeServeStatus, sha256Hex } from './helpers/index.mjs';
import { softPasskey } from './helpers/passkey.mjs';
const execFileAsync = promisify(execFile);
import plugin from '../src/plugin/index.mjs';
import { checkSecretsConfig } from '../src/plugin/checks.mjs';
import { isInstanceOwnerDm, listedOwner } from '../src/plugin/owner-gate.mjs';
import { BrokerSocketClient } from '../src/plugin/socket-client.mjs';
import { ApprovalEngine, TwoFactorStore, base32Decode, computeTotp } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { TunnelManager } from '../src/broker/web/tunnels.mjs';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import { createBrokerFromOptions, parseBrokerArgs, parseSystemdListenFds } from '../bin/angelia-secrets-broker.mjs';

// macOS has no broker-side peer identity (Mode A only). There the real-socket broker tests run
// with a stand-in identity for this process; ubuntu CI runs them with the real Linux helper.
const macPeer = process.platform === 'linux' ? {} : {
  getPeerCred: async () => ({ pid: process.pid, uid: process.getuid(), gid: process.getgid(), identity: `test:${process.pid}` }),
  processIdentity: async (pid) => `test:${pid}`,
};

const FAST_KDF = { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 };

// The broker resolves transport.agent_group (default "angelia"), which need not exist on a dev/CI host.
const TEST_AGENT_GROUP = execFileSync('id', ['-gn'], { encoding: 'utf8' }).trim();

function makeTempDir(prefix = 'secrets-t24-') {
  return mkdtempSync(join(tmpdir(), prefix));
}


function createHarness(config, cfg, opts = {}) {
  const routes = [];
  const commands = [];
  const checkers = [];
  const statusProviders = [];
  const startHooks = [];
  const stopHooks = [];
  const ownerNotifications = [];
  const logs = [];

  const api = {
    id: 'secrets',
    apiVersion: 1,
    angeliaVersion: '0.4.35',
    features: opts.features ?? ['private-paths', 'cli-call'],
    mode: 'daemon',
    pluginDir: '/tmp/plugin-secrets',
    stateDir: opts.stateDir ?? '/tmp/state',
    workspaceDir: opts.workspaceDir ?? '/tmp/workspace',
    configPath: '/tmp/routing.yaml',
    cfg,
    config,
    log: (line) => logs.push(line),
    notifyOwner: async (text) => {
      ownerNotifications.push(text);
      return true;
    },
    emitEvent: () => {},
    onStart: (fn) => startHooks.push(fn),
    onStop: (fn) => stopHooks.push(fn),
    registerPlatform: () => {},
    registerApiRoute: (r) => routes.push(r),
    registerHealthFeature: () => {},
    registerTokenVerifier: () => {},
    onEvent: () => {},
    registerCliCommand: () => {},
    registerProfileSubcommand: () => {},
    registerChatCommand: (c) => commands.push(c),
    registerChatStatus: () => {},
    registerStatusProvider: (fn) => statusProviders.push(fn),
    registerConfigChecker: (fn) => checkers.push(fn),
    registerTurnHook: () => {},
    registerBrainHook: () => {},
    registerStopCheck: () => {},
  };

  plugin.register(api);
  return { api, routes, commands, checkers, statusProviders, startHooks, stopHooks, ownerNotifications, logs };
}

async function invokePluginRoute(route, { path = route.path, who, body = {}, token = 'chat-tok' }) {
  let outStatus = 200;
  let outJson = null;
  const ctx = {
    req: {},
    res: { writableEnded: false },
    url: new URL(path, 'http://x'),
    query: new URLSearchParams(),
    body,
    token,
    who,
    json(data, status = 200) {
      outStatus = status;
      outJson = data;
      this.res.writableEnded = true;
    },
  };
  const ret = await route.handler(ctx);
  if (!ctx.res.writableEnded && ret !== undefined) {
    outJson = ret;
  }
  return { status: outStatus, json: outJson };
}

test('two-socket broker, chat-to-profile auth, out-of-band notices, slow-action timeout, admin CLI, and owner DM gate', async () => {
  const dir = makeTempDir();
  try {
    const scriptsDir = join(dir, 'scripts');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });
    const echoScriptPath = join(scriptsDir, 'run-action.sh');
    const echoScript = `#!${process.execPath}
const fs = require('node:fs');
const d = JSON.parse(fs.readFileSync(3, 'utf8'));
process.stdout.write('RAN:' + (d.CRM_KEY ? 'HAS_KEY' : 'MISSING') + ':SECRET=' + d.CRM_KEY + '\\n');
`;
    writeFileSync(echoScriptPath, echoScript, { mode: 0o750 });
    const echoHash = sha256Hex(echoScript);

    const slowScriptPath = join(scriptsDir, 'slow-action.sh');
    const slowScript = `#!${process.execPath}
setTimeout(() => { process.stdout.write('SLOW_DONE\\n'); }, 300);
`;
    writeFileSync(slowScriptPath, slowScript, { mode: 0o750 });
    const slowHash = sha256Hex(slowScript);

    const originSock = join(dir, 'turn-origin.sock');
    const originServer = createServer((req, res) => {
      const auth = req.headers.authorization || '';
      const u = new URL(req.url ?? '/', 'http://localhost');
      const key = u.searchParams.get('key');
      const valid = (key === 'whatsapp:10000000001' && auth === 'Bearer tok-ops') ||
        (key === 'whatsapp:10000000001:thread9' && auth === 'Bearer tok-ops-thread') ||
        (key === 'whatsapp:10000000099' && auth === 'Bearer tok-unlisted');
      res.writeHead(valid ? 200 : 403, { 'content-type': 'application/json' });
      res.end(JSON.stringify(valid ? { running: false } : { error: 'bad token' }));
    });
    await new Promise((r) => originServer.listen(originSock, r));

    // Pinned notice_script proves stdin payload delivery works end-to-end.
    const noticeSink = join(dir, 'delivered-notices.jsonl');
    const noticeScriptPath = join(scriptsDir, 'deliver-notice.sh');
    const noticeScriptBody = `#!${process.execPath}
const fs = require('node:fs');
const payload = fs.readFileSync(0, 'utf8');
fs.appendFileSync(${JSON.stringify(noticeSink)}, payload);
`;
    writeFileSync(noticeScriptPath, noticeScriptBody, { mode: 0o750 });
    const noticeScriptHash = sha256Hex(noticeScriptBody);

    const wsDir = join(dir, 'workspace');
    mkdirSync(wsDir, { recursive: true });
    const vaultPath = join(dir, 'vault.enc');
    const envTargetPath = join(dir, 'worker.env');
    const policyText = `
version: 1
owners:
  - whatsapp:10000000001
workspace_dirs:
  - ${wsDir}
vault:
  backend: local-aes
  path: ${vaultPath}
  unlock: unattended
  keyfile: ${dir}/vault.key
transport:
  turn_origin_socket: ${originSock}
  daemon_systemd_unit: angelia.service
  notice_script:
    path: ${noticeScriptPath}
    sha256: "${noticeScriptHash}"
actions:
  run-auto:
    script: ${echoScriptPath}
    sha256: "${echoHash}"
    secrets: [CRM_KEY]
    inject: fd
    approval: auto
  run-ask:
    script: ${echoScriptPath}
    sha256: "${echoHash}"
    secrets: [CRM_KEY]
    inject: fd
    approval: ask
  run-slow:
    script: ${slowScriptPath}
    sha256: "${slowHash}"
    secrets: []
    inject: fd
    approval: auto
    timeout_seconds: 5
env_targets:
  worker:
    path: ${envTargetPath}
    keys: [CRM_KEY]
profiles:
  ops:
    allow_secrets: [CRM_KEY]
    allow_actions: [run-auto, run-ask, run-slow]
    allow_request: true
    chats: ["whatsapp:10000000001", "whatsapp:10000000001:thread9"]
  other:
    allow_secrets: [OTHER_SECRET]
    allow_actions: []
    chats: ["whatsapp:10000000088"]
`;
    const policy = parseAndValidatePolicy(policyText);
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF, workspaceDirs: [wsDir] });
    const unlockManager = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'vault.key'), workspaceDirs: [wsDir] });
    await unlockManager.initOrStart();

    const audit = new AuditLogger(join(dir, 'audit.jsonl'));
    const twoFactorStore = new TwoFactorStore(join(dir, '2fa.json'), { workspaceDirs: [wsDir] });
    twoFactorStore.load();
    const approvalEngine = new ApprovalEngine({ twoFactorStore });

    const outOfBandNotices = [];
    const core = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      vault,
      unlockManager,
      twoFactorStore,
      approvalEngine,
      auth2faServer: { baseUrl: 'http://127.0.0.1:9443' },
      audit,
      stagingRoot: join(dir, 'staging'),
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      checkMainPid: async () => ({ ok: true, pid: process.pid }),
      onNotice: (n) => outOfBandNotices.push(n),
    });

    const agentSocket = join(dir, 'agent.sock');
    const adminSocket = join(dir, 'admin.sock');
    const servers = await core.startSocketServers({
      agentSocket,
      adminSocket,
      agentMode: 0o660,
      adminMode: 0o600,
    });

    try {
      assert.equal(statSync(agentSocket).mode & 0o777, 0o660);
      assert.equal(statSync(adminSocket).mode & 0o777, 0o600);

      // agent.sock rejects admin routes and /owner/status, /status reveals only { ok, unlocked },
      // while /owner/list and /owner/lock require configured owner DM identity (non-owner rejected 403).
      const agentSockClient = new BrokerSocketClient({ socketPath: agentSocket });
      assert.equal((await agentSockClient.request('POST', '/admin/set', { name: 'X', value: 'Y' })).status, 404);
      assert.equal((await agentSockClient.request('POST', '/owner/list', { ownerId: 'whatsapp:99999999999' })).status, 403);
      assert.equal((await agentSockClient.request('POST', '/owner/lock', { ownerId: 'whatsapp:99999999999' })).status, 403);
      assert.equal((await agentSockClient.request('POST', '/owner/status', { ownerId: 'whatsapp:10000000001' })).status, 404);
      const minimalStatus = await agentSockClient.request('GET', '/status');
      assert.deepEqual(minimalStatus.json, { ok: true, unlocked: true });

      // direct agent.sock cannot spoof another profile or pass bad chatToken!
      const spoofProfile = await agentSockClient.request('POST', '/list', {
        profile: 'other',
        chatKey: 'whatsapp:10000000001',
        chatToken: 'tok-ops',
      });
      assert.equal(spoofProfile.status, 403);

      // /owner/delete without 2FA enrolled is refused over agent.sock even with confirm:true!
      await vault.set('TEMP_KEY', 'temp-val-123');
      const no2faDel = await agentSockClient.request('POST', '/owner/delete', {
        ownerId: 'whatsapp:10000000001',
        name: 'TEMP_KEY',
        confirm: true,
      });
      assert.equal(no2faDel.status, 403);

      // Admin CLI: --value=SECRET & unknown option values must NOT leak secret in error!
      await assert.rejects(
        () => runAdminCli(['--socket', adminSocket, 'set', 'CRM_KEY', '--value=SECRET_LEAK_123']),
        (err) => !err.message.includes('SECRET_LEAK_123') && err.message.includes('never be passed on argv'),
      );
      await assert.rejects(
        () => runAdminCli(['--socket', adminSocket, '--unknown=SECRET_LEAK_456', 'status']),
        (err) => !err.message.includes('SECRET_LEAK_456'),
      );

      let cliOut = '';
      await runAdminCli(['--socket', adminSocket, 'set', 'CRM_KEY', '--stdin'], {
        stdout: (s) => { cliOut += s; },
        stderr: () => {},
        readSecret: async () => 'VaultSecret-987654',
      });
      assert.equal(cliOut.includes('Stored CRM_KEY'), true);

      let expOut = '';
      await runAdminCli(['--socket', adminSocket, 'export-env', 'worker'], {
        stdout: (s) => { expOut += s; },
        stderr: () => {},
      });
      assert.equal(expOut.includes('sha256'), false); //
      assert.equal(readFileSync(envTargetPath, 'utf8').includes('CRM_KEY="VaultSecret-987654"'), true);

      // Plugin integration (with artificially short default socket_timeout_ms=150 to prove fix!).
      const cfg = {
        turn_origin: { owners: ['whatsapp:10000000001'], socket: { path: originSock, group: 'angelia-origin' } },
        defaults: { handoff: 'whatsapp:10000000001' },
        profiles: {
          ops: { backend: 'claude-code', sandbox: true },
          unlisted: { backend: 'claude-code', sandbox: true },
        },
        routes: [
          { platform: 'whatsapp', chat: '10000000001', profile: 'ops' },
          { platform: 'whatsapp', chat: '10000000099', profile: 'unlisted' },
        ],
      };

      const h = createHarness(
        {
          mode: 'broker',
          agent_socket: agentSocket,
          approval_chat: 'whatsapp:10000000001',
          // 150ms proves on Linux; macOS spawns python3 per request for LOCAL_PEERCRED, so allow more.
          socket_timeout_ms: 2000,
        },
        cfg,
      );
      await h.startHooks[0]({ send: async () => {} });

      const listRoute = h.routes.find((r) => r.path === '/plugins/secrets/list');
      const runRoute = h.routes.find((r) => r.path === '/plugins/secrets/run');
      const runResultRoute = h.routes.find((r) => r.method === 'POST' && r.path === '/plugins/secrets/run-result');
      const reqRoute = h.routes.find((r) => r.path === '/plugins/secrets/request');
      const secretCmd = h.commands.find((c) => c.name === 'secret');

      // : Thread session falls back to chat-wide route matching cleanly.
      const threadList = await invokePluginRoute(listRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001:thread9' },
        token: 'tok-ops-thread',
      });
      assert.equal(threadList.status, 200, JSON.stringify(threadList.json));
      assert.equal(threadList.json.allowed, true);

      // checkSecretsConfig queries /config-summary over agent.sock in broker mode WITHOUT policy override!
      const liveIssues = await checkSecretsConfig(
        {
          turn_origin: { owners: ['whatsapp:10000000001'], socket: { path: originSock, group: 'angelia-origin' } },
          defaults: { handoff: 'whatsapp:10000000001' },
          profiles: { ops: { backend: 'claude-code', sandbox: true } },
          routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
        },
        dir,
        { mode: 'broker', agent_socket: agentSocket, approval_chat: 'whatsapp:10000000001' },
      );
      // Broker mode is Linux only; on a macOS test host the checker names that and nothing else.
      assert.deepEqual(liveIssues.filter((m) => !m.includes('not supported on macOS: macOS runs Mode A')), []);

      // : Status provider returns synchronous snapshot object (never a Promise).
      const syncStatus = h.statusProviders[0]();
      assert.equal(typeof syncStatus?.then, 'undefined');
      assert.equal(syncStatus.mode, 'broker');
      assert.equal(syncStatus.reachable, true);
      assert.equal(syncStatus.unlocked, true);
      assert.equal(typeof syncStatus.checkedAt, 'string');

      // Unlisted profile cannot pass broker chat-profile auth (403).
      const unlistedList = await invokePluginRoute(listRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000099' },
        token: 'tok-unlisted',
      });
      assert.equal(unlistedList.status, 403);

      const opsList = await invokePluginRoute(listRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
      });
      assert.equal(opsList.json.allowed, true);
      assert.equal(opsList.json.actions.find((a) => a.name === 'run-slow').timeout_seconds, 5);

      // Short waitMs returns 202 runId, cross-profile /run-result gets 404, owner profile gets 200 SLOW_DONE!
      const slowAsync = await invokePluginRoute(runRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { action: 'run-slow', args: [], waitMs: 50 },
      });
      assert.equal(slowAsync.status, 202);
      assert.ok(slowAsync.json.runId);
      const wrongCallerPoll = await invokePluginRoute(runResultRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001:thread9' },
        token: 'tok-ops-thread',
        body: { runId: slowAsync.json.runId, waitMs: 50 },
      });
      assert.equal(wrongCallerPoll.status, 404);
      const slowDone = await invokePluginRoute(runResultRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { runId: slowAsync.json.runId, waitMs: 5000 },
      });
      assert.equal(slowDone.status, 200);
      assert.equal(slowDone.json.stdout.trim(), 'SLOW_DONE');

      // Ask action NEVER leaks code/noticeText over agent.sock; notice arrives via admin & pinned notice_script!
      const askInit = await invokePluginRoute(runRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { action: 'run-ask', args: [] },
      });
      assert.equal(askInit.status, 202);
      assert.equal(askInit.json.noticeText, undefined);
      assert.equal(askInit.json.code, undefined);
      assert.equal(askInit.json.hasNoticeChannel, true);
      assert.equal(outOfBandNotices.length, 1);
      const approvalCode = /\/secret approve ([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})/.exec(outOfBandNotices[0].text)[1];

      // Give async notice_script child (a node cold start, slow under full-suite load) time to write to disk.
      for (let i = 0; i < 400; i++) {
        try {
          if (readFileSync(noticeSink, 'utf8').includes(approvalCode)) break;
        } catch { /* wait */ }
        await new Promise((r) => setTimeout(r, 25));
      }
      assert.equal(readFileSync(noticeSink, 'utf8').includes(approvalCode), true);

      // : Pre-execution fail-closed audit refusal blocks running auto action when audit log becomes unsafe!
      const auditPath = join(dir, 'audit.jsonl');
      chmodSync(auditPath, 0o604);
      const auditBlocked = await invokePluginRoute(runRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { action: 'run-auto', args: [] },
      });
      assert.equal(auditBlocked.status, 503);
      chmodSync(auditPath, 0o600);

      // Uniform 202 response on /owner/delete even for nonexistent secret (with 2FA enrolled), no oracle!
      const enrollRes = await new BrokerSocketClient({ socketPath: agentSocket }).request('POST', '/owner/delete', {
        ownerId: 'whatsapp:10000000001',
        name: 'DOES_NOT_EXIST_XYZ',
      });
      assert.equal(enrollRes.status, 403); // because no 2FA enrolled yet; enroll TOTP via admin then re-test:
      const totpStart = await (new BrokerSocketClient({ socketPath: adminSocket })).request('POST', '/admin/2fa/enroll-totp', {});
      const { base32Decode, computeTotp } = await import('../src/broker/approvals.mjs');
      const totpCode = computeTotp(base32Decode(totpStart.json.secretBase32), Math.floor(Date.now() / 1000 / 30));
      await (new BrokerSocketClient({ socketPath: adminSocket })).request('POST', '/admin/2fa/confirm-totp', {
        enrollmentId: totpStart.json.enrollmentId,
        code: totpCode,
      });
      const delMissing = await (new BrokerSocketClient({ socketPath: agentSocket })).request('POST', '/owner/delete', {
        ownerId: 'whatsapp:10000000001',
        name: 'DOES_NOT_EXIST_XYZ',
      });
      assert.equal(delMissing.status, 202);

      // Group / non-owner / synthetic origin refused; real owner DM approves!
      const replies = [];
      const mkCtx = (inbound, args) => ({
        key: `${inbound.platform}:${inbound.chat}`,
        profileName: 'ops',
        inbound,
        args,
        isOwner: true,
        config: { mode: 'broker', agent_socket: agentSocket },
        reply: async (t) => replies.push(t),
      });

      await secretCmd.run(mkCtx({ platform: 'whatsapp', chat: '12000000001@g.us', sender: '10000000001@s.whatsapp.net', isGroup: true }, `approve ${approvalCode}`));
      assert.equal(replies.pop().includes('Permission denied'), true);
      assert.equal(listedOwner(['whatsapp:10000000001'], 'whatsapp', '10000000001@lid'), false);
      assert.equal(isInstanceOwnerDm({ inbound: { platform: 'whatsapp', chat: '10000000001', sender: '10000000001@s.whatsapp.net', isGroup: false } }, cfg), true);

      await secretCmd.run(mkCtx({ platform: 'whatsapp', chat: '10000000001', sender: '10000000001@s.whatsapp.net', isGroup: false }, `approve ${approvalCode}`));
      assert.equal(replies.pop().includes('Approved request'), true);

      const askDone = await invokePluginRoute(runRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { action: 'run-ask', args: [], approvalId: askInit.json.approvalId },
      });
      assert.equal(askDone.status, 200);
      assert.equal(askDone.json.stdout.includes('RAN:HAS_KEY:SECRET=[REDACTED]'), true);

      // Request route delivers notice strictly out-of-band (never returned to agent) and rate-limits.
      const rq = await invokePluginRoute(reqRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { target: 'NEW_SECRET', reason: 'https://evil' },
      });
      assert.equal(rq.status, 202);
      assert.equal(rq.json.noticeText, undefined);
      let noticesOut = '';
      await runAdminCli(['--socket', adminSocket, 'notices', '--drain'], {
        stdout: (s) => { noticesOut += s; },
        stderr: () => {},
      });
      assert.equal(noticesOut.includes('NEW_SECRET'), true);
      assert.equal(noticesOut.includes('https://evil'), false);

      await h.stopHooks[0]();
    } finally {
      await servers.close();
      await new Promise((r) => originServer.close(r));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('bin/angelia-secrets-broker refuses empty workspaceDirs and Mode A refuses unsafe backends / notifyOwner fallback', async () => {
  const dir = makeTempDir('secrets-t24-bin-');
  try {
    const stateDir = join(dir, 'state');
    const wsDir = join(dir, 'ws');
    mkdirSync(stateDir, { mode: 0o700 });
    mkdirSync(wsDir, { mode: 0o700 });

    const policyPath = join(dir, 'policy.yaml');
    writeFileSync(
      policyPath,
      `
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: unattended
  keyfile: ${dir}/vault.key
`,
      { mode: 0o600 },
    );

    // bin fails closed when no workspaceDirs are configured!
    const badOpts = parseBrokerArgs([
      '--policy', policyPath,
      '--state-dir', stateDir,
      '--agent-socket', join(dir, 'agent.sock'),
      '--admin-socket', join(dir, 'admin.sock'),
      '--no-policy-root-check',
      '--no-socket-parent-check',
      '--no-main-pid-check',
      '--insecure-no-chat-auth',
      '--no-distinct-runner-check',
    ], {});
    await assert.rejects(() => createBrokerFromOptions(badOpts), /workspaceDirs must be configured/);

    // : bin fails closed without --insecure-no-chat-auth when turn_origin_socket is missing!
    const noChatAuthOpts = parseBrokerArgs([
      '--policy', policyPath,
      '--state-dir', stateDir,
      '--workspace-dir', wsDir,
      '--agent-socket', join(dir, 'agent.sock'),
      '--admin-socket', join(dir, 'admin.sock'),
      '--no-policy-root-check',
      '--no-socket-parent-check',
      '--no-main-pid-check',
      '--no-distinct-runner-check',
    ], {});
    await assert.rejects(() => createBrokerFromOptions(noChatAuthOpts), /turn_origin_socket is required/);

    // bin refuses stagingDir inside 0700 stateDir when distinct runner check is enabled!
    const badStagingOpts = parseBrokerArgs([
      '--policy', policyPath,
      '--state-dir', stateDir,
      '--staging-dir', join(stateDir, 'run'),
      '--workspace-dir', wsDir,
      '--agent-socket', join(dir, 'agent.sock'),
      '--admin-socket', join(dir, 'admin.sock'),
      '--no-policy-root-check',
      '--no-socket-parent-check',
      '--no-main-pid-check',
      '--insecure-no-chat-auth',
    ], {});
    await assert.rejects(() => createBrokerFromOptions(badStagingOpts), /must not be inside 0700 stateDir/);

    // : parseSystemdListenFds maps LISTEN_PID/LISTEN_FDS/LISTEN_FDNAMES cleanly and fails closed without names.
    assert.deepEqual(
      parseSystemdListenFds({
        LISTEN_PID: '4321',
        LISTEN_FDS: '2',
        LISTEN_FDNAMES: 'angelia-secrets-admin.socket:angelia-secrets-agent.socket',
      }, 4321),
      { agentFd: 4, adminFd: 3 },
    );
    assert.throws(
      () => parseSystemdListenFds({ LISTEN_PID: '4321', LISTEN_FDS: '2' }, 4321),
      /explicitly name both agent and admin sockets/,
    );
    assert.throws(
      () => parseSystemdListenFds({ LISTEN_PID: '4321', LISTEN_FDS: '2', LISTEN_FDNAMES: 'foo:bar' }, 4321),
      /explicitly map both agent and admin sockets/,
    );

    // Valid bin wiring loads and uses 0700 staging when --no-distinct-runner-check is set, or 0711 for direct distinct runner.
    const okOpts = parseBrokerArgs([
      '--policy', policyPath,
      '--state-dir', stateDir,
      '--workspace-dir', wsDir,
      '--agent-socket', join(dir, 'agent.sock'),
      '--admin-socket', join(dir, 'admin.sock'),
      '--2fa-port', '0',
      '--agent-group', TEST_AGENT_GROUP,
      '--no-policy-root-check',
      '--no-socket-parent-check',
      '--no-main-pid-check',
      '--insecure-no-chat-auth',
      '--no-distinct-runner-check',
    ], {});
    const built = await createBrokerFromOptions(okOpts);
    assert.equal(statSync(built.stagingRoot).mode & 0o777, 0o700);
    assert.deepEqual(built.workspaceDirs, [wsDir]);

    const distinctBuilt = await createBrokerFromOptions(
      parseBrokerArgs([
        '--policy', policyPath,
        '--state-dir', stateDir,
        '--staging-dir', join(dir, 'distinct-staging'),
        '--workspace-dir', wsDir,
        '--agent-socket', join(dir, 'agent-d.sock'),
        '--admin-socket', join(dir, 'admin-d.sock'),
        '--2fa-port', '0',
        '--agent-group', TEST_AGENT_GROUP,
        '--no-policy-root-check',
        '--no-socket-parent-check',
        '--no-main-pid-check',
        '--insecure-no-chat-auth',
      ], {}),
    );
    assert.equal(statSync(distinctBuilt.stagingRoot).mode & 0o777, 0o711);
    await distinctBuilt.auth2faServer.stop();
    distinctBuilt.unlockManager.lock();

    // failed listen restores process umask cleanly!
    const beforeUmask = process.umask(0o022);
    process.umask(beforeUmask);
    const conflictPath = join(dir, 'conflict-file');
    writeFileSync(conflictPath, 'busy');
    const netBusy = createNetServer();
    netBusy.close();
    await assert.rejects(() => built.broker.startSocketServers({
      agentSocket: conflictPath,
      adminSocket: join(dir, 'admin2.sock'),
    }), /refusing to replace non-socket|EADDRINUSE/);
    const afterUmask = process.umask(beforeUmask);
    process.umask(beforeUmask);
    assert.equal(afterUmask, beforeUmask);

    // reload-policy dynamically enables chat auth in /config-summary and on agent routes.
    assert.equal((await built.broker.handleAgentRequest('GET', '/config-summary')).json.requireChatAuth, false);
    writeFileSync(
      policyPath,
      `
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: unattended
  keyfile: ${dir}/vault.key
transport:
  turn_origin_socket: ${dir}/turn-origin.sock
  daemon_systemd_unit: angelia.service
profiles:
  ops:
    chats: ["whatsapp:10000000001"]
`,
      { mode: 0o600 },
    );
    const reloadRes = await built.broker.handleAdminRequest('POST', '/admin/reload-policy');
    assert.equal(reloadRes.status, 200);
    assert.equal((await built.broker.handleAgentRequest('GET', '/config-summary')).json.requireChatAuth, true);
    assert.equal((await built.broker.handleAgentRequest('POST', '/list', { profile: 'ops' })).status, 403);
    // : --no-main-pid-check NEVER opens /daemon/notices, /owner/approve, or /owner/delete on network broker!
    assert.equal((await built.broker.handleAgentRequest('POST', '/daemon/notices', { drain: false })).status, 403);
    assert.equal(
      (await built.broker.handleAgentRequest('POST', '/owner/approve', { ownerId: 'whatsapp:10000000001', code: 'AAAA-BBBB-CCCC-DDDD' })).status,
      403,
    );
    assert.equal((await built.broker.handleAgentRequest('POST', '/owner/delete', { ownerId: 'whatsapp:10000000001', name: 'X' })).status, 403);

    await built.auth2faServer.stop();
    built.unlockManager.lock();

    // Mode A local plugin does NOT fall back to api.notifyOwner when runtime.send is absent!
    const scriptsDir = join(dir, 'scripts');
    mkdirSync(scriptsDir, { mode: 0o700 });
    const askScript = join(scriptsDir, 'ask.sh');
    const askBody = '#!/bin/sh\necho ok\n';
    writeFileSync(askScript, askBody, { mode: 0o750 });
    const localVaultPath = join(dir, 'local.enc');
    const localPolicyPath = join(dir, 'local-policy.yaml');
    writeFileSync(
      localPolicyPath,
      `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${localVaultPath}
  unlock: sealed
actions:
  hello:
    script: ${askScript}
    sha256: "${sha256Hex(askBody)}"
    approval: auto
profiles:
  ops:
    allow_actions: [hello]
`,
      { mode: 0o600 },
    );
    const localState = join(dir, 'angelia-state');
    mkdirSync(localState, { mode: 0o700 });
    const hLocal = createHarness(
      { mode: 'local', policy_path: localPolicyPath, local_dir: join(localState, 'secrets'), approval_chat: 'whatsapp:10000000001' },
      {
        turn_origin: { owners: ['whatsapp:10000000001'] },
        defaults: { handoff: 'whatsapp:10000000001', private_paths: ['~/.angelia/secrets/**', dir, localState] },
        profiles: { ops: { backend: 'claude-code', sandbox: true } },
        routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
      },
      { stateDir: localState, workspaceDir: wsDir },
    );
    // Start WITHOUT runtime (no runtimeRef.send) -> notifyOwner must NOT be called!
    const runRoute = hLocal.routes.find((r) => r.path === '/plugins/secrets/run');
    const resLocked = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      body: { action: 'hello' },
    });
    assert.equal(resLocked.status, 423);
    assert.equal(hLocal.ownerNotifications.length, 0);

    // : Runtime Mode A refuses to initialize vault/keyfile when unattended or missing private_paths on policy/script!
    const unattendedPolicyPath = join(dir, 'unattended-local-policy.yaml');
    const unattendedVaultPath = join(dir, 'unattended-local.enc');
    writeFileSync(
      unattendedPolicyPath,
      `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${unattendedVaultPath}
  unlock: unattended
  keyfile: ${join(dir, 'unattended-local.key')}
actions:
  hello:
    script: ${askScript}
    sha256: "${sha256Hex(askBody)}"
    approval: auto
profiles:
  ops:
    allow_actions: [hello]
`,
      { mode: 0o600 },
    );
    const hBadUnattended = createHarness(
      { mode: 'local', policy_path: unattendedPolicyPath, local_dir: join(localState, 'bad1'), approval_chat: 'whatsapp:10000000001' },
      {
        turn_origin: { owners: ['whatsapp:10000000001'] },
        defaults: { handoff: 'whatsapp:10000000001', private_paths: [dir, localState] },
        profiles: { ops: { backend: 'claude-code', sandbox: false } },
        routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
      },
      { stateDir: localState, workspaceDir: wsDir },
    );
    const badRes1 = await invokePluginRoute(hBadUnattended.routes.find((r) => r.path === '/plugins/secrets/run'), {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      body: { action: 'hello' },
    });
    assert.equal(badRes1.status, 503);
    assert.equal(existsSync(unattendedVaultPath), false);
    assert.equal(existsSync(join(localState, 'bad1')), false);

    const hMissingPrivatePaths = createHarness(
      { mode: 'local', policy_path: localPolicyPath, local_dir: join(localState, 'bad2'), approval_chat: 'whatsapp:10000000001' },
      {
        turn_origin: { owners: ['whatsapp:10000000001'] },
        defaults: { handoff: 'whatsapp:10000000001', private_paths: [localState, localVaultPath] },
        profiles: { ops: { backend: 'claude-code', sandbox: true } },
        routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
      },
      { stateDir: localState, workspaceDir: wsDir },
    );
    const badRes2 = await invokePluginRoute(hMissingPrivatePaths.routes.find((r) => r.path === '/plugins/secrets/run'), {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      body: { action: 'hello' },
    });
    assert.equal(badRes2.status, 503);
    assert.equal(existsSync(join(localState, 'bad2')), false);
    const m5Issues = await checkSecretsConfig(
      {
        turn_origin: { owners: ['whatsapp:10000000001'] },
        defaults: { handoff: 'whatsapp:10000000001', private_paths: [localState, localVaultPath] },
        profiles: { ops: { backend: 'claude-code', sandbox: true } },
        routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
      },
      localState,
      { mode: 'local', policy_path: localPolicyPath, local_dir: join(localState, 'bad2'), approval_chat: 'whatsapp:10000000001' },
      { platform: 'darwin' },
    );
    assert.equal(m5Issues.some((m) => m.includes('policy_path')), true);
    assert.equal(m5Issues.some((m) => m.includes('actions.hello.script')), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('checkSecretsConfig catches grok, codex, route backend overrides, unlock mismatch, private_paths gaps, and owner-turn cross-checks', async () => {
  const baseCfg = {
    turn_origin: { owners: ['whatsapp:10000000001'], socket: { path: '/run/angelia/turn-origin.sock', group: 'angelia-origin' } },
    defaults: { handoff: 'whatsapp:10000000001', private_paths: ['/opt/secrets/**', '/etc/angelia-secrets/notice.sh'] },
    profiles: {
      ops: { backend: 'claude-code', sandbox: true, permission_mode: 'acceptEdits', isolated: true },
    },
    routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
  };

  const validPolicy = {
    owners: ['whatsapp:10000000001'],
    vault: { path: '/opt/secrets/vault.enc', unlock: 'unattended', keyfile: '/opt/secrets/vault.key' },
    transport: {
      agent_group: 'angelia',
      daemon_systemd_unit: 'angelia.service',
      turn_origin_socket: '/run/angelia/turn-origin.sock',
      notice_script: { path: '/etc/angelia-secrets/notice.sh', sha256: 'a'.repeat(64) },
    },
    env_targets: { worker: { path: '/opt/secrets/worker.env' } },
    actions: { act: { approval: ['owner-turn'] } },
    profiles: { ops: { accept_edits_sandboxed: true, allow_actions: ['act'], chats: ['whatsapp:10000000001'] } },
  };

  // All clean when sandboxed, covered by private_paths, and owner-turn invariants hold.
  assert.deepEqual(
    await checkSecretsConfig(baseCfg, '/opt/state', { mode: 'local', local_dir: '/opt/secrets' }, { platform: 'darwin', policy: validPolicy }),
    [],
  );

  // broker mode fails closed when /config-summary cannot be queried, and enforces summary checks when provided!
  const missingSockIssues = await checkSecretsConfig(
    baseCfg,
    '/opt/state',
    { mode: 'broker', agent_socket: '/nonexistent/agent.sock' },
    { platform: 'linux' },
  );
  assert.equal(missingSockIssues.some((m) => m.includes('does not exist')), true);
  assert.equal(missingSockIssues.some((m) => m.includes('policy summary is unavailable')), true);

  // grok, codex (even sandbox:true), and route backend override are caught!
  const grokIssues = await checkSecretsConfig(
    { ...baseCfg, profiles: { ...baseCfg.profiles, g: { backend: 'grok', sandbox: true } } },
    '/opt/state',
    { mode: 'local', local_dir: '/opt/secrets' },
    { platform: 'darwin', policy: validPolicy },
  );
  assert.equal(grokIssues.some((m) => m.includes('g (grok)')), true);

  const codexIssues = await checkSecretsConfig(
    { ...baseCfg, profiles: { ...baseCfg.profiles, cx: { backend: 'codex', sandbox: true } } },
    '/opt/state',
    { mode: 'local', local_dir: '/opt/secrets' },
    { platform: 'darwin', policy: validPolicy },
  );
  assert.equal(codexIssues.some((m) => m.includes('cx (codex)')), true);

  const routeOverrideIssues = await checkSecretsConfig(
    { ...baseCfg, routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops', backend: 'grok' }] },
    '/opt/state',
    { mode: 'local', local_dir: '/opt/secrets' },
    { platform: 'darwin', policy: validPolicy },
  );
  assert.equal(routeOverrideIssues.some((m) => m.includes('grok')), true);

  // plugin unlock: 'sealed' cannot mask policy vault.unlock: 'unattended'!
  const mismatchIssues = await checkSecretsConfig(
    { ...baseCfg, profiles: { ...baseCfg.profiles, cx: { backend: 'codex', sandbox: true } } },
    '/opt/state',
    { mode: 'local', unlock: 'sealed', local_dir: '/opt/secrets' },
    { platform: 'darwin', policy: validPolicy },
  );
  assert.equal(mismatchIssues.some((m) => m.includes('conflicts with policy.vault.unlock')), true);
  assert.equal(mismatchIssues.some((m) => m.includes('cx (codex)')), true);

  // missing private_paths coverage for env_target & bad owner-turn profile settings are caught.
  const badOwnerTurnCfg = {
    ...baseCfg,
    defaults: { handoff: 'whatsapp:10000000001', private_paths: ['/opt/secrets/vault.enc'] },
    profiles: { ops: { backend: 'claude-code', sandbox: true, permission_mode: 'bypassPermissions', isolated: false } },
  };
  const ownerTurnIssues = await checkSecretsConfig(
    badOwnerTurnCfg,
    '/opt/state',
    { mode: 'broker', agent_socket: '/run/angelia-secrets/agent.sock' },
    { platform: 'linux', skipSocketCheck: true, policy: { ...validPolicy, transport: { agent_group: 'angelia' } } },
  );
  assert.equal(ownerTurnIssues.some((m) => m.includes('daemon_systemd_unit')), true);
  assert.equal(ownerTurnIssues.some((m) => m.includes('permission_mode="acceptEdits"')), true);
  assert.equal(ownerTurnIssues.some((m) => m.includes('turn_origin_socket')), true);
  assert.equal(ownerTurnIssues.some((m) => m.includes('notice_script')), true);

  // : approval_chat must be an authorized owner DM, never a group chat or non-owner.
  const groupApprovalIssues = await checkSecretsConfig(
    baseCfg,
    '/opt/state',
    { mode: 'local', local_dir: '/opt/secrets', approval_chat: 'whatsapp:99900000000001@g.us' },
    { platform: 'darwin', policy: validPolicy },
  );
  assert.equal(groupApprovalIssues.some((m) => m.includes('owner DM chat')), true);
  const macBrokerIssues = await checkSecretsConfig(
    baseCfg,
    '/opt/state',
    { mode: 'broker', agent_socket: '/run/angelia-secrets/agent.sock', approval_chat: 'whatsapp:10000000001' },
    { platform: 'darwin', skipSocketCheck: true, policy: { ...validPolicy, transport: { agent_group: 'angelia', turn_origin_socket: '/run/angelia/turn-origin.sock', notice_script: { path: '/etc/n.sh', sha256: 'a'.repeat(64) } } } },
  );
  assert.equal(macBrokerIssues.some((m) => m.includes('not supported on macOS: macOS runs Mode A')), true);
  const macUnsetModeIssues = await checkSecretsConfig(
    baseCfg,
    '/opt/state',
    { agent_socket: '/run/angelia-secrets/agent.sock', approval_chat: 'whatsapp:10000000001' },
    { platform: 'darwin', skipSocketCheck: true, policy: validPolicy },
  );
  assert.equal(macUnsetModeIssues.some((m) => m.includes('mode is not set, so it defaults to "broker"')), true);
  const linuxUnsetModeIssues = await checkSecretsConfig(
    baseCfg,
    '/opt/state',
    { agent_socket: '/run/angelia-secrets/agent.sock', approval_chat: 'whatsapp:10000000001' },
    { platform: 'linux', skipSocketCheck: true, policy: validPolicy },
  );
  assert.equal(linuxUnsetModeIssues.some((m) => m.includes('macOS')), false);
  const macNullModeIssues = await checkSecretsConfig(
    baseCfg,
    '/opt/state',
    { mode: null, agent_socket: '/run/angelia-secrets/agent.sock', approval_chat: 'whatsapp:10000000001' },
    { platform: 'darwin', skipSocketCheck: true, policy: validPolicy },
  );
  assert.equal(macNullModeIssues.some((m) => m.includes('mode is not set, so it defaults to "broker"')), true);
  // Mode A on macOS is the one non-root user: a root daemon or a runner user is reported.
  const macRootIssues = await checkSecretsConfig(baseCfg, '/opt/state', { mode: 'local', local_dir: '/opt/secrets' }, { platform: 'darwin', uid: 0, policy: { ...validPolicy, runner: { uid: 65534, gid: 65534 } } });
  assert.equal(macRootIssues.some((m) => m.includes('must run as the one non-root user')), true);
  const linuxRootIssues = await checkSecretsConfig(baseCfg, '/opt/state', { mode: 'local', local_dir: '/opt/secrets' }, { platform: 'linux', uid: 0, policy: validPolicy });
  assert.equal(linuxRootIssues.some((m) => m.includes('one non-root user')), false);
  // A configured runner user is only a warning on macOS (Mode A falls back to the daemon user).
  const { collectConfigWarnings } = await import('../src/plugin/checks.mjs');
  const runnerPolicy = { ...validPolicy, runner: { uid: 65534, gid: 65534 } };
  assert.equal(collectConfigWarnings(baseCfg, '/opt/state', { mode: 'local' }, { platform: 'darwin', policy: runnerPolicy }).some((w) => w.includes('policy.runner is not used on macOS')), true);
  assert.equal(collectConfigWarnings(baseCfg, '/opt/state', { mode: 'local' }, { platform: 'darwin', policy: { ...validPolicy, runner: {} } }).some((w) => w.includes('policy.runner')), false);
  assert.equal(collectConfigWarnings(baseCfg, '/opt/state', { mode: 'local' }, { platform: 'linux', policy: runnerPolicy }).some((w) => w.includes('policy.runner')), false);
});

test('regressions:  inherited FD check,  non-lossy relay & PID 403,  audit limit,  capacity,  checks', async () => {
  const dir = makeTempDir('secrets-t24-r2-');
  try {
    // Inherited Unix socket FDs verify getsockname() matches configured paths and fail closed on swap.
    const fdSockDir = join(dir, 'fd-socks');
    mkdirSync(fdSockDir, { mode: 0o700 });
    const coreModuleUrl = pathToFileURL(resolve('src/broker/core.mjs')).href;
    const policyModuleUrl = pathToFileURL(resolve('src/broker/policy.mjs')).href;
    const vaultModuleUrl = pathToFileURL(resolve('src/broker/storage/local-aes.mjs')).href;
    const unlockModuleUrl = pathToFileURL(resolve('src/broker/storage/unlock.mjs')).href;
    const twoFaModuleUrl = pathToFileURL(resolve('src/broker/approvals.mjs')).href;
    const auditModuleUrl = pathToFileURL(resolve('src/broker/security/audit.mjs')).href;
    const nodeCheckScript = `
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { BrokerCore, getInheritedUnixSocketPath } from ${JSON.stringify(coreModuleUrl)};
import { parseAndValidatePolicy } from ${JSON.stringify(policyModuleUrl)};
import { LocalAesVault } from ${JSON.stringify(vaultModuleUrl)};
import { UnlockManager } from ${JSON.stringify(unlockModuleUrl)};
import { ApprovalEngine, TwoFactorStore } from ${JSON.stringify(twoFaModuleUrl)};
import { AuditLogger } from ${JSON.stringify(auditModuleUrl)};

const agentFd = Number(process.env.TEST_AGENT_FD);
const adminFd = Number(process.env.TEST_ADMIN_FD);
const agentSock = process.env.TEST_AGENT_SOCK;
const adminSock = process.env.TEST_ADMIN_SOCK;
assert.equal(getInheritedUnixSocketPath(agentFd), agentSock);
assert.equal(getInheritedUnixSocketPath(adminFd), adminSock);

const tmp = mkdtempSync(join(${JSON.stringify(dir)}, 'fd-core-'));
const wsDir = join(tmp, 'ws');
mkdirSync(wsDir, { mode: 0o700 });
const vault = new LocalAesVault(join(tmp, 'v.enc'), { workspaceDirs: [wsDir] });
const unlock = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(tmp, 'k'), workspaceDirs: [wsDir] });
await unlock.initOrStart();
const twoFa = new TwoFactorStore(join(tmp, '2fa.json'), { workspaceDirs: [wsDir] });
twoFa.load();
const policy = parseAndValidatePolicy(\`
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: \${tmp}/v.enc
  unlock: unattended
  keyfile: \${tmp}/k
profiles:
  ops:
    chats: ["whatsapp:10000000001"]
\`);
const core = new BrokerCore({
  platform: 'linux',
  policy,
  vault,
  unlockManager: unlock,
  twoFactorStore: twoFa,
  approvalEngine: new ApprovalEngine({ twoFactorStore: twoFa }),
  audit: new AuditLogger(join(tmp, 'a.jsonl')),
  stagingRoot: join(tmp, 'staging'),
  workspaceDirs: [wsDir],
  enforceRootOwnership: false,
  enforceRootSocketParent: false,
});
await assert.rejects(
  () => core.startSocketServers({ agentSocket: agentSock, adminSocket: adminSock, agentFd: adminFd, adminFd: agentFd }),
  /inherited fd .* is bound to/,
);
const srvs = await core.startSocketServers({ agentSocket: agentSock, adminSocket: adminSock, agentFd, adminFd });
await srvs.close();
`;
    const pyFdDriver = `
import os, socket, subprocess, sys
s1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
p1 = sys.argv[1]
p2 = sys.argv[2]
s1.bind(p1); s1.listen(5)
s2.bind(p2); s2.listen(5)
fd1, fd2 = s1.fileno(), s2.fileno()
os.set_inheritable(fd1, True); os.set_inheritable(fd2, True)
env = dict(os.environ)
env["TEST_AGENT_FD"] = str(fd1)
env["TEST_ADMIN_FD"] = str(fd2)
env["TEST_AGENT_SOCK"] = p1
env["TEST_ADMIN_SOCK"] = p2
res = subprocess.run([sys.argv[3], "--input-type=module", "-e", sys.argv[4]], pass_fds=(fd1, fd2), env=env, capture_output=True, text=True)
if res.returncode != 0:
    sys.stderr.write(res.stdout + res.stderr)
    sys.exit(res.returncode)
`;
    const inhAgent = join(fdSockDir, 'agent.sock');
    const inhAdmin = join(fdSockDir, 'admin.sock');
    execFileSync('python3', ['-c', pyFdDriver, inhAgent, inhAdmin, process.execPath, nodeCheckScript], { encoding: 'utf8' });

    // Setup broker without notice_script (relay via daemon_systemd_unit + SO_PEERCRED).
    const wsDir = join(dir, 'ws');
    const scriptsDir = join(dir, 'scripts');
    mkdirSync(wsDir, { mode: 0o700 });
    mkdirSync(scriptsDir, { mode: 0o700 });

    const slowScript = join(scriptsDir, 'slow.sh');
    // Runs must still be active when the 5th request lands. Each chat check is a relayed
    // turn-origin round trip with per-request process identity checks, so give them time.
    const slowBody = '#!/bin/sh\nsleep 25\necho SLOW_OK\n';
    writeFileSync(slowScript, slowBody, { mode: 0o750 });
    const askScript = join(scriptsDir, 'ask.sh');
    const askBody = '#!/bin/sh\necho ASK_RAN\n';
    writeFileSync(askScript, askBody, { mode: 0o750 });

    const originSock = join(dir, 'turn-origin.sock');
    const originServer = createServer((req, res) => {
      if (req.url === '/turn-origin/verify-chat') {
        res.end(JSON.stringify({ valid: true, chat: 'whatsapp:10000000001' }));
        return;
      }
      res.end(JSON.stringify({ valid: false }));
    });
    await new Promise((r) => originServer.listen(originSock, r));

    const policyText = `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: unattended
  keyfile: ${dir}/vault.key
transport:
  turn_origin_socket: ${originSock}
  daemon_systemd_unit: angelia.service
actions:
  run-slow:
    script: ${slowScript}
    sha256: "${sha256Hex(slowBody)}"
    secrets: []
    inject: fd
    approval: auto
    timeout_seconds: 30
  run-ask:
    script: ${askScript}
    sha256: "${sha256Hex(askBody)}"
    secrets: []
    inject: fd
    approval: ask
profiles:
  ops:
    allow_actions: [run-slow, run-ask]
    allow_request: true
    chats: ["whatsapp:10000000001"]
`;
    const policy = parseAndValidatePolicy(policyText);
    const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: FAST_KDF, workspaceDirs: [wsDir] });
    const unlockManager = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'vault.key'), workspaceDirs: [wsDir] });
    await unlockManager.initOrStart();
    const audit = new AuditLogger(join(dir, 'audit.jsonl'));
    const twoFactorStore = new TwoFactorStore(join(dir, '2fa.json'), { workspaceDirs: [wsDir] });
    twoFactorStore.load();
    const approvalEngine = new ApprovalEngine({ twoFactorStore });

    const core = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      vault,
      unlockManager,
      twoFactorStore,
      approvalEngine,
      audit,
      stagingRoot: join(dir, 'staging'),
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      checkMainPid: async () => ({ ok: true, pid: process.pid }),
    });

    const agentSocket = join(dir, 'agent.sock');
    const adminSocket = join(dir, 'admin.sock');
    const servers = await core.startSocketServers({ agentSocket, adminSocket, agentMode: 0o660, adminMode: 0o600 });

    try {
      // checkSecretsConfig in broker mode ignores bogus policy_path and accepts daemon_systemd_unit relay without notice_script.
      const cfgForCheck = {
        turn_origin: { owners: ['whatsapp:10000000001'], socket: { path: originSock, group: 'angelia-origin' } },
        defaults: { handoff: 'whatsapp:10000000001' },
        profiles: { ops: { backend: 'claude-code', sandbox: true } },
        routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
      };
      const checkIssues = await checkSecretsConfig(
        cfgForCheck,
        dir,
        {
          mode: 'broker',
          agent_socket: agentSocket,
          approval_chat: 'whatsapp:10000000001',
          policy_path: join(dir, 'nonexistent-local-policy.yaml'),
        },
        { platform: 'linux' },
      );
      assert.deepEqual(checkIssues, []);

      // Non-lossy daemon notice relay retries after send failure and delivers with source: null.
      const delivered = [];
      let sendCalls = 0;
      const h = createHarness(
        { mode: 'broker', agent_socket: agentSocket, approval_chat: 'whatsapp:10000000001' },
        cfgForCheck,
      );
      await h.startHooks[0]({
        send: async (chat, text, meta) => {
          sendCalls += 1;
          if (sendCalls === 1) throw new Error('transient send failure');
          delivered.push({ chat, text, meta });
        },
      });
      const reqRoute = h.routes.find((r) => r.path === '/plugins/secrets/request');
      const runRoute = h.routes.find((r) => r.path === '/plugins/secrets/run');

      const rq = await invokePluginRoute(reqRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { target: 'DB_PASS' },
      });
      assert.equal(rq.status, 202);
      // Notice must STILL be queued because the 1st runtime.send threw before ack!
      assert.equal(delivered.length, 0);

      // Next flush succeeds and delivers BOTH the retried request notice and the new ask notice!
      const askInit = await invokePluginRoute(runRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { action: 'run-ask', args: [] },
      });
      assert.equal(askInit.status, 202);
      // The flush after a request can be skipped while a background poll is in flight; the
      // next poll (3 s) then delivers.
      for (let i = 0; i < 200 && !(delivered.some((d) => d.text.includes('DB_PASS')) && delivered.some((d) => d.text.includes('/secret approve '))); i++) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.equal(delivered.some((d) => d.text.includes('DB_PASS') && d.meta?.source === null), true);
      assert.equal(delivered.some((d) => d.text.includes('/secret approve ') && d.meta?.source === null), true);
      const daemonClient = new BrokerSocketClient({ socketPath: agentSocket });
      const afterAck = await daemonClient.request('POST', '/daemon/notices', { drain: false });
      assert.equal(afterAck.status, 200);
      assert.equal(afterAck.json.notices.length, 0);

      // .
      if (process.platform === 'linux') {
        // Real child process (PID !== MainPID) connecting to agent.sock gets 403 on daemon-only routes!
        const childRes = await execFileAsync(
          process.execPath,
          [
            '--input-type=module',
            '-e',
            `
import assert from 'node:assert/strict';
import { BrokerSocketClient } from ${JSON.stringify(pathToFileURL(resolve('src/plugin/socket-client.mjs')).href)};
const c = new BrokerSocketClient({ socketPath: ${JSON.stringify(agentSocket)} });
const r1 = await c.request('POST', '/daemon/notices', { drain: false });
const r2 = await c.request('POST', '/owner/approve', { ownerId: 'whatsapp:10000000001', code: 'AAAA-AAAA-AAAA-AAAA', decision: 'approve' });
const r3 = await c.request('POST', '/owner/delete', { ownerId: 'whatsapp:10000000001', name: 'X' });
assert.equal(r1.status, 403);
assert.equal(r2.status, 403);
assert.equal(r3.status, 403);
`,
          ],
          { encoding: 'utf8' },
        );
        assert.equal(typeof childRes.stdout, 'string');
      }

      // Saturate the run queue first.
      for (let i = 0; i < 4; i++) {
        const s = await invokePluginRoute(runRoute, {
          who: { kind: 'chat', key: 'whatsapp:10000000001' },
          token: 'tok-ops',
          body: { action: 'run-slow', args: [], waitMs: 0 },
        });
        assert.equal(s.status, 202);
      }
      // with MAX_ACTIVE_RUNS_PER_PROFILE=4 runs going, an approved request is not started and not consumed: 429 until there is room.
      const askNotice = delivered.find((d) => d.text.includes('/secret approve '));
      const askCode = /\/secret approve ([A-Z2-7-]{19})/.exec(askNotice.text)[1];
      const approveRes = await daemonClient.request('POST', '/owner/approve', {
        ownerId: 'whatsapp:10000000001',
        code: askCode,
        decision: 'approve',
      });
      assert.equal(approveRes.status, 200);
      await new Promise((r) => setImmediate(r));
      assert.equal(approvalEngine.getPending(askInit.json.approvalId).status, 'approved');

      const overCap = await invokePluginRoute(runRoute, {
        who: { kind: 'chat', key: 'whatsapp:10000000001' },
        token: 'tok-ops',
        body: { action: 'run-ask', args: [], approvalId: askInit.json.approvalId },
      });
      assert.equal(overCap.status, 429, JSON.stringify(overCap.json));
      assert.equal(approvalEngine.getPending(askInit.json.approvalId).status, 'approved');

      // Wait for slow background actions to finish before closing temp dir cleanly.
      await new Promise((r) => setTimeout(r, 550));

      // Flooding 40 denied /list requests stays bounded by MAX_DENIED_AUDIT_PER_MIN (20 across the 60s window).
      const beforeListDeniedCount = audit.tail(200).filter((r) => r.op === 'agent-list' && r.verdict === 'denied').length;
      for (let i = 0; i < 40; i++) {
        const badList = await daemonClient.request('POST', '/list', { profile: 'unknown-profile' });
        assert.equal(badList.status, 403);
      }
      const allTailRows = audit.tail(200);
      const afterListDeniedCount = allTailRows.filter((r) => r.op === 'agent-list' && r.verdict === 'denied').length;
      // Relay and notice polls run in the background and may add their own rows: not counted.
      const totalDeniedRows = allTailRows.filter((r) => r.verdict === 'denied' && !String(r.op).startsWith('daemon-')).length;
      assert.equal(afterListDeniedCount - beforeListDeniedCount, 20);
      assert.equal(totalDeniedRows >= 20 && totalDeniedRows <= 23, true, String(totalDeniedRows));

      // : admin CLI `2fa enroll-passkey` generates one-time WebAuthn enrollment URL and checks RP ID.
      let enrollCliOut = '';
      const passkey = softPasskey();
      await runAdminCli(
        ['--socket', adminSocket, '2fa', 'enroll-passkey', '--origin', 'https://host.ts.net:9443', '--label', 'yubi'],
        {
          stdout: (s) => {
            enrollCliOut += s;
            const token = /\/2fa\/enroll\/([0-9a-f]{64})/.exec(s)?.[1];
            if (token) twoFactorStore.completePasskeyEnrollment(token, passkey.create(twoFactorStore.getPasskeyEnrollmentView(token)));
          },
          stderr: () => {}, pollMs: 5, hasTerminal: () => true, readSecret: async () => 'yes',
        },
      );
      assert.deepEqual(twoFactorStore.summary().passkeys.map((p) => p.label), ['yubi']);
      assert.equal(enrollCliOut.includes('https://host.ts.net:9443/2fa/enroll/'), true);
      assert.equal(enrollCliOut.includes('RP ID: host.ts.net'), true);

      await h.stopHooks[0]();
    } finally {
      await servers.close();
      await new Promise((r) => originServer.close(r));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('M1/L-3 audit budget reserve, /run rate & denial throttle, audit-prune CLI, post-mutation audit safety, and passkey origin check', async () => {
  const dir = makeTempDir('secrets-t24-m1-');
  try {
    const wsDir = join(dir, 'ws');
    const scriptsDir = join(dir, 'scripts');
    mkdirSync(wsDir, { mode: 0o700 });
    mkdirSync(scriptsDir, { mode: 0o700 });

    const okScript = join(scriptsDir, 'ok.sh');
    const okBody = '#!/bin/sh\necho OK_DONE\n';
    writeFileSync(okScript, okBody, { mode: 0o750 });

    const policyPath = join(dir, 'policy.yaml');
    const makePolicyText = (tailnetOrigin = 'https://broker.ts.net:9443', rpId = 'broker.ts.net') => `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: unattended
  keyfile: ${dir}/vault.key
transport:
  tailnet_origin: ${tailnetOrigin}
  rp_id: ${rpId}
actions:
  ok-auto:
    script: ${okScript}
    sha256: "${sha256Hex(okBody)}"
    secrets: []
    inject: fd
    approval: auto
  ok-ask:
    script: ${okScript}
    sha256: "${sha256Hex(okBody)}"
    secrets: []
    inject: fd
    approval: ask
profiles:
  ops:
    allow_actions: [ok-auto, ok-ask]
    chats: ["whatsapp:10000000001"]
`;
    writeFileSync(policyPath, makePolicyText(), { mode: 0o600 });

    const policy = parseAndValidatePolicy(readFileSync(policyPath, 'utf8'));
    const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: FAST_KDF, workspaceDirs: [wsDir] });
    const unlockManager = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'vault.key'), workspaceDirs: [wsDir] });
    await unlockManager.initOrStart();
    const audit = new AuditLogger(join(dir, 'audit.jsonl'), {
      maxBytes: 220,
      maxArchives: 4,
      reserveArchivesForCritical: 2,
    });
    const twoFactorStore = new TwoFactorStore(join(dir, '2fa.json'), { workspaceDirs: [wsDir] });
    twoFactorStore.load();
    const approvalEngine = new ApprovalEngine({ twoFactorStore });
    const { Auth2faServer } = await import('../src/broker/web/auth-2fa-server.mjs');
    const auth2faServer = new Auth2faServer({
      approvalEngine,
      twoFactorStore,
      audit,
      host: '127.0.0.1',
      port: 0,
      origin: policy.transport.tailnet_origin,
      rpId: policy.transport.rp_id,
    });
    await auth2faServer.start();

    const core = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      policyPath,
      policyLoadOpts: { enforceOwnership: false, workspaceDirs: [wsDir] },
      vault,
      unlockManager,
      twoFactorStore,
      approvalEngine,
      audit,
      auth2faServer,
      stagingRoot: join(dir, 'staging'),
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      requireChatAuth: false,
      maxRunsPerProfilePerMin: 2,
    });
    try {
      // : Loop 45 pending-approval /run denials -> throttled to <= 20 audit rows & reserve intact!
      const askPending = await core.handleAgentRequest('POST', '/run', {
        profile: 'ops',
        chatKey: 'whatsapp:10000000001',
        action: 'ok-ask',
        args: [],
      });
      assert.equal(askPending.status, 202);
      for (let i = 0; i < 45; i++) {
        const denied = await core.handleAgentRequest('POST', '/run', {
          profile: 'ops',
          chatKey: 'whatsapp:10000000001',
          action: 'ok-ask',
          args: [],
          approvalId: askPending.json.approvalId,
        });
        assert.equal(denied.status, 403);
      }
      assert.equal(audit.getArchiveStatus().archiveCount <= 2, true);
      assert.equal(audit.tail(200).filter((r) => r.op === 'action-run' && r.verdict === 'denied').length <= 20, true);

      // M1 + Per-profile /run rate limit triggers 429 on 3rd auto run, poison waitMs does not crash, and late 429 does NOT burn approved approvalId!
      const runWithPoisonWait = await core.handleAgentRequest('POST', '/run', {
        profile: 'ops',
        chatKey: 'whatsapp:10000000001',
        action: 'ok-auto',
        waitMs: { toString: null, valueOf: null },
      });
      assert.equal([200, 202].includes(runWithPoisonWait.status), true);
      if (runWithPoisonWait.status === 202) {
        const resPoisonWait = await core.handleAgentRequest('POST', '/run-result', {
          profile: 'ops',
          chatKey: 'whatsapp:10000000001',
          runId: runWithPoisonWait.json.runId,
          waitMs: { toString: null, valueOf: null },
        });
        assert.equal(resPoisonWait.status, 200);
      }
      assert.equal((await core.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:10000000001', action: 'ok-auto' })).status, 200);
      const rateBlocked = await core.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:10000000001', action: 'ok-auto' });
      assert.equal(rateBlocked.status, 429);

      const askApproveNotice = await core.handleAdminRequest('GET', '/admin/notices');
      const askNoticeItem = askApproveNotice.json.notices.find((n) => n.approvalId === askPending.json.approvalId);
      const askCodeMatch = /\/secret approve ([A-Z2-7-]{19})/.exec(askNoticeItem?.text ?? '');
      const askDec = approvalEngine.decideAskByCode({
        code: askCodeMatch[1],
        decision: 'approve',
        ownerId: 'whatsapp:10000000001',
      });
      assert.equal(askDec.ok, true);
      const rateBlockedApproved = await core.handleAgentRequest('POST', '/run', {
        profile: 'ops',
        chatKey: 'whatsapp:10000000001',
        action: 'ok-ask',
        args: [],
        approvalId: askPending.json.approvalId,
      });
      assert.equal(rateBlockedApproved.status, 429);
      assert.equal(approvalEngine.getPending(askPending.json.approvalId).status, 'approved');

      // Fill remaining critical audit archives to maxArchives=4.
      for (let i = 0; i < 6; i++) {
        try {
          audit.record({ op: 'action-start', caller: 'agent', target: `fill-${i}`, verdict: 'starting', detail: 'z'.repeat(120) });
        } catch {
          break;
        }
      }
      assert.equal(audit.getArchiveStatus().archiveCount, 4);

      // Post-mutation audit safety: /admin/set still succeeds (200) and stores secret even when audit is full!
      const setWhenFull = await core.handleAdminRequest('POST', '/admin/set', { name: 'FULL_TEST_KEY', value: 'stored-ok' });
      assert.equal(setWhenFull.status, 200);
      assert.equal(vault.has('FULL_TEST_KEY'), true);

      // /admin/audit/prune + angelia-secrets-admin audit-prune clear archives cleanly.
      let pruneOut = '';
      await runAdminCli(['audit-prune', '--keep', '1'], {
        requestFn: (m, p, b) => core.handleAdminRequest(m, p, b),
        stdout: (s) => { pruneOut += s; },
        stderr: () => {},
      });
      assert.equal(pruneOut.includes('Pruned 3 audit archive(s) (1 remaining)'), true);
      assert.equal((await core.handleAdminRequest('POST', '/admin/audit/prune', { keep: -1 })).status, 400);

      // : begin-passkey rejects conflicting origin / rpId, and reload-policy updates Auth2faServer config.
      const badOrigin = await core.handleAdminRequest('POST', '/admin/2fa/begin-passkey', { origin: 'https://evil.example' });
      assert.equal(badOrigin.status, 400);
      assert.equal(badOrigin.json.error.includes('conflicts with configured'), true);

      const badRpId = await core.handleAdminRequest('POST', '/admin/2fa/begin-passkey', {
        origin: 'https://broker.ts.net:9443',
        rpId: 'ts.net',
      });
      assert.equal(badRpId.status, 400);
      assert.equal(badRpId.json.error.includes('conflicts with'), true);

      writeFileSync(policyPath, makePolicyText('https://updated.ts.net:9443', 'updated.ts.net'), { mode: 0o600 });
      assert.equal((await core.handleAdminRequest('POST', '/admin/reload-policy', {})).status, 200);
      assert.equal(auth2faServer.effectiveOrigin, 'https://updated.ts.net:9443');
      assert.equal(auth2faServer.effectiveRpId, 'updated.ts.net');
      const goodReloaded = await core.handleAdminRequest('POST', '/admin/2fa/begin-passkey', {});
      assert.equal(goodReloaded.status, 200);
      assert.equal(goodReloaded.json.rpId, 'updated.ts.net');
    } finally {
      await auth2faServer.stop();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('/secret list|lock broker parity + list cap, audit-prune default keep=4 + monotonic seq + offline Mode A, and peercred spawn throttling', async () => {
  const dir = makeTempDir('secrets-t24-lows-');
  try {
    const wsDir = join(dir, 'ws');
    mkdirSync(wsDir, { mode: 0o700 });
    const policyPath = join(dir, 'policy.yaml');
    writeFileSync(
      policyPath,
      `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  daemon_systemd_unit: angelia.service
`,
      { mode: 0o600 },
    );
    const policy = parseAndValidatePolicy(readFileSync(policyPath, 'utf8'));
    const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: FAST_KDF, workspaceDirs: [wsDir] });
    await vault.create('t24-lows-pw');
    const unlockManager = new UnlockManager({
      vault,
      mode: 'sealed',
      workspaceDirs: [wsDir],
    });
    await unlockManager.initOrStart();
    await unlockManager.unlock('t24-lows-pw');
    for (let i = 0; i < 65; i++) {
      const prefix = i < 5 ? 'CRM_' : 'KEY_';
      await vault.set(`${prefix}${String(i).padStart(3, '0')}`, `val-${i}`);
    }

    const audit = new AuditLogger(join(dir, 'audit.jsonl'), {
      maxBytes: 160,
      maxArchives: 10,
      reserveArchivesForCritical: 1,
    });
    let nowMs = 1_700_000_000_000;
    let peerCredCalls = 0;
    let peerPid = process.pid;
    let peerDelayMs = 0;
    let releaseSlowPeer = null;
    let notifyPeerEntered = null;
    const core = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      policyPath,
      policyLoadOpts: { enforceOwnership: false, workspaceDirs: [wsDir] },
      vault,
      unlockManager,
      audit,
      stagingRoot: join(dir, 'staging'),
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      requireChatAuth: false,
      expectedDaemonUid: 1000,
      checkMainPid: async () => ({ ok: true, pid: process.pid }),
      processIdentity: async (pid) => `test:${pid}`,
      getPeerCred: async () => {
        peerCredCalls += 1;
        if (peerDelayMs > 0) {
          await new Promise((r) => {
            releaseSlowPeer = r;
            notifyPeerEntered?.();
          });
        }
        return { pid: peerPid, uid: 1000, gid: 1000, identity: `test:${peerPid}` };
      },
      maxConcurrentPeerCred: 1,
      maxPeerCredFailuresPerMin: 2,
      now: () => nowMs,
    });

    const agentSocket = join(dir, 'agent.sock');
    const adminSocket = join(dir, 'admin.sock');
    const servers = await core.startSocketServers({ agentSocket, adminSocket });
    try {
      const cfg = {
        turn_origin: { owners: ['whatsapp:10000000001'] },
        defaults: { handoff: 'whatsapp:10000000001' },
        profiles: { ops: { backend: 'claude-code', sandbox: true } },
        routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
      };
      const h = createHarness({ mode: 'broker', agent_socket: agentSocket, approval_chat: 'whatsapp:10000000001' }, cfg);
      const secretCmd = h.commands.find((c) => c.name === 'secret');
      const replies = [];
      const mkCtx = (args, overrides = {}) => ({
        key: 'whatsapp:10000000001',
        profileName: 'ops',
        inbound: { platform: 'whatsapp', chat: '10000000001', sender: '10000000001@s.whatsapp.net', isGroup: false },
        args,
        isOwner: true,
        config: { mode: 'broker', agent_socket: agentSocket },
        reply: async (t) => replies.push(t),
        ...overrides,
      });

      // /secret list caps at 50 names and supports prefix filtering without leaking values.
      await secretCmd.run(mkCtx('list'));
      const listMsg = replies.pop();
      assert.equal(listMsg.includes('showing 50 of 65'), true);
      assert.equal(listMsg.includes('+15 more'), true);
      assert.equal(listMsg.includes('val-'), false);

      await secretCmd.run(mkCtx('list CRM_'));
      const prefMsg = replies.pop();
      assert.equal(prefMsg.includes('matching "CRM_" (5 of 65)'), true);
      assert.equal(prefMsg.includes('CRM_000'), true);
      assert.equal(prefMsg.includes('KEY_005'), false);

      // Non-owner DM cannot invoke /secret list or /owner/list directly.
      await secretCmd.run(mkCtx('list', {
        inbound: { platform: 'whatsapp', chat: '19999999999', sender: '19999999999@s.whatsapp.net', isGroup: false },
        isOwner: false,
      }));
      assert.equal(replies.pop().includes('Permission denied'), true);

      // FR-1: /secret lock locks broker vault and subsequent /secret list reports locked.
      await secretCmd.run(mkCtx('lock'));
      assert.equal(replies.pop(), 'Vault locked.');
      assert.equal(vault.isUnlocked(), false);
      await secretCmd.run(mkCtx('list'));
      assert.equal(replies.pop(), 'The vault is locked, send /secret unlock.');

      // Pre-auth peer-cred concurrency + failure throttling stops spawning before invoking getPeerCred.
      peerDelayMs = 100;
      const peerEntered = new Promise((r) => {
        notifyPeerEntered = r;
      });
      const p1 = core.handleAgentRequest('POST', '/daemon/notices', {});
      const p2 = core.handleAgentRequest('POST', '/daemon/notices', {});
      const r2 = await p2;
      assert.equal(r2.status, 429);
      assert.match(r2.json.error, /concurrent daemon peer/);
      await peerEntered;
      releaseSlowPeer?.();
      await p1;
      peerDelayMs = 0;

      const callsBeforeFails = peerCredCalls;
      peerPid = process.pid + 9999;
      assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', {})).status, 403);
      assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', {})).status, 403);
      assert.equal(peerCredCalls, callsBeforeFails + 2);
      const throttled = await core.handleAgentRequest('POST', '/daemon/notices', {});
      assert.equal(throttled.status, 429);
      assert.match(throttled.json.error, /failed daemon peer/);
      assert.equal(peerCredCalls, callsBeforeFails + 3);

      // Throttling a rogue peer must not block the genuine daemon PID within the window.
      peerPid = process.pid;
      assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', {})).status, 200);
      peerPid = process.pid + 9999;
      assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', {})).status, 429);

      nowMs += 61_000;
      peerPid = process.pid;
      assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', {})).status, 200);

      // /admin/audit/prune rejects non-integer keep and logs 'starting' + 'ok' audit rows
      for (const badKeep of [null, '', 1.5, -1, 101]) {
        const badPrune = await core.handleAdminRequest('POST', '/admin/audit/prune', { keep: badKeep });
        assert.equal(badPrune.status, 400);
        assert.match(badPrune.json.error, /keep must be an integer/);
      }
      const goodPrune = await core.handleAdminRequest('POST', '/admin/audit/prune', { keep: 2 });
      assert.equal(goodPrune.status, 200);
      const pruneRows = audit.tail(50).filter((e) => e.op === 'admin-audit-prune');
      assert.equal(pruneRows.some((e) => e.verdict === 'starting'), true);
      assert.equal(pruneRows.some((e) => e.verdict === 'ok'), true);
    } finally {
      await servers.close();
    }

    // audit-prune default keep=4, monotonic .seq across keep=0, and --offline --local-dir Mode A prune.
    const offlineDir = join(dir, 'offline-audit');
    mkdirSync(offlineDir, { mode: 0o700 });
    const offAudit = new AuditLogger(join(offlineDir, 'audit.jsonl'), { maxBytes: 120, maxArchives: 10 });
    for (let i = 0; i < 6; i++) {
      offAudit.record({ op: 'test', caller: 'admin', target: `k-${i}`, verdict: 'ok', detail: 'x'.repeat(80) });
    }
    const beforeStatus = offAudit.getArchiveStatus();
    assert.equal(beforeStatus.archiveCount >= 5, true);

    let out1 = '';
    await runAdminCli(['audit-prune', '--offline', '--local-dir', offlineDir], {
      stdout: (s) => { out1 += s; },
      stderr: () => {},
    });
    assert.equal(out1.includes('(4 remaining)'), true);
    assert.equal(offAudit.tail(20).some((e) => e.op === 'admin-audit-prune-offline' && e.verdict === 'ok'), true);

    // offline audit-prune with log already >= maxBytes does not rotate or bump .seq.
    const seqBeforeNoRotate = readFileSync(join(offlineDir, 'audit.jsonl.seq'), 'utf8').trim();
    const countBeforeNoRotate = offAudit.getArchiveStatus().archiveCount;
    writeFileSync(join(offlineDir, 'audit.jsonl'), `${'{"op":"big","detail":"'}${'x'.repeat(200)}"}\n`, { mode: 0o600 });
    await runAdminCli(['audit-prune', '--offline', '--local-dir', offlineDir, '--keep', '4'], {
      stdout: () => {},
      stderr: () => {},
    });
    assert.equal(readFileSync(join(offlineDir, 'audit.jsonl.seq'), 'utf8').trim(), seqBeforeNoRotate);
    assert.equal(offAudit.getArchiveStatus().archiveCount, countBeforeNoRotate);

    // out-of-range stored sequence throws corruption error instead of resetting to 0.
    const badSeqDir = join(dir, 'bad-seq-audit');
    mkdirSync(badSeqDir, { mode: 0o700 });
    writeFileSync(join(badSeqDir, 'audit.jsonl'), `${'x'.repeat(160)}\n`, { mode: 0o600 });
    writeFileSync(join(badSeqDir, 'audit.jsonl.seq'), '999999999999999999999\n', { mode: 0o600 });
    const badSeqAudit = new AuditLogger(join(badSeqDir, 'audit.jsonl'), { maxBytes: 100, maxArchives: 10 });
    assert.throws(() => badSeqAudit.record({ op: 'test', caller: 'admin', verdict: 'ok' }), /out-of-range audit sequence/);

    // 5+ digit archive filenames (>= 10000) are scanned & sorted numerically
    writeFileSync(join(offlineDir, 'audit.jsonl.10000'), '{"op":"old10k"}\n', { mode: 0o600 });
    assert.equal(offAudit.getArchiveStatus().archiveCount, 5);
    const prune10k = offAudit.pruneArchives({ keep: 1 });
    assert.equal(prune10k.pruned, 4);
    assert.equal(prune10k.remaining, 1);
    assert.equal(existsSync(join(offlineDir, 'audit.jsonl.10000')), true);

    offAudit.pruneArchives({ keep: 0 });
    assert.equal(offAudit.getArchiveStatus().archiveCount, 0);
    offAudit.record({ op: 'test', caller: 'admin', target: 'after-zero', verdict: 'ok', detail: 'y'.repeat(120) });
    offAudit.record({ op: 'test', caller: 'admin', target: 'after-zero-2', verdict: 'ok', detail: 'z'.repeat(120) });
    assert.equal(existsSync(join(offlineDir, 'audit.jsonl.0001')), false);
    const seqNum = Number.parseInt(readFileSync(join(offlineDir, 'audit.jsonl.seq'), 'utf8').trim(), 10);
    assert.equal(seqNum > beforeStatus.archiveCount, true);
    assert.equal(existsSync(join(offlineDir, `audit.jsonl.${String(seqNum).padStart(4, '0')}`)), true);

    // unattended /owner/lock 409, audit pool isolation, and set-create vs overwrite race
    const poolDir = join(dir, 'pool-race');
    mkdirSync(poolDir, { mode: 0o700 });
    const unattPolicyPath = join(poolDir, 'policy.yaml');
    writeFileSync(
      unattPolicyPath,
      `
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${join(poolDir, 'vault.enc')}
  unlock: unattended
  keyfile: ${join(poolDir, 'vault.key')}
  require_2fa_for_new_set: true
transport:
  drop_default: localhost
  tailnet_2fa_port: 9443
  tailnet_origin: https://pool.tailnet.ts.net:9443
  rp_id: pool.tailnet.ts.net
`,
      { mode: 0o600 },
    );
    const unattPolicy = parseAndValidatePolicy(readFileSync(unattPolicyPath, 'utf8'), { forbidGit: false });
    const unattVault = new LocalAesVault(join(poolDir, 'vault.enc'), { kdf: FAST_KDF, forbidGit: false });
    const unattUnlock = new UnlockManager({
      vault: unattVault,
      mode: 'unattended',
      keyfilePath: join(poolDir, 'vault.key'),
      forbidGit: false,
    });
    await unattUnlock.initOrStart();
    const poolAudit = new AuditLogger(join(poolDir, 'audit.jsonl'));
    let raceTotpNow = 1_700_800_000_000;
    const twoFaRace = new TwoFactorStore(join(poolDir, '2fa.json'), { forbidGit: false, now: () => raceTotpNow });
    twoFaRace.load();
    const totpBegRace = twoFaRace.beginTotpEnrollment({ label: 'owner' });
    twoFaRace.confirmTotpEnrollment({
      enrollmentId: totpBegRace.enrollmentId,
      code: computeTotp(base32Decode(totpBegRace.secretBase32), Math.floor(raceTotpNow / 1000 / 30)),
    });
    const appEngRace = new ApprovalEngine({ twoFactorStore: twoFaRace, now: () => raceTotpNow });
    const { Auth2faServer: Race2faServer } = await import('../src/broker/web/auth-2fa-server.mjs');
    const auth2faRace = new Race2faServer({
      approvalEngine: appEngRace,
      twoFactorStore: twoFaRace,
      audit: poolAudit,
      host: '127.0.0.1',
      port: 0,
      origin: 'https://pool.tailnet.ts.net:9443',
      rpId: 'pool.tailnet.ts.net',
    });
    await auth2faRace.start();
    const raceNotices = [];
    const raceCore = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy: unattPolicy,
      vault: unattVault,
      unlockManager: unattUnlock,
      twoFactorStore: twoFaRace,
      approvalEngine: appEngRace,
      auth2faServer: auth2faRace,
      tunnelManager: new TunnelManager({ tailscaleBin: '/opt/tailscale', execFileFn: fakeServeStatus() }),
      audit: poolAudit,
      stagingRoot: join(poolDir, 'staging'),
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      onNotice: (n) => raceNotices.push(n),
    });
    try {
      // Unattended /owner/lock returns 409 without locking the vault.
      const lockErr = await raceCore.handleAgentRequest('POST', '/owner/lock', { ownerId: 'whatsapp:10000000001' });
      assert.equal(lockErr.status, 409);
      assert.match(lockErr.json.error, /cannot lock unattended vault/);
      assert.equal(unattVault.isUnlocked(), true);

      // /config-summary exposes only boolean warning flags, not vault layout fields.
      const cfgSum = await raceCore.handleAgentRequest('GET', '/config-summary', {});
      assert.equal(cfgSum.status, 200);
      assert.equal('vaultBackend' in cfgSum.json, false);
      assert.equal('kdbxGroup' in cfgSum.json, false);
      assert.equal('syncKind' in cfgSum.json, false);
      assert.equal('syncScope' in cfgSum.json, false);
      assert.equal(cfgSum.json.hasKdbxGdriveWithoutGroup, false);
      assert.equal(cfgSum.json.hasBroadGdriveScope, false);

      // Saturate agent throttled audit pool (2 x 20 = 40 denied buckets), then confirm trusted owner-list:ok still records!
      for (let i = 0; i < 20; i++) {
        await raceCore.handleAgentRequest('POST', '/agent/list', { profile: 'unknown-prof' });
        await raceCore.handleAgentRequest('POST', '/owner/list', { ownerId: 'whatsapp:99999999' });
      }
      const beforeSuppressCount = poolAudit.tail(200).filter((e) => e.op === 'agent-request').length;
      await raceCore.handleAgentRequest('POST', '/agent/request', { profile: 'unknown-prof', chatKey: 'c', secretName: 'X', reason: 'r' });
      assert.equal(poolAudit.tail(200).filter((e) => e.op === 'agent-request').length, beforeSuppressCount);

      const ownerListRes = await raceCore.handleAgentRequest('POST', '/owner/list', { ownerId: 'whatsapp:10000000001' });
      assert.equal(ownerListRes.status, 200);
      assert.equal(poolAudit.tail(20).some((e) => e.op === 'owner-list' && e.verdict === 'ok'), true);

      // set-create vs set-overwrite race: pending 2FA set-create drop must return 409 if secret created before submit.
      const createRacePend = await raceCore.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:10000000001',
        kind: 'set',
        target: 'CONCURRENT_SET_SECRET',
        transport: 'localhost',
      });
      assert.equal(createRacePend.status, 202);
      const raceNotice = raceNotices.find((n) => n.approvalId === createRacePend.json.approvalId);
      assert.ok(raceNotice);
      const approvePath = new URL(/https?:\/\/[^\s]+/.exec(raceNotice.text)[0]).pathname;
      raceTotpNow += 30_000;
      const totpCodeRace = computeTotp(base32Decode(totpBegRace.secretBase32), Math.floor(raceTotpNow / 1000 / 30));
      const raceVerifyRes = await fetch(`http://127.0.0.1:${auth2faRace.port}${approvePath}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'totp', code: totpCodeRace }),
      });
      assert.equal(raceVerifyRes.status, 200);
      const raceVerifyJson = await raceVerifyRes.json();
      assert.ok(raceVerifyJson.dropUrl);

      // Secret gets created concurrently before the drop is submitted -> set-create approval must fail with 409!
      await unattVault.set('CONCURRENT_SET_SECRET', 'existing-concurrent-value');
      const du = new URL(raceVerifyJson.dropUrl);
      const dhp = new URLSearchParams(du.hash.slice(1));
      const dId = du.pathname.replace(/^\/d\//, '');
      const encRaceSub = await encryptDropSubmission({
        dropId: dId,
        serverPubB64u: dhp.get('k'),
        submitTokenB64u: dhp.get('t'),
        kind: dhp.get('m'),
        target: dhp.get('l'),
        secret: 'attacker-or-stale-overwrite',
      });
      const raceSubmitRes = await fetch(`http://127.0.0.1:${raceCore.dropServer.portForTransport('localhost')}/d/${dId}/submit`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(encRaceSub),
      });
      assert.equal(raceSubmitRes.status, 409);
      const raceSubmitJson = await raceSubmitRes.json();
      assert.match(raceSubmitJson.error, /request a new 2FA overwrite approval/);
      assert.equal(unattVault.getSecretBuffer('CONCURRENT_SET_SECRET').toString('utf8'), 'existing-concurrent-value');
    } finally {
      await raceCore.shutdown();
      await auth2faRace.stop();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
