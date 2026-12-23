import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { request as httpRequest } from 'node:http';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import plugin, { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { ApprovalEngine, TwoFactorStore, base32Decode, computeTotp } from '../src/broker/approvals.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { TunnelManager } from '../src/broker/web/tunnels.mjs';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import { parseDropUrl } from './helpers/index.mjs';

const FAST_KDF = { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 };

function rawHttp({ port, method = 'GET', path = '/', headers = {}, body = undefined }) {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest({ hostname: '127.0.0.1', port, method, path, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          json = null;
        }
        resolveReq({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', rejectReq);
    if (body !== undefined) req.end(body);
    else req.end();
  });
}


function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

test('TunnelManager tailscale start/stop reset, port preservation, funnel block, and async cloudflared faults', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t32-tun-'));
  try {
    const logPath = join(dir, 'ts-calls.log');
    const stateModePath = join(dir, 'ts-mode.txt');
    const tsBin = join(dir, 'fake-tailscale');
    writeFileSync(
      tsBin,
      `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, args.join(' ') + '\\n');
const mode = fs.existsSync(${JSON.stringify(stateModePath)}) ? fs.readFileSync(${JSON.stringify(stateModePath)}, 'utf8').trim() : 'clean';
if (args[0] === 'serve' && args[1] === 'status' && args.includes('--json')) {
  if (mode === 'other-ports') {
    process.stdout.write(JSON.stringify({
      Web: {
        'node.tailnet.ts.net:443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:8787' } } },
        'node.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1234' } } },
      },
      AllowFunnel: { 'node.tailnet.ts.net:443': true },
    }));
  } else if (mode === 'funnel-drop') {
    process.stdout.write(JSON.stringify({
      Web: { 'node.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1234' } } } },
      AllowFunnel: { 'node.tailnet.ts.net:8443': true },
    }));
  } else {
    process.stdout.write(JSON.stringify({
      Web: { 'node.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1234' } } } },
      AllowFunnel: {},
    }));
  }
  process.exit(0);
}
if (args[0] === 'status' && args.includes('--json')) {
  process.stdout.write(JSON.stringify({ Self: { DNSName: 'node.tailnet.ts.net.' } }));
  process.exit(0);
}
process.exit(0);
`,
      { mode: 0o755 },
    );
    chmodSync(tsBin, 0o755);

    const cfPidPath = join(dir, 'cf.pid');
    const cfModePath = join(dir, 'cf-mode.txt');
    const cfBin = join(dir, 'fake-cloudflared');
    writeFileSync(
      cfBin,
      `#!${process.execPath}
const fs = require('node:fs');
const mode = fs.existsSync(${JSON.stringify(cfModePath)}) ? fs.readFileSync(${JSON.stringify(cfModePath)}, 'utf8').trim() : 'ok';
fs.writeFileSync(${JSON.stringify(cfPidPath)}, String(process.pid));
if (mode === 'crash') {
  process.stderr.write('fatal tunnel init error\\n');
  process.exit(2);
}
if (mode === 'hang') {
  setInterval(() => {}, 1000);
} else {
  process.stderr.write('2026-12-13T16:00:00Z INF +-----------------------------+\\n');
  process.stderr.write('2026-12-13T16:00:00Z INF |  https://unit-drop-123.trycloudflare.com  |\\n');
  setInterval(() => {}, 1000);
}
process.on('SIGTERM', () => process.exit(0));
`,
      { mode: 0o755 },
    );
    chmodSync(cfBin, 0o755);

    // 1. Tailscale with no other ports: runs reset on start & stop
    writeFileSync(stateModePath, 'clean');
    const tm = new TunnelManager({
      tailscaleBin: tsBin,
      cloudflaredBin: cfBin,
      tailscaleDropPort: 8443,
      // Node fake-binary cold start can exceed 400ms on slower macOS hosts under load.
      startupTimeoutMs: 3000,
    });
    const tsAcquire = await tm.acquire('tailscale', 45123);
    assert.equal(tsAcquire.baseUrl, 'https://node.tailnet.ts.net:8443');
    await tm.release('tailscale');
    const calls1 = readFileSync(logPath, 'utf8').trim().split('\n');
    assert.equal(calls1.filter((l) => l === 'serve reset').length, 2, 'reset must run on start and stop');

    // 2. Tailscale with other active port (443): preserves 443 and only turns off --https=8443
    writeFileSync(logPath, '');
    writeFileSync(stateModePath, 'other-ports');
    await tm.acquire('tailscale', 45124);
    await tm.release('tailscale');
    const calls2 = readFileSync(logPath, 'utf8').trim().split('\n');
    assert.equal(calls2.some((l) => l === 'serve reset'), false, 'must preserve existing 443 service');
    assert.equal(calls2.filter((l) => l === 'serve --https=8443 off').length, 2);

    // 3. Tailscale Funnel enabled on drop port -> fail closed + cleanup
    writeFileSync(stateModePath, 'funnel-drop');
    await assert.rejects(() => tm.acquire('tailscale', 45125), /Funnel/i);

    // 4. Cloudflared success + clean kill on release
    writeFileSync(cfModePath, 'ok');
    const cfInfo = await tm.acquire('cloudflared', 45126);
    assert.equal(cfInfo.baseUrl, 'https://unit-drop-123.trycloudflare.com');
    const liveCfPid = Number.parseInt(readFileSync(cfPidPath, 'utf8').trim(), 10);
    assert.equal(isPidAlive(liveCfPid), true);
    await tm.release('cloudflared');
    assert.equal(isPidAlive(liveCfPid), false, 'cloudflared child must be terminated cleanly on release');

    // 5. Cloudflared hang timeout kills child (no orphan PID, no unhandled rejection)
    writeFileSync(cfModePath, 'hang');
    await assert.rejects(() => tm.acquire('cloudflared', 45127), /timed out/);
    const hungCfPid = Number.parseInt(readFileSync(cfPidPath, 'utf8').trim(), 10);
    assert.equal(isPidAlive(hungCfPid), false, 'timed-out cloudflared process must be killed');

    // 6. Cloudflared early crash fails cleanly and does not poison next acquire
    writeFileSync(cfModePath, 'crash');
    await assert.rejects(() => tm.acquire('cloudflared', 45128), /fatal tunnel init error/);
    writeFileSync(cfModePath, 'ok');
    const recovered = await tm.acquire('cloudflared', 45129);
    assert.equal(recovered.baseUrl, 'https://unit-drop-123.trycloudflare.com');
    await tm.stopAll();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('H8 guardrails: cloudflared blocks unlock, cross-transport host/cf isolation, ctx.reply-only links, request text-only, cancel, and admin drop CLI', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t32-h8-'));
  let broker = null;
  let localStop = null;
  try {
    const scriptsDir = join(dir, 'scripts');
    const stagingRoot = join(dir, 'staging');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });
    mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });

    const tsBin = join(dir, 'fake-ts');
    writeFileSync(
      tsBin,
      `#!${process.execPath}
const args = process.argv.slice(2);
if (args[0] === 'serve' && args[1] === 'status') {
  process.stdout.write(JSON.stringify({
    Web: { 'demo.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1' } } } },
    AllowFunnel: {},
  }));
} else if (args[0] === 'status') {
  process.stdout.write(JSON.stringify({ Self: { DNSName: 'demo.tailnet.ts.net.' } }));
}
`,
      { mode: 0o755 },
    );
    chmodSync(tsBin, 0o755);

    const cfPidPath = join(dir, 'h8-cf.pid');
    const cfBin = join(dir, 'fake-cf');
    writeFileSync(
      cfBin,
      `#!${process.execPath}
const fs = require('node:fs');
fs.writeFileSync(${JSON.stringify(cfPidPath)}, String(process.pid));
process.stderr.write('INF https://h8-test.trycloudflare.com\\n');
setInterval(() => {}, 1000);
process.on('SIGTERM', () => process.exit(0));
`,
      { mode: 0o755 },
    );
    chmodSync(cfBin, 0o755);

    const echoScriptPath = join(scriptsDir, 'echo.sh');
    const echoScript = '#!' + process.execPath + '\nconst fs=require("node:fs");fs.readFileSync(3,"utf8");process.stdout.write("OK\\n");\n';
    writeFileSync(echoScriptPath, echoScript, { mode: 0o700 });
    const echoHash = createHash('sha256').update(echoScript).digest('hex');

    const vaultPath = join(dir, 'vault.enc');
    const auditPath = join(dir, 'audit.jsonl');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('sealed-pass-999');
    const unlockMgr = new UnlockManager({ vault, mode: 'sealed', keyfilePath: join(dir, 'unused.key') });
    const audit = new AuditLogger(auditPath);

    assert.throws(
      () =>
        parseAndValidatePolicy(
          `
version: 1
vault: { backend: local-aes, path: ${vaultPath}, unlock: sealed }
transport: { tailnet_2fa_port: 9443, tailscale_drop_port: 9443 }
`,
          { forbidGit: false },
        ),
      /must differ/,
    );

    const policy = parseAndValidatePolicy(
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${vaultPath}
  unlock: sealed
transport:
  drop_default: cloudflared
  drop_ttl_seconds: 300
  tailnet_2fa_port: 9443
  tailscale_drop_port: 8443
actions:
  echo-act:
    script: ${echoScriptPath}
    sha256: ${echoHash}
    secrets: [ONCE_TOK]
    inject: fd
    allow_args: []
    approval: auto
profiles:
  ops:
    allow_secrets: [API_KEY]
    allow_actions: [echo-act]
    allow_request: true
`,
      { forbidGit: false, enforceOwnership: false },
    );

    const runtimeMessages = [];
    const ownerNotices = [];
    broker = new BrokerCore({
      policy,
      vault,
      unlockManager: unlockMgr,
      audit,
      tunnelManager: new TunnelManager({ tailscaleBin: tsBin, cloudflaredBin: cfBin, tailscaleDropPort: 8443 }),
      stagingRoot,
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      onNotice: (n) => ownerNotices.push(n),
    });

    // 1. Default cloudflared rejects unlock cleanly (403)
    const defaultUnlockDenied = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'unlock',
    });
    assert.equal(defaultUnlockDenied.status, 403);
    assert.match(defaultUnlockDenied.json.error, /cloudflared/i);

    vault.lock();
    // Explicitly create unlock via tailscale, and while open also create via:cloudflared once-action
    const unlockViaTs = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'unlock',
      transport: 'tailscale',
    });
    assert.equal(unlockViaTs.status, 200);
    const unlockUrl = parseDropUrl(unlockViaTs.json.url);
    assert.equal(unlockUrl.host, 'demo.tailnet.ts.net:8443');

    const onceViaCf = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'cloudflared',
      consumer: { kind: 'action', action: 'echo-act', args: [] },
    });
    assert.equal(onceViaCf.status, 200);
    const cfUrl = parseDropUrl(onceViaCf.json.url);
    assert.equal(cfUrl.host, 'h8-test.trycloudflare.com');

    // Cross-transport attack: try submitting unlock drop over trycloudflare Host OR cf-ray header -> 403!
    const validUnlockBody = JSON.stringify(
      await encryptDropSubmission({ ...unlockUrl, secret: 'sealed-pass-999' }),
    );
    const cfHostAttack = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${unlockUrl.dropId}/submit`,
      headers: { host: 'h8-test.trycloudflare.com', 'content-type': 'application/json' },
      body: validUnlockBody,
    });
    assert.equal(cfHostAttack.status, 403);
    assert.equal(vault.isUnlocked(), false);

    const cfHeaderAttack = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${unlockUrl.dropId}/submit`,
      headers: { host: 'demo.tailnet.ts.net:8443', 'cf-ray': 'fake-cf-ray', 'content-type': 'application/json' },
      body: validUnlockBody,
    });
    assert.equal(cfHeaderAttack.status, 403);
    assert.equal(vault.isUnlocked(), false);

    // Valid tailnet host submits unlock successfully
    const goodUnlock = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${unlockUrl.dropId}/submit`,
      headers: { host: 'demo.tailnet.ts.net:8443', 'content-type': 'application/json' },
      body: validUnlockBody,
    });
    assert.equal(goodUnlock.status, 200);
    assert.equal(vault.isUnlocked(), true);

    // Cancel remaining once-action drop via admin CLI / broker
    const cancelRes = await broker.handleAgentRequest('POST', '/owner/drop/cancel', {
      ownerId: 'whatsapp:owner1',
      id: onceViaCf.json.id,
    });
    assert.equal(cancelRes.status, 200);
    assert.equal(cancelRes.json.cancelled, 1);
    assert.equal(broker.dropServer.isListening, false);

    // 2. Test thin plugin /secret set|unlock|once|cancel + agent request with ctx.reply-only H8 enforcement
    const localPolicyPath = join(dir, 'local-policy.yaml');
    writeFileSync(
      localPolicyPath,
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${join(dir, 'local-vault.enc')}
  unlock: sealed
transport:
  drop_default: cloudflared
actions:
  echo-act:
    script: ${echoScriptPath}
    sha256: ${echoHash}
    secrets: [ONCE_TOK]
    inject: fd
    allow_args: []
    approval: auto
profiles:
  ops:
    allow_secrets: [API_KEY]
    allow_actions: [echo-act]
    allow_request: true
`,
    );

    const localReplies = [];
    const localNotices = [];
    const localLogs = [];
    const localCommands = [];
    const localRoutes = [];
    let localStart = null;
    const localCfg = {
      defaults: { private_paths: [join(dir, '/**')], handoff: 'whatsapp:owner1' },
      turn_origin: { owners: ['whatsapp:owner1'] },
      routes: [{ platform: 'whatsapp', chat: 'ops-chat', profile: 'ops' }],
      profiles: { ops: { backend: 'claude-code', sandbox: true } },
    };
    const localPluginCfg = {
      mode: 'local',
      policy_path: localPolicyPath,
      local_dir: join(dir, 'local-state'),
      approval_chat: 'whatsapp:owner1',
    };
    registerWithTestOverridesForTests({
      features: ['private-paths', 'cli-call'],
      stateDir: join(dir, 'angelia-state'),
      cfg: localCfg,
      config: localPluginCfg,
      log: (l) => localLogs.push(l),
      notifyOwner: async (t) => { localNotices.push(t); return true; },
      onStart: (fn) => { localStart = fn; },
      onStop: (fn) => { localStop = fn; },
      registerChatCommand: (c) => localCommands.push(c),
      registerApiRoute: (r) => localRoutes.push(r),
      registerConfigChecker: () => {},
      registerStatusProvider: () => {},
    }, {
      tunnelManager: new TunnelManager({ tailscaleBin: tsBin, cloudflaredBin: cfBin }),
    });
    await localStart({
      send: async (chat, text) => { runtimeMessages.push({ chat, text }); },
    });

    const localSecretCmd = localCommands.find((c) => c.name === 'secret');
    const dmCtx = (args) => ({
      key: 'whatsapp:owner1',
      inbound: { platform: 'whatsapp', sender: 'owner1', chat: 'owner1', isGroup: false },
      args,
      config: localPluginCfg,
      reply: async (text) => { localReplies.push(text); },
    });

    // : /secret unlock via cloudflared refused even in local mode
    await localSecretCmd.run(dmCtx('unlock via:cloudflared'));
    assert.match(localReplies[0], /cloudflared/i);

    await new LocalAesVault(join(dir, 'local-vault.enc'), { kdf: FAST_KDF }).create('local-mode-sealed-pass');
    // /secret unlock via localhost unlocks sealed Mode A vault
    await localSecretCmd.run(dmCtx('unlock via:localhost'));
    assert.equal(localReplies.length, 2);
    const localUnlockUrl = localReplies[1].split('\n')[1];
    const localUnlockParsed = parseDropUrl(localUnlockUrl);
    const unlockSub = await rawHttp({
      port: Number(new URL(localUnlockUrl).port),
      method: 'POST',
      path: `/d/${localUnlockParsed.dropId}/submit`,
      headers: { host: localUnlockParsed.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...localUnlockParsed, secret: 'local-mode-sealed-pass' })),
    });
    assert.equal(unlockSub.status, 200);

    await localSecretCmd.run(dmCtx('set MY_API_KEY via:cloudflared ttl:120'));
    assert.equal(localReplies.length, 3);
    assert.match(localReplies[2], /https:\/\/h8-test\.trycloudflare\.com\/d\/[0-9a-f]{64}#k=/);

    assert.match(localReplies[2], /goes over Cloudflare.*could change it to read the value.*via:tailscale/);

    await localSecretCmd.run(dmCtx('set VIA_TTY_DENIED via:tty'));
    assert.match(localReplies[3], /via:tty is not allowed/);

    await localSecretCmd.run(dmCtx('once echo-act via:localhost'));
    assert.equal(localReplies.length, 5);
    assert.match(localReplies[4], /http:\/\/127\.0\.0\.1:\d+\/d\/[0-9a-f]{64}#k=/);
    assert.doesNotMatch(localReplies[4], /Cloudflare/);

    // Request route must stay strictly text-only (no drop URLs)
    const reqRoute = localRoutes.find((r) => r.method === 'POST' && r.path === '/plugins/secrets/request');
    let reqStatus = 0;
    await reqRoute.handler({
      who: { kind: 'chat', key: 'whatsapp:ops-chat' },
      token: 'tok',
      body: { target: 'API_KEY' },
      json: (_d, s) => { reqStatus = s; },
    });
    assert.equal(reqStatus, 202);
    assert.equal(runtimeMessages.length, 2);
    const requestNotice = runtimeMessages[1].text;
    assert.doesNotMatch(requestNotice, /https?:\/\//);
    assert.doesNotMatch(requestNotice, /\/d\//);

    // Ensure notify/runtime/logs/audit NEVER received a drop URL
    const combinedNonReply = JSON.stringify({ runtimeMessages, localNotices, localLogs, audit: readFileSync(auditPath, 'utf8') });
    assert.doesNotMatch(combinedNonReply, /trycloudflare\.com/);
    assert.doesNotMatch(combinedNonReply, /\/d\/[0-9a-f]{64}/);
    assert.doesNotMatch(combinedNonReply, /#k=/);

    await localSecretCmd.run(dmCtx('cancel all'));
    assert.match(localReplies[5], /Cancelled 2 drop\(s\)/);
    await localStop();

    // 3. Test angelia-secrets-admin drop CLI (set / list / once / cancel + forbidden --secret argv rejection)
    const agentAdminDenied = await broker.handleAgentRequest('POST', '/admin/drop/create', {
      kind: 'set',
      target: 'NOPE',
    });
    assert.equal(agentAdminDenied.status, 404);

    const outLines = [];
    const callFn = (method, path, body) => broker.handleAdminRequest(method, path, body);
    await assert.rejects(() => runAdminCli(['drop', 'set', 'BAD', '--secret', 'nope'], { requestFn: callFn }), /argv/);

    const rc1 = await runAdminCli(['drop', 'set', 'ADMIN_K', '--via', 'localhost', '--ttl', '90'], {
      requestFn: callFn,
      stdout: (s) => outLines.push(s),
    });
    assert.equal(rc1, 0);
    assert.match(outLines.join(''), /http:\/\/127\.0\.0\.1:\d+\/d\/[0-9a-f]{64}#k=/);

    outLines.length = 0;
    await runAdminCli(['drop', 'list'], { requestFn: callFn, stdout: (s) => outLines.push(s) });
    assert.match(outLines.join(''), /target=ADMIN_K\s+via=localhost/);

    outLines.length = 0;
    await assert.rejects(
      () => runAdminCli(['drop', 'once', 'echo-act', '--via', 'localhost', '--', '--flag'], {
        requestFn: callFn,
        stdout: (s) => outLines.push(s),
      }),
      /forbids arguments/,
    );

    const rc2 = await runAdminCli(['drop', 'once', 'echo-act', '--secret-name', 'ONCE_TOK', '--via', 'localhost'], {
      requestFn: callFn,
      stdout: (s) => outLines.push(s),
    });
    assert.equal(rc2, 0);
    assert.match(outLines.join(''), /Drop \(once,/);

    outLines.length = 0;
    await runAdminCli(['drop', 'cancel', 'all'], { requestFn: callFn, stdout: (s) => outLines.push(s) });
    assert.match(outLines.join(''), /Cancelled 2 drop\(s\)/);

    // 4. Multi-drop concurrent cloudflared refcount regression: must keep tunnel alive until BOTH drops release
    const cfDropA = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'MULTI_A',
      transport: 'cloudflared',
    });
    assert.equal(cfDropA.status, 200);
    const cfDropB = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'MULTI_B',
      transport: 'cloudflared',
    });
    assert.equal(cfDropB.status, 200);
    const sharedCfPid = Number.parseInt(readFileSync(cfPidPath, 'utf8').trim(), 10);
    assert.equal(isPidAlive(sharedCfPid), true);

    await broker.handleAgentRequest('POST', '/owner/drop/cancel', {
      ownerId: 'whatsapp:owner1',
      id: cfDropA.json.id,
    });
    assert.equal(isPidAlive(sharedCfPid), true, 'cloudflared tunnel must stay alive while second drop is active');
    assert.equal(broker.dropServer.isListening, true);

    await broker.handleAgentRequest('POST', '/owner/drop/cancel', {
      ownerId: 'whatsapp:owner1',
      id: cfDropB.json.id,
    });
    assert.equal(isPidAlive(sharedCfPid), false, 'cloudflared tunnel must terminate when final drop closes');
    assert.equal(broker.dropServer.isListening, false);

    await broker.shutdown();
  } finally {
    await localStop?.().catch(() => {});
    await broker?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});

test('once-action gates, 2FA-page delivery, tailscale & cloudflared fixes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t32-reg-'));
  let broker = null;
  let auth2faServer = null;
  let pluginStop = null;
  let sockets = null;
  try {
    // 1. TunnelManager fail-closed Tailscale checks, Foreground/Services protection, generation handles, & SIGKILL exit cleanup
    const logPath = join(dir, 'ts-reg.log');
    const tsModePath = join(dir, 'ts-reg-mode.txt');
    const tsBin = join(dir, 'fake-ts-reg');
    writeFileSync(
      tsBin,
      `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(logPath)}, args.join(' ') + '\\n');
const mode = fs.existsSync(${JSON.stringify(tsModePath)}) ? fs.readFileSync(${JSON.stringify(tsModePath)}, 'utf8').trim() : 'ok';
if (args[0] === 'serve' && args[1] === 'status' && args.includes('--json')) {
  if (mode === 'status-error') {
    process.stderr.write('tailscaled unreachable\\n');
    process.exit(1);
  }
  if (mode === 'bad-json') {
    process.stdout.write('{not valid json');
    process.exit(0);
  }
  if (mode === 'foreground') {
    process.stdout.write(JSON.stringify({
      Web: { 'box.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1' } } } },
      Foreground: { svc1: { Web: {} } },
      AllowFunnel: {},
    }));
    process.exit(0);
  }
  if (mode === 'services') {
    process.stdout.write(JSON.stringify({
      Web: { 'box.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1' } } } },
      Services: { 'svc:web': {} },
      AllowFunnel: {},
    }));
    process.exit(0);
  }
  if (mode === 'funnel-after') {
    process.stdout.write(JSON.stringify({
      Web: { 'box.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1' } } } },
      AllowFunnel: { 'box.tailnet.ts.net:8443': true },
    }));
    process.exit(0);
  }
  process.stdout.write(JSON.stringify({
    Web: { 'box.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1' } } } },
    AllowFunnel: {},
  }));
  process.exit(0);
}
if (args[0] === 'status' && args.includes('--json')) {
  process.stdout.write(JSON.stringify({ Self: { DNSName: 'box.tailnet.ts.net.' } }));
  process.exit(0);
}
process.exit(0);
`,
      { mode: 0o755 },
    );
    chmodSync(tsBin, 0o755);

    const cfPidLog = join(dir, 'cf-pids.log');
    const cfModeFile = join(dir, 'cf-reg-mode.txt');
    const cfBin = join(dir, 'fake-cf-reg');
    writeFileSync(
      cfBin,
      `#!${process.execPath}
const fs = require('node:fs');
const mode = fs.existsSync(${JSON.stringify(cfModeFile)}) ? fs.readFileSync(${JSON.stringify(cfModeFile)}, 'utf8').trim() : 'ok';
fs.appendFileSync(${JSON.stringify(cfPidLog)}, String(process.pid) + '\\n');
if (mode === 'api-error') {
  process.stderr.write('ERR failed to request quick Tunnel: Post "https://api.trycloudflare.com/tunnel": dial tcp timeout\\n');
  process.exit(1);
}
process.stderr.write('2026-12-13T16:00:00Z INF https://gen-' + process.pid + '.trycloudflare.com\\n');
if (mode === 'exit-fast') {
  setTimeout(() => process.exit(3), 120);
}
setInterval(() => {}, 1000);
`,
      { mode: 0o755 },
    );
    chmodSync(cfBin, 0o755);

    const tm = new TunnelManager({
      tailscaleBin: tsBin,
      cloudflaredBin: cfBin,
      tailscaleDropPort: 8443,
      startupTimeoutMs: 5000,
    });

    // Fail-closed when serve status --json exits non-zero or emits invalid JSON (M1/L-1) + never runs serve reset (L3/L-2)
    for (const badMode of ['status-error', 'bad-json']) {
      writeFileSync(logPath, '');
      writeFileSync(tsModePath, badMode);
      await assert.rejects(() => tm.acquire('tailscale', 45100), /fail-closed Funnel check|invalid JSON/);
      const calls = readFileSync(logPath, 'utf8').trim().split('\n');
      assert.equal(calls.some((l) => l === 'serve reset'), false, `${badMode} must never call serve reset`);
      assert.equal(calls.some((l) => l === 'serve --https=8443 off'), true);
    }

    // Protect Foreground and Services sections (L3 / L-2)
    for (const fgMode of ['foreground', 'services']) {
      writeFileSync(logPath, '');
      writeFileSync(tsModePath, fgMode);
      await tm.acquire('tailscale', 45101);
      await tm.release('tailscale');
      const calls = readFileSync(logPath, 'utf8').trim().split('\n');
      assert.equal(calls.some((l) => l === 'serve reset'), false, `${fgMode} must block serve reset`);
      assert.equal(calls.some((l) => l === 'serve --https=8443 off'), true);
    }

    // : Generation-tagged release handle prevents stale Drop A release from killing Drop B after cloudflared crash
    writeFileSync(cfModeFile, 'exit-fast');
    const hA = await tm.acquire('cloudflared', 45102);
    const pidA = Number.parseInt(readFileSync(cfPidLog, 'utf8').trim().split('\n').pop(), 10);
    const deadline = Date.now() + 2000;
    while (isPidAlive(pidA) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(isPidAlive(pidA), false);

    writeFileSync(cfModeFile, 'ok');
    const hB = await tm.acquire('cloudflared', 45103);
    const pidB = Number.parseInt(readFileSync(cfPidLog, 'utf8').trim().split('\n').pop(), 10);
    assert.equal(isPidAlive(pidB), true);
    // Stale handle A must NOT affect live generation B!
    await tm.release(hA.handle);
    assert.equal(isPidAlive(pidB), true, 'releasing crashed gen-1 handle must never kill live gen-2 tunnel (L1)');
    await tm.release(hB.handle);
    assert.equal(isPidAlive(pidB), false);

    // : api.trycloudflare.com error log line must NOT be accepted as tunnel URL
    writeFileSync(cfModeFile, 'api-error');
    await assert.rejects(() => tm.acquire('cloudflared', 45105), /cloudflared exited before tunnel URL was ready/);
    writeFileSync(cfModeFile, 'ok');

    // : process.exit SIGKILL cleanup kills tracked cloudflared child on abnormal exit without stopAll()
    const tmModPath = join(process.cwd(), 'src', 'broker', 'web', 'tunnels.mjs');
    const exitPidFile = join(dir, 'cf-exit-hook-pid.txt');
    execFileSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `import { writeFileSync } from 'node:fs';
         import { TunnelManager } from ${JSON.stringify(tmModPath)};
         const tm = new TunnelManager({ cloudflaredBin: ${JSON.stringify(cfBin)} });
         await tm.acquire('cloudflared', 45104);
         writeFileSync(${JSON.stringify(exitPidFile)}, 'started');
         process.exit(0);`,
      ],
      { stdio: 'pipe' },
    );
    const allSpawnedPids = readFileSync(cfPidLog, 'utf8').trim().split('\n').map((s) => Number.parseInt(s, 10));
    const exitHookPid = allSpawnedPids[allSpawnedPids.length - 1];
    const reapDeadline = Date.now() + 1000;
    while (isPidAlive(exitHookPid) && Date.now() < reapDeadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(isPidAlive(exitHookPid), false, 'process exit SIGKILL hook must reap leaked cloudflared child (L-3)');

    // 2. Full BrokerCore security gates: runtime Funnel check on unlock, set overwrite 2FA, once-action gates
    const scriptsDir = join(dir, 'scripts');
    const stagingRoot = join(dir, 'staging');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });
    mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });

    const twoFaScript = join(scriptsDir, 'twofa-once.sh');
    const scriptBody = '#!/bin/sh\necho "ARG=$1 SECRET_LEN=$(printf %s "$ONCE_KEY" | wc -c)"\n';
    writeFileSync(twoFaScript, scriptBody, { mode: 0o700 });
    const scriptHash = createHash('sha256').update(scriptBody).digest('hex');

    const askScript = join(scriptsDir, 'ask-once.sh');
    const askBody = '#!/bin/sh\necho "ASK_OK"\n';
    writeFileSync(askScript, askBody, { mode: 0o700 });
    const askHash = createHash('sha256').update(askBody).digest('hex');

    const vaultPath = join(dir, 'vault.enc');
    const auditPath = join(dir, 'audit.jsonl');
    const policyPath = join(dir, 'policy.yaml');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('sealed-unlock-pass-42');
    vault.lock();
    const audit = new AuditLogger(auditPath);
    const unlockMgr = new UnlockManager({ vault, mode: 'sealed', keyfilePath: join(dir, 'unused.key') });
    let totpNowMs = Date.now();
    const twoFactorStore = new TwoFactorStore(join(dir, '2fa.json'), { now: () => totpNowMs });
    twoFactorStore.load();
    const approvalEngine = new ApprovalEngine({ twoFactorStore, now: () => totpNowMs });

    const buildPolicyYaml = (extraHash = scriptHash) => `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${vaultPath}
  unlock: sealed
transport:
  drop_default: tailscale
  tailscale_drop_port: 8443
actions:
  strict-2fa-once:
    script: ${twoFaScript}
    sha256: ${extraHash}
    secrets: [ONCE_KEY]
    inject: env
    allow_args: ['^--env=(prod|staging)$']
    approval: [owner-turn, ask-2fa]
    timeout_seconds: 10
  ask-once:
    script: ${askScript}
    sha256: ${askHash}
    secrets: [ASK_TOK]
    inject: fd
    allow_args: []
    approval: ask
    timeout_seconds: 10
  dual-gate-once:
    script: ${askScript}
    sha256: ${askHash}
    secrets: [DUAL_TOK]
    inject: fd
    allow_args: []
    approval: [ask, ask-2fa]
    timeout_seconds: 10
profiles: {}
`;
    writeFileSync(policyPath, buildPolicyYaml());
    const policy = parseAndValidatePolicy(readFileSync(policyPath, 'utf8'), { forbidGit: false, enforceOwnership: false });

    auth2faServer = new Auth2faServer({
      approvalEngine,
      twoFactorStore,
      audit,
      host: '127.0.0.1',
      port: 0,
    });
    await auth2faServer.start();

    writeFileSync(tsModePath, 'ok');
    const notices = [];
    broker = new BrokerCore({
      policy,
      policyPath,
      policyLoadOpts: { forbidGit: false, enforceOwnership: false },
      vault,
      unlockManager: unlockMgr,
      twoFactorStore,
      approvalEngine,
      auth2faServer,
      audit,
      tunnelManager: tm,
      stagingRoot,
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      maxRunsPerProfilePerMin: 3,
      onNotice: (n) => notices.push(n),
    });

    // Test M1/L-1 at unlock submission time: start tailscale unlock cleanly, then enable Funnel before submit
    const unlockCreate = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'unlock',
      transport: 'tailscale',
    });
    assert.equal(unlockCreate.status, 200);
    const parsedUnlock = parseDropUrl(unlockCreate.json.url);
    writeFileSync(tsModePath, 'funnel-after');
    const unlockSubmitFunnel = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedUnlock.dropId}/submit`,
      headers: { host: parsedUnlock.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedUnlock, secret: 'sealed-unlock-pass-42' })),
    });
    assert.equal(unlockSubmitFunnel.status, 403);
    assert.match(unlockSubmitFunnel.json?.error || '', /Funnel/i);
    assert.equal(vault.isUnlocked(), false, 'unlock must fail closed if Funnel turned on after drop creation');

    // Revert ts mode cleanly, cancel funnel-checked unlock, create fresh unlock & unlock vault
    await broker.handleAgentRequest('POST', '/owner/drop/cancel', { ownerId: 'whatsapp:owner1', all: true });
    writeFileSync(tsModePath, 'ok');
    await vault.open('sealed-unlock-pass-42');

    // ask-2fa action forbidden over cloudflared on BOTH /owner/drop/create AND /admin/drop/create
    const ownerCfOnce = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'cloudflared',
      consumer: { kind: 'action', action: 'strict-2fa-once', args: ['--env=prod'] },
    });
    assert.equal(ownerCfOnce.status, 403);
    const adminCfOnce = await broker.handleAdminRequest('POST', '/admin/drop/create', {
      kind: 'once',
      transport: 'cloudflared',
      consumer: { kind: 'action', action: 'strict-2fa-once', args: ['--env=prod'] },
    });
    assert.equal(adminCfOnce.status, 403);

    // without enrolled 2FA, /owner/drop/create refuses strict-2fa-once with 403
    const no2faOnce = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'strict-2fa-once', args: ['--env=prod'] },
    });
    assert.equal(no2faOnce.status, 403);

    // Set existing secret initially (absent -> no 2FA needed)
    const initSet = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'PROTECTED_SECRET',
      transport: 'localhost',
    });
    assert.equal(initSet.status, 200);
    const parsedInitSet = parseDropUrl(initSet.json.url);
    const initSubmit = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedInitSet.dropId}/submit`,
      headers: { host: parsedInitSet.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedInitSet, secret: 'initial-val' })),
    });
    assert.equal(initSubmit.status, 200);

    // : overwriting existing secret without enrolled 2FA or over cloudflared -> 403
    const cfOverwrite = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'PROTECTED_SECRET',
      transport: 'cloudflared',
    });
    assert.equal(cfOverwrite.status, 403);
    const no2faOverwrite = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'PROTECTED_SECRET',
      transport: 'localhost',
    });
    assert.equal(no2faOverwrite.status, 403);

    // Enroll TOTP factor now
    const totpStart = twoFactorStore.beginTotpEnrollment({ label: 'reg-totp' });
    const step = Math.floor(totpNowMs / 1000 / 30);
    twoFactorStore.confirmTotpEnrollment({
      enrollmentId: totpStart.enrollmentId,
      code: computeTotp(base32Decode(totpStart.secretBase32), step),
    });

    // Wire plugin commands to test real /secret set & /secret once approval UX end-to-end
    const commands = [];
    const replies = [];
    let startHook = null;
    const registered = {
      id: 'secrets',
      features: ['private-paths', 'cli-call'],
      stateDir: join(dir, 'pstate'),
      cfg: {
        turn_origin: { owners: ['whatsapp:owner1'] },
        routes: [],
        profiles: { assistant: { backend: 'claude-code', sandbox: false } },
      },
      config: { mode: 'broker', agent_socket: join(dir, 'agent.sock'), approval_chat: 'whatsapp:owner1' },
      log: () => {},
      notifyOwner: async () => true,
      onStart: (fn) => { startHook = fn; },
      onStop: (fn) => { pluginStop = fn; },
      registerChatCommand: (c) => commands.push(c),
      registerApiRoute: () => {},
      registerConfigChecker: () => {},
      registerStatusProvider: () => {},
    };
    sockets = await broker.startSocketServers({
      agentSocket: join(dir, 'agent.sock'),
      adminSocket: join(dir, 'admin.sock'),
      agentMode: 0o600,
      adminMode: 0o600,
    });
    plugin.register(registered);
    await startHook({ send: async () => {} });
    const secretCmd = commands.find((c) => c.name === 'secret');
    const dmCtx = (args) => ({
      key: 'whatsapp:owner1',
      inbound: { platform: 'whatsapp', sender: 'owner1', chat: 'owner1', isGroup: false },
      args,
      config: registered.config,
      reply: async (t) => { replies.push(t); },
    });

    // : /secret set PROTECTED_SECRET via:localhost returns 202 with NO drop URL over chat/agent.sock
    await secretCmd.run(dmCtx('set PROTECTED_SECRET via:localhost'));
    const owReply = replies[replies.length - 1];
    const owMatch = /approvalId: ([0-9a-f]{32})/.exec(owReply);
    assert.ok(owMatch, `expected overwrite approvalId prompt, got: ${owReply}`);
    assert.doesNotMatch(owReply, /\/d\/[0-9a-f]{64}/, 'chat reply must NEVER expose 2FA-gated drop URL');
    assert.doesNotMatch(owReply, /approval:/, '2FA-page flow must NOT tell user to retry via chat');
    const owId = owMatch[1];

    // Compromised daemon retrying with approvalId on /owner/drop/create MUST be refused 403!
    const daemonStealTry = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'PROTECTED_SECRET',
      transport: 'localhost',
      approvalId: owId,
    });
    assert.equal(daemonStealTry.status, 403);

    // Owner completes TOTP directly on Auth2faServer & receives dropUrl directly in browser response
    const owTokenNotice = notices.find((n) => n.approvalId === owId);
    const owVerifyPath = new URL(/https?:\/\/[^\s]+/.exec(owTokenNotice.text)[0]).pathname;
    const owGetHtml = await rawHttp({
      port: auth2faServer.port,
      method: 'GET',
      path: owVerifyPath,
      headers: { host: `127.0.0.1:${auth2faServer.port}` },
    });
    assert.equal(owGetHtml.status, 200);
    assert.match(owGetHtml.text, /data\.dropUrl/);

    totpNowMs += 30_000;
    const owVerifyHttp = await rawHttp({
      port: auth2faServer.port,
      method: 'POST',
      path: `${owVerifyPath}/verify`,
      headers: { host: `127.0.0.1:${auth2faServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        kind: 'totp',
        code: computeTotp(base32Decode(totpStart.secretBase32), Math.floor(totpNowMs / 1000 / 30)),
      }),
    });
    assert.equal(owVerifyHttp.status, 200);
    assert.ok(owVerifyHttp.json?.dropUrl, 'Auth2faServer POST /verify must return dropUrl directly on approval');
    const parsedOwDrop = parseDropUrl(owVerifyHttp.json.dropUrl);
    const owSub = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedOwDrop.dropId}/submit`,
      headers: { host: parsedOwDrop.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedOwDrop, secret: 'rotated-val' })),
    });
    assert.equal(owSub.status, 200);
    assert.equal(vault.getSecretBuffer('PROTECTED_SECRET').toString('utf8'), 'rotated-val');

    // M-1 TOCTOU test: create drop for RACE_NEW while absent, set RACE_NEW directly in vault, submit -> 409!
    const raceDrop = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'RACE_NEW',
      transport: 'localhost',
    });
    assert.equal(raceDrop.status, 200);
    await vault.set('RACE_NEW', Buffer.from('existing-first', 'utf8'));
    const parsedRace = parseDropUrl(raceDrop.json.url);
    const raceSub = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedRace.dropId}/submit`,
      headers: { host: parsedRace.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedRace, secret: 'race-overwrite-attempt' })),
    });
    assert.equal(raceSub.status, 409);
    assert.equal(vault.getSecretBuffer('RACE_NEW').toString('utf8'), 'existing-first');

    // /secret once strict-2fa-once via:localhost -- --env=prod -> 202 delivery=2fa_page, Auth2faServer delivers dropUrl directly!
    await secretCmd.run(dmCtx('once strict-2fa-once via:localhost -- --env=prod'));
    const onceReply = replies[replies.length - 1];
    const onceMatch = /approvalId: ([0-9a-f]{32})/.exec(onceReply);
    assert.ok(onceMatch, `expected once approvalId prompt, got: ${onceReply}`);
    assert.doesNotMatch(onceReply, /\/d\/[0-9a-f]{64}/);
    const onceAppId = onceMatch[1];

    const daemonOnceStealTry = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'strict-2fa-once', args: ['--env=prod'] },
      approvalId: onceAppId,
    });
    assert.equal(daemonOnceStealTry.status, 403);

    const onceNotice = notices.find((n) => n.approvalId === onceAppId);
    const onceVerifyPath = new URL(/https?:\/\/[^\s]+/.exec(onceNotice.text)[0]).pathname;
    totpNowMs += 30_000;
    const onceVerifyHttp = await rawHttp({
      port: auth2faServer.port,
      method: 'POST',
      path: `${onceVerifyPath}/verify`,
      headers: { host: `127.0.0.1:${auth2faServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        kind: 'totp',
        code: computeTotp(base32Decode(totpStart.secretBase32), Math.floor(totpNowMs / 1000 / 30)),
      }),
    });
    assert.equal(onceVerifyHttp.status, 200);
    assert.ok(onceVerifyHttp.json?.dropUrl);
    const parsedOnce2fa = parseDropUrl(onceVerifyHttp.json.dropUrl);
    const subOnce2fa = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedOnce2fa.dropId}/submit`,
      headers: { host: parsedOnce2fa.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedOnce2fa, secret: 'ephemeral-2fa-secret' })),
    });
    assert.equal(subOnce2fa.status, 200);
    assert.equal(subOnce2fa.json.exitCode, 0);

    // Dual-gate [ask, ask-2fa] on once-drop: Auth2faServer rejects 2FA with 409 before /secret approve <code> without consuming TOTP!
    await secretCmd.run(dmCtx('once dual-gate-once via:localhost'));
    const dualReply = replies[replies.length - 1];
    assert.match(dualReply, /Run \/secret approve <code> first/);
    const dualAppId = /approvalId: ([0-9a-f]{32})/.exec(dualReply)[1];
    const dualNotice = notices.find((n) => n.approvalId === dualAppId);
    const dualCode = /\/secret approve (\S+)/.exec(dualNotice.text)[1];
    const dualVerifyPath = new URL(/https?:\/\/[^\s]+/.exec(dualNotice.text)[0]).pathname;

    totpNowMs += 30_000;
    const totpForDual = computeTotp(base32Decode(totpStart.secretBase32), Math.floor(totpNowMs / 1000 / 30));
    const early2fa = await rawHttp({
      port: auth2faServer.port,
      method: 'POST',
      path: `${dualVerifyPath}/verify`,
      headers: { host: `127.0.0.1:${auth2faServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify({ kind: 'totp', code: totpForDual }),
    });
    assert.equal(early2fa.status, 409, '2FA before chat /secret approve must return 409 without burning TOTP step');

    await secretCmd.run(dmCtx(`approve ${dualCode}`));
    const afterApprove2fa = await rawHttp({
      port: auth2faServer.port,
      method: 'POST',
      path: `${dualVerifyPath}/verify`,
      headers: { host: `127.0.0.1:${auth2faServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify({ kind: 'totp', code: totpForDual }),
    });
    assert.equal(afterApprove2fa.status, 200);
    assert.ok(afterApprove2fa.json?.dropUrl);
    const parsedDualDrop = parseDropUrl(afterApprove2fa.json.dropUrl);
    const subDual = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedDualDrop.dropId}/submit`,
      headers: { host: parsedDualDrop.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedDualDrop, secret: 'dual-secret' })),
    });
    assert.equal(subDual.status, 200);
    assert.equal(subDual.json.exitCode, 0);

    // ask-once approval: [ask] via /secret approve <code>
    const askCreate = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'ask-once', args: [] },
    });
    assert.equal(askCreate.status, 202);
    const askNotice = notices.find((n) => n.approvalId === askCreate.json.approvalId);
    const askCode = /\/secret approve (\S+)/.exec(askNotice.text)[1];
    await secretCmd.run(dmCtx(`approve ${askCode}`));
    const askCreatedOk = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'ask-once', args: [] },
      approvalId: askCreate.json.approvalId,
    });
    assert.equal(askCreatedOk.status, 200);

    // submit-time scriptHash mismatch detection after reload-policy
    const editedBody = '#!/bin/sh\necho "TAMPERED"\n';
    writeFileSync(askScript, editedBody, { mode: 0o700 });
    const newAskHash = createHash('sha256').update(editedBody).digest('hex');
    writeFileSync(
      policyPath,
      readFileSync(policyPath, 'utf8').replace(askHash, newAskHash),
    );
    const relRes = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
    assert.equal(relRes.status, 200);

    const parsedAsk = parseDropUrl(askCreatedOk.json.url);
    const tamperedSub = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${parsedAsk.dropId}/submit`,
      headers: { host: parsedAsk.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedAsk, secret: 'unused-on-mismatch' })),
    });
    assert.equal(tamperedSub.status, 403);
    assert.match(tamperedSub.json?.error || '', /script hash changed/i);

    // rate limit enforcement across once action submissions (maxRunsPerProfilePerMin: 2)
    // Consume remaining 1 slot (strict-2fa-once used 1 slot earlier) and assert 3rd hits 429
    const autoScript = join(scriptsDir, 'rate-once.sh');
    const autoBody = '#!/bin/sh\necho "OK"\n';
    writeFileSync(autoScript, autoBody, { mode: 0o700 });
    const autoHash = createHash('sha256').update(autoBody).digest('hex');
    writeFileSync(
      policyPath,
      `${readFileSync(policyPath, 'utf8').replace('profiles: {}', '')}  rate-once:\n    script: ${autoScript}\n    sha256: ${autoHash}\n    secrets: [R_KEY]\n    inject: fd\n    allow_args: []\n    approval: auto\n    timeout_seconds: 10\nprofiles: {}\n`,
    );
    await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
    const rlDrop1 = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'rate-once', args: [] },
    });
    assert.equal(rlDrop1.status, 200);
    const rlParsed1 = parseDropUrl(rlDrop1.json.url);
    const rlSub1 = await rawHttp({
      port: broker.dropServer.port,
      method: 'POST',
      path: `/d/${rlParsed1.dropId}/submit`,
      headers: { host: rlParsed1.host, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...rlParsed1, secret: 'rl-1' })),
    });
    assert.equal(rlSub1.status, 200);

    const rlCreate3 = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'rate-once', args: [] },
    });
    assert.equal(rlCreate3.status, 429);

    // : onTransportDied auto-wired by BrokerCore cleans up #acquiredDrops & audits drop-tunnel death
    writeFileSync(cfModeFile, 'exit-fast');
    const cfDieDrop = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'CF_DIE_TEST',
      transport: 'cloudflared',
    });
    assert.equal(cfDieDrop.status, 200);
    const diedPid = Number.parseInt(readFileSync(cfPidLog, 'utf8').trim().split('\n').pop(), 10);
    const diedWaitEnd = Date.now() + 2000;
    while (isPidAlive(diedPid) && Date.now() < diedWaitEnd) {
      await new Promise((r) => setTimeout(r, 25));
    }
    await new Promise((r) => setTimeout(r, 50));
    assert.match(readFileSync(auditPath, 'utf8'), /"op":"drop-tunnel".*"verdict":"died"/);

    await pluginStop();
    await sockets.close();
    await auth2faServer.stop();
    await broker.shutdown();
  } finally {
    await pluginStop?.().catch(() => {});
    await sockets?.close?.().catch(() => {});
    await auth2faServer?.stop?.().catch(() => {});
    await broker?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});

test('per-transport DropServer listeners, admin/owner drop pool & cancel isolation, and require_2fa_for_new_set', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t32-lows-'));
  let broker = null;
  try {
    const scriptsDir = join(dir, 'scripts');
    const stagingRoot = join(dir, 'staging');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });
    mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });

    const tsBin = join(dir, 'fake-ts');
    writeFileSync(
      tsBin,
      `#!${process.execPath}
const args = process.argv.slice(2);
if (args[0] === 'serve' && args[1] === 'status') {
  process.stdout.write(JSON.stringify({
    Web: { 'lows.tailnet.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:1' } } } },
    AllowFunnel: {},
  }));
} else if (args[0] === 'status') {
  process.stdout.write(JSON.stringify({ Self: { DNSName: 'lows.tailnet.ts.net.' } }));
}
`,
      { mode: 0o755 },
    );
    chmodSync(tsBin, 0o755);

    const cfBin = join(dir, 'fake-cf');
    writeFileSync(
      cfBin,
      `#!${process.execPath}
process.stderr.write('INF https://lows-test.trycloudflare.com\\n');
setInterval(() => {}, 1000);
process.on('SIGTERM', () => process.exit(0));
`,
      { mode: 0o755 },
    );
    chmodSync(cfBin, 0o755);

    const vaultPath = join(dir, 'vault.enc');
    const auditPath = join(dir, 'audit.jsonl');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    const unlockMgr = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'v.key') });
    await unlockMgr.initOrStart({ createIfMissing: true });

    const policy = parseAndValidatePolicy(
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${vaultPath}
  unlock: unattended
  keyfile: ${join(dir, 'v.key')}
  require_2fa_for_new_set: true
transport:
  drop_default: localhost
  tailnet_2fa_port: 9443
  tailscale_drop_port: 8443
  tailnet_origin: https://lows.tailnet.ts.net:9443
  rp_id: lows.tailnet.ts.net
`,
      { forbidGit: false, enforceOwnership: false },
    );

    const audit = new AuditLogger(auditPath, {
      maxBytes: 180,
      maxArchives: 4,
      reserveArchivesForCritical: 2,
    });
    const twoFactorStore = new TwoFactorStore(join(dir, '2fa.json'));
    twoFactorStore.load();
    const totpBeg = twoFactorStore.beginTotpEnrollment({ label: 'owner' });
    const totpCode = computeTotp(base32Decode(totpBeg.secretBase32), Math.floor(Date.now() / 1000 / 30));
    twoFactorStore.confirmTotpEnrollment({ enrollmentId: totpBeg.enrollmentId, code: totpCode });
    const approvalEngine = new ApprovalEngine({ twoFactorStore });
    const auth2faServer = new Auth2faServer({
      approvalEngine,
      twoFactorStore,
      audit,
      host: '127.0.0.1',
      port: 0,
      origin: 'https://lows.tailnet.ts.net:9443',
      rpId: 'lows.tailnet.ts.net',
    });
    await auth2faServer.start();

    broker = new BrokerCore({
      policy,
      vault,
      unlockManager: unlockMgr,
      twoFactorStore,
      approvalEngine,
      auth2faServer,
      audit,
      tunnelManager: new TunnelManager({ tailscaleBin: tsBin, cloudflaredBin: cfBin, tailscaleDropPort: 8443 }),
      stagingRoot,
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });

    try {
      // Dedicated DropServer listener per transport (distinct ports + structural wrong-listener rejection + independent teardown).
      const dLocal = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'set', target: 'L_KEY', transport: 'localhost' });
      const dTs = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'set', target: 'T_KEY', transport: 'tailscale' });
      const dCf = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'set', target: 'C_KEY', transport: 'cloudflared' });
      assert.equal(dLocal.status, 200);
      assert.equal(dTs.status, 200);
      assert.equal(dCf.status, 200);

      const pLocal = broker.dropServer.portForTransport('localhost');
      const pTs = broker.dropServer.portForTransport('tailscale');
      const pCf = broker.dropServer.portForTransport('cloudflared');
      assert.ok(pLocal && pTs && pCf);
      assert.equal(new Set([pLocal, pTs, pCf]).size, 3);

      const parsedTs = parseDropUrl(dTs.json.url);
      const wrongListener = await rawHttp({
        port: pCf,
        method: 'POST',
        path: `/d/${parsedTs.dropId}/submit`,
        headers: { host: 'lows-test.trycloudflare.com', 'content-type': 'application/json' },
        body: JSON.stringify(await encryptDropSubmission({ ...parsedTs, secret: 'cross-port' })),
      });
      assert.equal(wrongListener.status, 403);
      assert.match(wrongListener.json.error, /transport listener/);

      // Cancel only localhost drop -> localhost listener stops, tailscale + cloudflared remain active!
      await broker.handleAdminRequest('POST', '/admin/drop/cancel', { id: dLocal.json.id });
      assert.equal(broker.dropServer.portForTransport('localhost'), null);
      assert.equal(broker.dropServer.portForTransport('tailscale'), pTs);
      assert.equal(broker.dropServer.portForTransport('cloudflared'), pCf);
      await broker.handleAdminRequest('POST', '/admin/drop/cancel', { all: true });
      assert.equal(broker.dropServer.isListening, false);

      // require_2fa_for_new_set gates creating new secrets via /owner/drop/create (blocks cloudflared + returns 202 2fa_page)
      const cfNewBlocked = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1',
        kind: 'set',
        target: 'BRAND_NEW_2FA_SECRET',
        transport: 'cloudflared',
      });
      assert.equal(cfNewBlocked.status, 403);
      assert.match(cfNewBlocked.json.error, /ask-2fa/);

      const new2faPending = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1',
        kind: 'set',
        target: 'BRAND_NEW_2FA_SECRET',
        transport: 'tailscale',
      });
      assert.equal(new2faPending.status, 202);
      assert.equal(new2faPending.json.delivery, '2fa_page');

      // Also verify direct non-approved daemon-owner set drop cannot bypass require_2fa_for_new_set
      const unapprovedDrop = broker.dropStore.createDrop({
        kind: 'set',
        target: 'BYPASS_TEST',
        transport: 'localhost',
        callerKind: 'daemon-owner',
        overwriteApproved: false,
      });
      const unappOpen = await broker.dropServer.openDropTransport(unapprovedDrop, 'localhost');
      const unappParsed = parseDropUrl(unappOpen.url);
      const bypassRes = await rawHttp({
        port: broker.dropServer.portForTransport('localhost'),
        method: 'POST',
        path: `/d/${unappParsed.dropId}/submit`,
        headers: { host: unappParsed.host, 'content-type': 'application/json' },
        body: JSON.stringify(await encryptDropSubmission({ ...unappParsed, secret: 'nope' })),
      });
      assert.equal(bypassRes.status, 409);
      assert.equal(vault.has('BYPASS_TEST'), false);

      // Per-callerKind drop pool & cancel isolation (/owner/drop/cancel cannot starve or cancel /admin/* drops)
      // Fill all 8 daemon-owner slots using once-claude-login drops (non-2FA gated)
      for (let i = 0; i < 8; i++) {
        const od = await broker.handleAgentRequest('POST', '/owner/drop/create', {
          ownerId: 'whatsapp:owner1',
          kind: 'once',
          transport: 'localhost',
          consumer: { kind: 'claude-login', target: `sess:${i}` },
        });
        assert.equal(od.status, 200);
      }
      const owner9th = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1',
        kind: 'once',
        transport: 'localhost',
        consumer: { kind: 'claude-login', target: 'sess:9' },
      });
      assert.equal(owner9th.status, 429);

      // Admin drop pool is still completely available!
      const adminDrop = await broker.handleAdminRequest('POST', '/admin/drop/create', {
        kind: 'set',
        target: 'ADMIN_POOL_KEY',
        transport: 'localhost',
      });
      assert.equal(adminDrop.status, 200);

      // Owner cancel-by-id cannot cancel admin's drop, and owner cancel-all cancels only the 8 owner drops!
      const ownerCancelAdminId = await broker.handleAgentRequest('POST', '/owner/drop/cancel', {
        ownerId: 'whatsapp:owner1',
        id: adminDrop.json.id,
      });
      assert.equal(ownerCancelAdminId.status, 200);
      assert.equal(ownerCancelAdminId.json.cancelled, 0);

      const ownerCancelAll = await broker.handleAgentRequest('POST', '/owner/drop/cancel', {
        ownerId: 'whatsapp:owner1',
        all: true,
      });
      assert.equal(ownerCancelAll.status, 200);
      assert.equal(ownerCancelAll.json.cancelled, 8);
      assert.equal(broker.dropStore.activeCountForCaller('admin'), 1);

      await broker.handleAdminRequest('POST', '/admin/drop/cancel', { all: true });
      assert.equal(broker.dropStore.activeCount, 0);

      // daemon drop-create audit flood never consumes critical archive reserve
      audit.pruneArchives({ keep: 0 });
      assert.equal(audit.getArchiveStatus().archiveCount, 0);
      for (let i = 0; i < 6; i++) {
        await broker.handleAgentRequest('POST', '/owner/drop/create', {
          ownerId: 'whatsapp:owner1',
          kind: 'once',
          transport: 'localhost',
          consumer: { kind: 'claude-login', target: `audit:${i}` },
        });
        await broker.handleAgentRequest('POST', '/owner/drop/cancel', { ownerId: 'whatsapp:owner1', all: true });
      }
      assert.equal(audit.getArchiveStatus().archiveCount <= 2, true);
      const critRow = audit.record({ op: 'critical-check', caller: 'admin', verdict: 'ok' });
      assert.equal(critRow.op, 'critical-check');
    } finally {
      await auth2faServer.stop();
      await broker.shutdown();
    }
  } finally {
    await broker?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});
