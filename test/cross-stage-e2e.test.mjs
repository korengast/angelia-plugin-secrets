import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { createServer } from 'node:http';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import {
  ApprovalEngine,
  TwoFactorStore,
  base32Decode,
  computeTotp,
} from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { ensurePrivateDir } from '../src/broker/security/fs-safe.mjs';
import { createSyncAdapterFromPolicy, createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { TunnelManager } from '../src/broker/web/tunnels.mjs';
import { assertLocalModeAllowed, checkSecretsConfig } from '../src/plugin/checks.mjs';
import { register as registerSecretsPlugin, registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { parseDropUrl, sha256Hex } from './helpers/index.mjs';

// macOS has no broker-side peer identity (Mode A only). There the real-socket broker tests run
// with a stand-in identity for this process; ubuntu CI runs them with the real Linux helper.
const macPeer = process.platform === 'linux' ? {} : {
  getPeerCred: async () => ({ pid: process.pid, uid: process.getuid(), gid: process.getgid(), identity: `test:${process.pid}` }),
  processIdentity: async (pid) => `test:${pid}`,
};

const FAST_KDF_KDBX = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };

function makeTempDir(prefix = 'secrets-t53-') {
  return mkdtempSync(join(tmpdir(), prefix));
}



async function waitUntil(pred, timeoutMs = 6000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('timed out waiting for async condition');
}

function buildWebAuthnAssertion({ privateKey, challenge, origin, rpId, flags = 0x05, signCount = 1 }) {
  const clientDataBuf = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge,
    origin,
  }), 'utf8');
  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
  const flagsAndCount = Buffer.alloc(5);
  flagsAndCount[0] = flags;
  flagsAndCount.writeUInt32BE(signCount, 1);
  const authDataBuf = Buffer.concat([rpIdHash, flagsAndCount]);
  const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
  const signature = cryptoSign('sha256', Buffer.concat([authDataBuf, clientDataHash]), privateKey);
  return {
    clientDataJSON: clientDataBuf.toString('base64url'),
    authenticatorData: authDataBuf.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

function createPluginHarness({ cfg, pluginCfg, testOverrides = null }) {
  const commands = [];
  const routes = [];
  const configCheckers = [];
  const statusProviders = [];
  const startHooks = [];
  const stopHooks = [];
  const logs = [];
  const notifyOwnerMsgs = [];

  const api = {
      features: ['private-paths', 'cli-call'],
      stateDir: join(cfg.stateDir ?? tmpdir(), 'angelia-state'),
      workspaceDir: cfg.workspaceDir,
      cfg,
      config: pluginCfg,
      log: (msg) => logs.push(msg),
      notifyOwner: async (msg) => {
        notifyOwnerMsgs.push(msg);
        return true;
      },
      onStart: (fn) => startHooks.push(fn),
      onStop: (fn) => stopHooks.push(fn),
      registerChatCommand: (cmd) => commands.push(cmd),
      registerApiRoute: (route) => routes.push(route),
      registerConfigChecker: (fn) => configCheckers.push(fn),
      registerStatusProvider: (fn) => statusProviders.push(fn),
  };
  if (testOverrides) registerWithTestOverridesForTests(api, testOverrides);
  else registerSecretsPlugin(api);

  return { commands, routes, configCheckers, statusProviders, startHooks, stopHooks, logs, notifyOwnerMsgs };
}

async function invokePluginRoute(route, { who, token, body = {}, query = new URLSearchParams() }) {
  let outStatus = 200;
  let outJson = null;
  await route.handler({
    who,
    token,
    body,
    query,
    json(data, status = 200) {
      outStatus = status;
      outJson = data;
      return { status, json: data };
    },
  });
  return { status: outStatus, json: outJson };
}

function startSimpleMockDriveServer({ fileId, initialBytes, expectedRefreshToken, expectedClientSecret }) {
  const revisions = [];
  let revSeq = 0;
  const pushRevision = (buf) => {
    revSeq += 1;
    const rev = {
      id: `rev_${revSeq}`,
      bytes: Buffer.from(buf),
      md5Checksum: createHash('md5').update(buf).digest('hex'),
      modifiedTime: new Date(1_700_800_000_000 + revSeq * 1000).toISOString(),
    };
    revisions.push(rev);
    return rev;
  };
  if (initialBytes) pushRevision(initialBytes);

  const readBody = (req) => new Promise((resolveReq, rejectReq) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolveReq(Buffer.concat(chunks)));
    req.on('error', rejectReq);
  });

  let accessToken = 'drive-access-0';
  let tokenSeq = 0;
  const encId = encodeURIComponent(fileId);
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (url.pathname === '/oauth/token' && req.method === 'POST') {
      const p = new URLSearchParams((await readBody(req)).toString('utf8'));
      if (p.get('refresh_token') !== expectedRefreshToken || p.get('client_secret') !== expectedClientSecret) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_client' }));
        return;
      }
      tokenSeq += 1;
      accessToken = `drive-access-${tokenSeq}`;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ access_token: accessToken, token_type: 'Bearer', expires_in: 3600 }));
      return;
    }
    if ((req.headers.authorization ?? '') !== `Bearer ${accessToken}`) {
      res.writeHead(401, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 401, message: 'Unauthorized' } }));
      return;
    }
    if (url.pathname === `/drive/v3/files/${encId}/revisions` && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        revisions: revisions.map((r) => ({ id: r.id, md5Checksum: r.md5Checksum, modifiedTime: r.modifiedTime })),
      }));
      return;
    }
    if (url.pathname.startsWith(`/drive/v3/files/${encId}/revisions/`) && req.method === 'GET') {
      const revId = decodeURIComponent(url.pathname.slice(`/drive/v3/files/${encId}/revisions/`.length));
      const rev = revisions.find((r) => r.id === revId);
      if (!rev) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(rev.bytes);
      return;
    }
    if (url.pathname === `/drive/v3/files/${encId}` && req.method === 'GET') {
      const head = revisions[revisions.length - 1];
      if (!head) {
        res.writeHead(404);
        res.end();
        return;
      }
      if (url.searchParams.get('alt') === 'media') {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end(head.bytes);
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json', etag: `"${head.id}"` });
      res.end(JSON.stringify({
        id: fileId,
        md5Checksum: head.md5Checksum,
        headRevisionId: head.id,
        modifiedTime: head.modifiedTime,
        size: String(head.bytes.length),
        trashed: false,
      }));
      return;
    }
    if (url.pathname === `/upload/drive/v3/files/${encId}` && req.method === 'PATCH') {
      const head = revisions[revisions.length - 1];
      if (req.headers['if-match'] && head && req.headers['if-match'] !== `"${head.id}"`) {
        res.writeHead(412, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { code: 412, message: 'Precondition Failed' } }));
        return;
      }
      const saved = pushRevision(await readBody(req));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({
        id: fileId,
        md5Checksum: saved.md5Checksum,
        headRevisionId: saved.id,
        modifiedTime: saved.modifiedTime,
      }));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  return {
    async start() {
      await new Promise((r) => server.listen(0, '127.0.0.1', r));
      return `http://127.0.0.1:${server.address().port}`;
    },
    async stop() {
      await new Promise((r) => {
        server.close(() => r());
        server.closeAllConnections?.();
      });
    },
    pushRevision,
    getRevisions: () => revisions,
  };
}

test('cross-stage broker mode E2E: KDBX4 + Drive sync + drops + owner-turn/ask-2fa + scrubber + logins + leak audit', async () => {
  const dir = makeTempDir('secrets-t53-broker-');
  const daemonUid = typeof process.getuid === 'function' ? process.getuid() : 0;

  // Prepare seed KDBX4 vault uploaded to mock Drive before broker boots (remote Strongbox baseline)
  const wsDir = join(dir, 'workspace');
  const stateDir = join(dir, 'broker-state');
  const scriptsDir = join(dir, 'pinned-scripts');
  const stagingDir = join(dir, 'staging');
  const originDir = join(dir, 'origin');
  const fakeCliDir = join(dir, 'fake-cli');
  mkdirSync(wsDir, { mode: 0o755 });
  ensurePrivateDir(stateDir, 0o700);
  mkdirSync(scriptsDir, { mode: 0o750 });
  mkdirSync(stagingDir, { mode: 0o711 });
  mkdirSync(originDir, { mode: 0o750 });
  mkdirSync(fakeCliDir, { mode: 0o755 });

  const masterPass = 'StrongboxMasterPass!2026';
  const remoteSeedPath = join(dir, 'remote-seed.kdbx');
  const seedKdbx = new KdbxVault(remoteSeedPath, { kdf: FAST_KDF_KDBX, groupPath: 'AngeliaSecrets' });
  await seedKdbx.create(masterPass);
  await seedKdbx.set('EXISTING_REMOTE', 'InitRemoteSecret-111');
  seedKdbx.lock();
  const driveFileId = 'driveFile_t53_e2e_01';
  const drive = startSimpleMockDriveServer({
    fileId: driveFileId,
    initialBytes: readFileSync(remoteSeedPath),
    expectedRefreshToken: 'rt-secret-t53',
    expectedClientSecret: 'cs-secret-t53',
  });
  const driveBaseUrl = await drive.start();

  const credsPath = join(stateDir, 'gdrive-oauth.json');
  writeFileSync(
    credsPath,
    JSON.stringify({
      type: 'authorized_user',
      client_id: 'cid-t53',
      client_secret: 'cs-secret-t53',
      refresh_token: 'rt-secret-t53',
    }),
    { mode: 0o600 },
  );

  // Write pinned scripts outside workspace
  const autoScriptPath = join(scriptsDir, 'leak-test.mjs');
  const autoScriptBytes = Buffer.from(
    `#!${process.execPath}
import { readFileSync } from 'node:fs';
const data = JSON.parse(readFileSync(Number(process.env.ANGELIA_SECRETS_FD), 'utf8'));
const sec = data.CRM_API_KEY;
// Deliberately echo raw, base64, uri-encoded, and json-escaped forms across stdout+stderr to prove scrubber redaction
process.stdout.write('RAW=' + sec + ' B64=' + Buffer.from(sec, 'utf8').toString('base64') + '\\n');
process.stderr.write('URI=' + encodeURIComponent(sec) + ' JSON=' + JSON.stringify(sec) + '\\n');
`,
    'utf8',
  );
  writeFileSync(autoScriptPath, autoScriptBytes, { mode: 0o750 });

  const payScriptPath = join(scriptsDir, 'high-risk.mjs');
  const payScriptBytes = Buffer.from(
    `#!${process.execPath}
import { readFileSync } from 'node:fs';
const data = JSON.parse(readFileSync(Number(process.env.ANGELIA_SECRETS_FD), 'utf8'));
if (!data.STRIPE_KEY) process.exit(2);
process.stdout.write('PAID_WITH_ARG=' + (process.argv[2] ?? '') + ' KEY_LEN=' + String(data.STRIPE_KEY.length) + '\\n');
`,
    'utf8',
  );
  writeFileSync(payScriptPath, payScriptBytes, { mode: 0o750 });

  // Fake tmux & gh scripts for daemon-side login consumers
  const tmuxFeedPath = join(dir, 'tmux-feed.txt');
  const fakeTmux = join(fakeCliDir, 'tmux');
  writeFileSync(
    fakeTmux,
    `#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "has-session" ]]; then exit 0; fi
if [[ "\${1:-}" == "list-panes" ]]; then echo "0"; exit 0; fi
if [[ "\${1:-}" == "load-buffer" ]]; then cat > "${tmuxFeedPath}"; exit 0; fi
if [[ "\${1:-}" == "paste-buffer" || "\${1:-}" == "delete-buffer" || "\${1:-}" == "send-keys" ]]; then exit 0; fi
exit 1
`,
    { mode: 0o755 },
  );
  const ghFeedPath = join(dir, 'gh-feed.txt');
  const fakeGh = join(fakeCliDir, 'gh');
  writeFileSync(
    fakeGh,
    `#!/usr/bin/env bash
set -euo pipefail
if [[ "\${1:-}" == "auth" && "\${2:-}" == "login" ]]; then cat > "${ghFeedPath}"; exit 0; fi
exit 1
`,
    { mode: 0o755 },
  );

  // Live Unix turn-origin.sock verifying bearer chatTokens + one-time owner-turn grants
  const originSock = join(originDir, 'turn-origin.sock');
  const chatTokens = new Map([
    ['whatsapp:10000000001', 'tok-ops-e2e'],
    ['whatsapp:10000000099', 'tok-unlisted-e2e'],
  ]);
  const liveGrants = new Set(['grant-valid-1']);
  const originSrv = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const authHdr = String(req.headers.authorization ?? '');
    const bearer = authHdr.startsWith('Bearer ') ? authHdr.slice(7) : '';

    if (req.method === 'GET' && url.pathname === '/turn-origin') {
      const k = url.searchParams.get('key') ?? '';
      if (!k || chatTokens.get(k) !== bearer) {
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'forbidden' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ key: k, kind: 'owner', session_clean: true }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/turn-origin/check') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        if (chatTokens.get(body.key) !== bearer || body.secret !== 'turn-secret-1' || !liveGrants.has(body.grant)) {
          res.writeHead(409, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ valid: false, reason: 'grant invalid or already spent' }));
          return;
        }
        liveGrants.delete(body.grant);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ valid: true, turn: 'turn-e2e-1' }));
      });
      return;
    }

    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => originSrv.listen(originSock, r));
  chmodSync(originSock, 0o660);

  let auth2faServer = null;
  let broker = null;
  let sockets = null;
  let harness = null;

  try {
    const vaultPath = join(stateDir, 'vault.kdbx');
    const keyfilePath = join(stateDir, 'vault.key');
    writeFileSync(keyfilePath, `${masterPass}\n`, { mode: 0o600 });

    const policy = parseAndValidatePolicy(`version: 1
owners:
  - whatsapp:10000000001
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${vaultPath}
  unlock: unattended
  keyfile: ${keyfilePath}
  kdbx_group: AngeliaSecrets
  sync:
    kind: gdrive
    file_id: ${driveFileId}
    credentials_path: ${credsPath}
    auto_sync_on_write: false
transport:
  drop_default: localhost
  drop_ttl_seconds: 300
  tailnet_2fa_port: 9443
  daemon_systemd_unit: angelia.service
  turn_origin_socket: ${originSock}
actions:
  crm-sync:
    script: ${autoScriptPath}
    sha256: ${sha256Hex(autoScriptBytes)}
    secrets: [CRM_API_KEY]
    inject: fd
    allow_args: []
    approval: auto
    timeout_seconds: 10
  stripe-pay:
    script: ${payScriptPath}
    sha256: ${sha256Hex(payScriptBytes)}
    secrets: [STRIPE_KEY]
    inject: fd
    allow_args: ["^--invoice=[0-9]+$"]
    approval: [owner-turn, ask-2fa]
    timeout_seconds: 10
profiles:
  ops:
    allow_secrets: [CRM_API_KEY, STRIPE_KEY]
    allow_actions: [crm-sync, stripe-pay]
    allow_request: true
    accept_edits_sandboxed: true
    chats: [whatsapp:10000000001]
`);

    const vault = createVaultFromPolicy(policy, { workspaceDirs: [wsDir], kdf: FAST_KDF_KDBX });
    const audit = new AuditLogger(join(stateDir, 'audit.jsonl'));
    const syncAdapter = createSyncAdapterFromPolicy(
      policy,
      { vault, stateDir, workspaceDirs: [wsDir], onSecurityAlert: (a) => broker?.emitNotice(a) },
      { allowInsecureTestUrls: true, apiBaseUrl: driveBaseUrl, tokenUri: `${driveBaseUrl}/oauth/token`, baseBackoffMs: 5, maxTransientRetries: 0 },
    );

    // Bootstrap from remote Drive baseline & promote quarantined bootstrap cleanly
    await syncAdapter.bootstrapFromRemote();
    const unlockManager = new UnlockManager({ vault, mode: 'unattended', keyfilePath, allowCreate: false, workspaceDirs: [wsDir] });
    await unlockManager.initOrStart({ createIfMissing: false });
    assert.equal(vault.has('EXISTING_REMOTE'), true);

    const twoFactorStore = new TwoFactorStore(join(stateDir, '2fa.json'), { workspaceDirs: [wsDir] });
    twoFactorStore.load();
    const approvalEngine = new ApprovalEngine({ twoFactorStore });
    auth2faServer = new Auth2faServer({
      approvalEngine,
      twoFactorStore,
      audit,
      host: '127.0.0.1',
      port: 0,
    });
    const url2fa = await auth2faServer.start();
    const rpId2fa = auth2faServer.effectiveRpId;

    broker = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      vault,
      unlockManager,
      syncAdapter,
      twoFactorStore,
      approvalEngine,
      audit,
      auth2faServer,
      tunnelManager: new TunnelManager({ tailscaleDropPort: 8443 }),
      stagingRoot: stagingDir,
      workspaceDirs: [wsDir],
      requireWorkspaceDirs: true,
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      expectedDaemonUid: daemonUid,
      checkMainPid: async () => ({ ok: true, pid: process.pid }),
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
    });

    const agentSocket = join(dir, 'agent.sock');
    const adminSocket = join(dir, 'admin.sock');
    sockets = await broker.startSocketServers({ agentSocket, adminSocket });

    // a. core seams fail-closed check
    assert.throws(
      () => registerSecretsPlugin({ features: ['private-paths'], cfg: {}, config: {} }),
      /requires Angelia core features "private-paths" and "cli-call"/,
    );

    const cfg = {
      stateDir: dir,
      workspaceDir: wsDir,
      turn_origin: {
        owners: ['whatsapp:10000000001'],
        socket: { path: originSock, group: 'angelia-origin' },
      },
      defaults: { handoff: 'whatsapp:10000000001' },
      profiles: {
        ops: { backend: 'claude-code', sandbox: true, permission_mode: 'acceptEdits', isolated: true },
        unlisted: { backend: 'claude-code', sandbox: true, permission_mode: 'acceptEdits', isolated: true },
      },
      routes: [
        { platform: 'whatsapp', chat: '10000000001', profile: 'ops' },
        { platform: 'whatsapp', chat: '10000000099', profile: 'unlisted' },
      ],
    };
    const pluginCfg = {
      mode: 'broker',
      agent_socket: agentSocket,
      approval_chat: 'whatsapp:10000000001',
      tmux_bin: fakeTmux,
      gh_bin: fakeGh,
      claude_login_tmux_target: 'auth:0.0',
    };
    harness = createPluginHarness({ cfg, pluginCfg });

    const sentNotices = [];
    await harness.startHooks[0]({
      send: async (chat, text) => { sentNotices.push({ chat, text }); },
    });
    // Broker mode is Linux only; on a macOS test host the checker names that and nothing else.
    // This host is an Angelia without the reply feature: one line about swipes. And no factor is enrolled yet for
    // the action that asks for 2FA.
    assert.deepEqual((await harness.configCheckers[0](cfg, dir)).filter((m) => !m.includes('not supported on macOS: macOS runs Mode A')).map((l) => l.slice(0, 21)), ['secrets plugin: the p', 'swipe answers are off']);

    // b. Admin CLI enrolls TOTP + WebAuthn passkey, sets CRM_API_KEY via stdin, syncs to Drive
    const totpSetup = twoFactorStore.beginTotpEnrollment({ label: 'e2e-totp' });
    const totpCode1 = computeTotp(base32Decode(totpSetup.secretBase32), Math.floor(Date.now() / 1000 / 30));
    twoFactorStore.confirmTotpEnrollment({ enrollmentId: totpSetup.enrollmentId, code: totpCode1 });

    const passkeyPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    twoFactorStore.registerPasskey({
      credentialId: 'e2e-cred-1',
      publicKeyPem: passkeyPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      rpId: rpId2fa,
      signCount: 0,
      label: 'e2e-touchid',
    });

    const crmSecretValue = 'crm-secret-Z9#&Value!';
    const stripeSecretValue = 'sk_live_E2E_Stripe_887766';
    const remoteSecretValue = 'remote-only-Strongbox-5544';
    const claudeCodeValue = 'oauth-pkce-code-E2E-9911';
    const ghTokenValue = 'ghp_E2eCrossStageToken_7733';

    let adminOut = '';
    await runAdminCli(['--socket', adminSocket, 'set', 'CRM_API_KEY', '--stdin'], {
      stdout: (s) => { adminOut += s; },
      stderr: () => {},
      readSecret: async () => crmSecretValue,
    });
    assert.match(adminOut, /Stored CRM_API_KEY/);
    await runAdminCli(['--socket', adminSocket, 'sync'], {
      stdout: (s) => { adminOut += s; },
      stderr: () => {},
    });
    assert.match(adminOut, /Sync ok \(action=(?:push|merged), .*pushed=true, entries=2\)/);

    // c. Agent discovery & unlisted profile deny-all check
    const listRoute = harness.routes.find((r) => r.method === 'GET' && r.path === '/plugins/secrets/list');
    const runRoute = harness.routes.find((r) => r.method === 'POST' && r.path === '/plugins/secrets/run');
    const reqRoute = harness.routes.find((r) => r.method === 'POST' && r.path === '/plugins/secrets/request');
    const secretCmd = harness.commands.find((c) => c.name === 'secret');

    const unlistedRes = await invokePluginRoute(listRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000099' },
      token: 'tok-unlisted-e2e',
    });
    assert.equal(unlistedRes.status, 403);

    const opsListRes = await invokePluginRoute(listRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
    });
    assert.equal(opsListRes.status, 200);
    assert.deepEqual(opsListRes.json.secrets.map((s) => s.name), ['CRM_API_KEY', 'STRIPE_KEY']);
    assert.equal(JSON.stringify(opsListRes.json).includes(crmSecretValue), false);

    // d. Agent request emits text-only notice (no URLs!)
    const reqRes = await invokePluginRoute(reqRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: { target: 'STRIPE_KEY' },
    });
    assert.equal(reqRes.status, 202);
    await waitUntil(() => sentNotices.some((n) => n.text.includes('STRIPE_KEY')), 15_000);
    assert.equal(sentNotices.some((n) => /https?:\/\/|#k=/.test(n.text)), false);

    // e. Owner DM gate rejects group & non-owner DM; owner DM /secret set -> WebCrypto -> Drive CRDT merge
    const replies = [];
    await secretCmd.run({
      key: 'whatsapp:120363000000000001@g.us',
      inbound: { platform: 'whatsapp', sender: '10000000001', chat: '120363000000000001@g.us', isGroup: true },
      args: 'set EVIL_KEY',
      config: pluginCfg,
      reply: async (t) => replies.push(t),
    });
    assert.match(replies[0], /Permission denied/);

    await secretCmd.run({
      key: 'whatsapp:10000000077',
      inbound: { platform: 'whatsapp', sender: '10000000077', chat: '10000000077', isGroup: false },
      args: 'set EVIL_KEY',
      config: pluginCfg,
      reply: async (t) => replies.push(t),
    });
    assert.match(replies[1], /Permission denied/);

    const ownerCtx = (args) => ({
      key: 'whatsapp:10000000001',
      inbound: { platform: 'whatsapp', sender: '10000000001', chat: '10000000001', isGroup: false },
      args,
      config: pluginCfg,
      reply: async (t) => replies.push(t),
    });

    await secretCmd.run(ownerCtx('set STRIPE_KEY via:localhost'));
    const dropUrl = replies[2].split('\n')[1];
    const parsedDrop = parseDropUrl(dropUrl);

    // Non-consuming preview GET preserves drop
    const previewRes = await fetch(`${parsedDrop.baseUrl}/d/${parsedDrop.dropId}`);
    assert.equal(previewRes.status, 200);
    assert.equal((await previewRes.text()).includes(stripeSecretValue), false);

    const dropSubRes = await fetch(`${parsedDrop.baseUrl}/d/${parsedDrop.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedDrop, secret: stripeSecretValue })),
    });
    assert.equal(dropSubRes.status, 200);
    assert.equal(vault.has('STRIPE_KEY'), true);

    // Concurrent remote Strongbox edit on Drive before owner runs /secret sync
    const concurrentRemotePath = join(dir, 'concurrent-remote.kdbx');
    writeFileSync(concurrentRemotePath, drive.getRevisions()[0].bytes, { mode: 0o600 });
    const concVault = new KdbxVault(concurrentRemotePath, { kdf: FAST_KDF_KDBX, groupPath: 'AngeliaSecrets' });
    await concVault.open(masterPass);
    await concVault.set('REMOTE_ONLY_KEY', remoteSecretValue);
    concVault.lock();
    drive.pushRevision(readFileSync(concurrentRemotePath));

    await secretCmd.run(ownerCtx('sync'));
    assert.match(replies[3], /Vault sync started/);
    await broker.waitForSyncs();
    await waitUntil(() => sentNotices.some((n) => n.text.includes('Vault sync ok')));
    assert.equal(vault.has('EXISTING_REMOTE'), true);
    assert.equal(vault.has('CRM_API_KEY'), true);
    assert.equal(vault.has('STRIPE_KEY'), true);
    assert.equal(vault.has('REMOTE_ONLY_KEY'), true);

    // f. Auto pinned script with FD injection & multi-encoding RollingScrubber check
    const autoRunRes = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: { action: 'crm-sync', args: [] },
    });
    assert.equal(autoRunRes.status, 200);
    assert.equal(autoRunRes.json.exitCode, 0);
    const b64Crm = Buffer.from(crmSecretValue, 'utf8').toString('base64');
    const uriCrm = encodeURIComponent(crmSecretValue);
    assert.equal(autoRunRes.json.stdout.includes(crmSecretValue), false);
    assert.equal(autoRunRes.json.stdout.includes(b64Crm), false);
    assert.equal(autoRunRes.json.stderr.includes(uriCrm), false);
    assert.match(autoRunRes.json.stdout, /\[REDACTED\]/);

    // g. Composable [owner-turn, ask-2fa] high-risk action with live turn-origin.sock + WebAuthn passkey
    const noTurnRun = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: { action: 'stripe-pay', args: ['--invoice=42'] },
    });
    assert.equal(noTurnRun.status, 403);

    const turnStepRes = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: {
        action: 'stripe-pay',
        args: ['--invoice=42'],
        turnGrant: 'grant-valid-1',
        turnSecret: 'turn-secret-1',
      },
    });
    assert.equal(turnStepRes.status, 202);
    assert.equal(turnStepRes.json.status, 'approval_required');
    const payApprovalId = turnStepRes.json.approvalId;

    // Cannot run with approvalId before 2FA is completed
    const prematureRes = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: { action: 'stripe-pay', args: ['--invoice=42'], approvalId: payApprovalId },
    });
    assert.equal(prematureRes.status, 403);

    const notice2fa = sentNotices.find((n) => n.text.includes('/2fa/'));
    assert.ok(notice2fa);
    const token2fa = /\/2fa\/([0-9a-f]{64})/.exec(notice2fa.text)[1];
    const challengeView = approvalEngine.get2faChallengeViewByToken(token2fa);
    const assertion = buildWebAuthnAssertion({
      privateKey: passkeyPair.privateKey,
      challenge: challengeView.webauthnChallenge,
      origin: url2fa,
      rpId: rpId2fa,
      signCount: 1,
    });
    const verify2faRes = await fetch(`${url2fa}/2fa/${token2fa}/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        kind: 'passkey',
        credentialId: 'e2e-cred-1',
        ...assertion,
      }),
    });
    assert.equal(verify2faRes.status, 200);
    assert.equal((await verify2faRes.json()).status, 'approved');

    const okPayRun = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: { action: 'stripe-pay', args: ['--invoice=42'], approvalId: payApprovalId },
    });
    assert.equal(okPayRun.status, 200);
    assert.match(okPayRun.json.stdout, new RegExp(`PAID_WITH_ARG=--invoice=42 KEY_LEN=${stripeSecretValue.length}`));

    // Replay of consumed approvalId fails closed
    const replayPayRes = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'tok-ops-e2e',
      body: { action: 'stripe-pay', args: ['--invoice=42'], approvalId: payApprovalId },
    });
    assert.equal(replayPayRes.status, 403);

    // h. Daemon-side /secret once claude-login & gh-login via WebCrypto drop
    await secretCmd.run(ownerCtx('once claude-login via:localhost'));
    const parsedClaude = parseDropUrl(replies[4].split('\n')[1]);
    const cSub = await fetch(`${parsedClaude.baseUrl}/d/${parsedClaude.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedClaude, secret: claudeCodeValue })),
    });
    assert.equal(cSub.status, 200);
    await waitUntil(() => sentNotices.some((n) => n.text.includes('Claude login code fed')));
    assert.equal(readFileSync(tmuxFeedPath, 'utf8'), claudeCodeValue);

    await secretCmd.run(ownerCtx('once gh-login github.com via:localhost'));
    const parsedGh = parseDropUrl(replies[5].split('\n')[1]);
    const gSub = await fetch(`${parsedGh.baseUrl}/d/${parsedGh.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedGh, secret: ghTokenValue })),
    });
    assert.equal(gSub.status, 200);
    await waitUntil(() => sentNotices.some((n) => n.text.includes('GitHub CLI login succeeded')));
    assert.equal(readFileSync(ghFeedPath, 'utf8'), `${ghTokenValue}\n`);

    // i. Global zero-secret-leak audit across audit.jsonl, notices, replies, and routes
    const auditText = readFileSync(join(stateDir, 'audit.jsonl'), 'utf8');
    const serializedOutputs = JSON.stringify({ replies, sentNotices, logs: harness.logs, opsListRes, autoRunRes, okPayRun });
    const secretInventory = [
      masterPass,
      crmSecretValue,
      b64Crm,
      uriCrm,
      stripeSecretValue,
      remoteSecretValue,
      claudeCodeValue,
      ghTokenValue,
    ];
    for (const s of secretInventory) {
      assert.equal(auditText.includes(s), false, `audit leaked secret substring`);
      assert.equal(serializedOutputs.includes(s), false, `output/notice/reply leaked secret substring`);
    }
  } finally {
    await harness?.stopHooks[0]?.();
    await broker?.shutdown?.();
    await auth2faServer?.stop?.();
    await sockets?.close?.();
    await new Promise((r) => originSrv.close(r));
    await drive.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Mode A local fallback matrix: cross-platform H4/private_paths guards + live sealed lifecycle', async () => {
  const dir = makeTempDir('secrets-t53-local-');
  const wsDir = join(dir, 'ws');
  const stateDir = join(dir, 'angelia-state');
  const localDir = join(dir, 'local-secrets');
  const scriptDir = join(dir, 'local-scripts');
  mkdirSync(wsDir, { mode: 0o755 });
  mkdirSync(stateDir, { mode: 0o700 });
  mkdirSync(localDir, { mode: 0o700 });
  mkdirSync(scriptDir, { mode: 0o700 });

  const localScript = join(scriptDir, 'echo.mjs');
  const localScriptBytes = Buffer.from(
    `#!${process.execPath}
import { readFileSync } from 'node:fs';
const sec = JSON.parse(readFileSync(0, 'utf8')).LOCAL_API_KEY;
process.stdout.write('OK:' + sec + ' len=' + String(sec.length) + '\\n');
`,
    'utf8',
  );
  writeFileSync(localScript, localScriptBytes, { mode: 0o700 });

  const localPolicyPath = join(dir, 'local-policy.yaml');
  writeFileSync(
    localPolicyPath,
    `version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${join(localDir, 'vault.enc')}
  unlock: sealed
transport:
  drop_default: localhost
actions:
  echo-act:
    script: ${localScript}
    sha256: ${sha256Hex(localScriptBytes)}
    secrets: [LOCAL_API_KEY]
    inject: stdin
    allow_args: []
    approval: auto
    timeout_seconds: 10
profiles:
  ops:
    allow_secrets: [LOCAL_API_KEY]
    allow_actions: [echo-act]
    allow_request: true
    chats: [whatsapp:10000000001]
`,
    { mode: 0o600 },
  );

  const unattendedPolicy = parseAndValidatePolicy(`version: 1
owners: [whatsapp:10000000001]
vault:
  backend: local-aes
  path: ${join(localDir, 'unattended.enc')}
  unlock: unattended
`);

  let harness = null;
  try {
    const baseCfg = {
      stateDir,
      workspaceDir: wsDir,
      turn_origin: { owners: ['whatsapp:10000000001'] },
      defaults: {
        handoff: 'whatsapp:10000000001',
        private_paths: [localDir, localPolicyPath, `${scriptDir}/**`],
      },
      profiles: { ops: { backend: 'claude-code', sandbox: true } },
      routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
    };

    // 1. Mode A guards across Linux & macOS
    assert.throws(
      () => assertLocalModeAllowed(baseCfg, stateDir, { mode: 'local', policy_path: localPolicyPath }, unattendedPolicy, { platform: 'linux' }),
      /refused on Linux/,
    );
    assert.throws(
      () => assertLocalModeAllowed(
        { ...baseCfg, profiles: { ...baseCfg.profiles, assistant: { backend: 'claude-code', sandbox: false } } },
        stateDir,
        { mode: 'local', policy_path: localPolicyPath },
        unattendedPolicy,
        { platform: 'darwin' },
      ),
      /unsandboxed or unsafe-backend/,
    );
    assert.throws(
      () => assertLocalModeAllowed(
        { ...baseCfg, defaults: { handoff: 'whatsapp:10000000001', private_paths: [] } },
        stateDir,
        { mode: 'local', policy_path: localPolicyPath },
        unattendedPolicy,
        { platform: 'darwin' },
      ),
      /defaults\.private_paths must cover/,
    );

    const darwinIssues = await checkSecretsConfig(
      baseCfg,
      stateDir,
      { mode: 'local', local_dir: localDir, approval_chat: 'whatsapp:10000000001' },
      { platform: 'darwin', policy: unattendedPolicy },
    );
    assert.deepEqual(darwinIssues, []);

    // 2. Live sealed Mode A E2E through registerSecretsPlugin
    const localPluginCfg = {
      mode: 'local',
      policy_path: localPolicyPath,
      local_dir: localDir,
      approval_chat: 'whatsapp:10000000001',
    };
    harness = createPluginHarness({
      cfg: baseCfg,
      pluginCfg: localPluginCfg,
      testOverrides: { tunnelManager: new TunnelManager({}) },
    });

    const sent = [];
    await harness.startHooks[0]({ send: async (chat, text) => sent.push({ chat, text }) });
    const secretCmd = harness.commands.find((c) => c.name === 'secret');
    const listRoute = harness.routes.find((r) => r.method === 'GET' && r.path === '/plugins/secrets/list');
    const runRoute = harness.routes.find((r) => r.method === 'POST' && r.path === '/plugins/secrets/run');
    const replies = [];
    const ownerCtx = (args) => ({
      key: 'whatsapp:10000000001',
      inbound: { platform: 'whatsapp', sender: '10000000001', chat: '10000000001', isGroup: false },
      args,
      config: localPluginCfg,
      reply: async (t) => replies.push(t),
    });

    // : /secret unlock via cloudflared refused even in local mode
    await secretCmd.run(ownerCtx('unlock via:cloudflared'));
    assert.match(replies[0], /cloudflared/i);

    // /secret unlock via localhost unlocks the sealed vault (it never creates one)
    await secretCmd.run(ownerCtx('unlock via:localhost'));
    const unlockDrop = parseDropUrl(replies[1].split('\n')[1]);
    const localPass = 'ModeASealedPass#123';
    await new LocalAesVault(join(localDir, 'vault.enc'), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 } }).create(localPass);
    const uRes = await fetch(`${unlockDrop.baseUrl}/d/${unlockDrop.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...unlockDrop, secret: localPass })),
    });
    assert.equal(uRes.status, 200);

    // Store LOCAL_API_KEY via WebCrypto drop
    await secretCmd.run(ownerCtx('set LOCAL_API_KEY via:localhost'));
    const setDrop = parseDropUrl(replies[2].split('\n')[1]);
    const localSecretVal = 'LocalModeSecret-Value-9988';
    const sRes = await fetch(`${setDrop.baseUrl}/d/${setDrop.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...setDrop, secret: localSecretVal })),
    });
    assert.equal(sRes.status, 200);

    const listRes = await invokePluginRoute(listRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'unused-in-local-mode',
    });
    assert.equal(listRes.status, 200);
    assert.deepEqual(listRes.json.secrets, [{ name: 'LOCAL_API_KEY', present: true }]);

    const runRes = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'unused-in-local-mode',
      body: { action: 'echo-act', args: [] },
    });
    assert.equal(runRes.status, 200);
    assert.equal(runRes.json.stdout.includes(localSecretVal), false);
    assert.match(runRes.json.stdout, /OK:\[REDACTED\] len=26/);

    // /secret lock relocks and blocks subsequent runs
    await secretCmd.run(ownerCtx('lock'));
    assert.match(replies[3], /Vault locked/);
    const lockedRun = await invokePluginRoute(runRoute, {
      who: { kind: 'chat', key: 'whatsapp:10000000001' },
      token: 'unused-in-local-mode',
      body: { action: 'echo-act', args: [] },
    });
    assert.equal(lockedRun.status, 423);

    // Zero secret leakage in Mode A audit log and outputs
    const localAudit = readFileSync(join(localDir, 'audit.jsonl'), 'utf8');
    assert.equal(existsSync(join(localDir, 'vault.enc')), true);
    assert.equal(localAudit.includes(localSecretVal), false);
    assert.equal(localAudit.includes(localPass), false);
    assert.equal(JSON.stringify({ replies, sent, listRes, runRes }).includes(localSecretVal), false);
  } finally {
    await harness?.stopHooks[0]?.();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Mode A Keychain case: keychain_service without the owner opt-in stays refused', async () => {
  const dir = makeTempDir('secrets-t53-kc-');
  const localDir = join(dir, 'local-secrets');
  const stateDir = join(dir, 'angelia-state');
  mkdirSync(localDir, { mode: 0o700 });
  mkdirSync(stateDir, { mode: 0o700 });
  const kcPolicyText = `version: 1
owners: [whatsapp:10000000001]
vault:
  backend: local-aes
  path: ${join(localDir, 'vault.enc')}
  unlock: unattended
  keychain_service: angelia-secrets-t53
`;
  try {
    // 1. Policy validation (all platforms)
    const kcPolicy = parseAndValidatePolicy(kcPolicyText);
    assert.equal(kcPolicy.vault.keychain_service, 'angelia-secrets-t53');
    assert.throws(() => parseAndValidatePolicy(kcPolicyText.replace('angelia-secrets-t53', '"-w"')), /invalid policy\.vault\.keychain_service/);
    assert.throws(
      () => parseAndValidatePolicy(kcPolicyText.replace('  keychain_service:', `  keyfile: ${join(localDir, 'vault.key')}\n  keychain_service:`)),
      /mutually exclusive/,
    );

    // 2. Mode A guards: Linux refused; macOS refused without the owner's opt-in (no plugin config switch)
    const cfg = {
      stateDir,
      defaults: { handoff: 'whatsapp:10000000001', private_paths: [localDir] },
      profiles: { ops: { backend: 'claude-code', sandbox: true } },
      routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
    };
    const pluginCfg = { mode: 'local', local_dir: localDir, approval_chat: 'whatsapp:10000000001' };
    assert.throws(() => assertLocalModeAllowed(cfg, stateDir, pluginCfg, kcPolicy, { platform: 'linux' }), /only on macOS/);
    assert.throws(() => assertLocalModeAllowed(cfg, stateDir, pluginCfg, kcPolicy, { platform: 'darwin' }), /turns included \(measured\)/);
    assert.throws(() => assertLocalModeAllowed(
      cfg, stateDir, { ...pluginCfg, keychain_sandbox_blocks_securityd: true }, kcPolicy, { platform: 'darwin' },
    ), /no longer supported/);
    const issues = await checkSecretsConfig(cfg, stateDir, pluginCfg, { platform: 'darwin', policy: kcPolicy });
    assert.equal(issues.some((i) => /keychain_service is refused without/.test(i)), true);
    const overrideIssues = await checkSecretsConfig(
      cfg, stateDir, { ...pluginCfg, keychain_sandbox_blocks_securityd: true }, { platform: 'darwin', policy: kcPolicy },
    );
    assert.equal(overrideIssues.some((i) => /keychain_sandbox_blocks_securityd is no longer supported/.test(i)), true);
    assert.equal(overrideIssues.some((i) => /keychain_service is refused without/.test(i)), true);
    // Hardening: the Keychain key provider, its unlock script and UnlockManager.keyProvider are
    // removed; the opt-in unlock (src/plugin/keychain-unlock.mjs) does not use them.
    assert.equal(existsSync(new URL('../src/broker/storage/keychain.mjs', import.meta.url)), false);
    assert.equal(existsSync(new URL('../scripts/macos-keychain-unlock.mjs', import.meta.url)), false);
    assert.throws(() => new UnlockManager({ vault: { path: '/x' }, mode: 'unattended', keyProvider: {} }), /keyProvider/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
