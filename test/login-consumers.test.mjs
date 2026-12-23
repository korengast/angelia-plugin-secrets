import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BrokerCore } from '../src/broker/core.mjs';
import { DropStore, encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { feedClaudeLoginCode, runGhLoginWithToken, sanitizeSingleLineSecretBuffer } from '../src/plugin/claude-login.mjs';
import plugin from '../src/plugin/index.mjs';
import { parseDropUrl } from './helpers/index.mjs';

// macOS has no broker-side peer identity (Mode A only). There the real-socket broker tests run
// with a stand-in identity for this process; ubuntu CI runs them with the real Linux helper.
const macPeer = process.platform === 'linux' ? {} : {
  getPeerCred: async () => ({ pid: process.pid, uid: process.getuid(), gid: process.getgid(), identity: `test:${process.pid}` }),
  processIdentity: async (pid) => `test:${pid}`,
};

const FAST_KDF = { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 };

function waitUntil(predicate, timeoutMs = 4000, stepMs = 20) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolveWait, rejectWait) => {
    const tick = () => {
      try {
        if (predicate()) {
          resolveWait();
          return;
        }
      } catch (err) {
        rejectWait(err);
        return;
      }
      if (Date.now() >= deadline) {
        rejectWait(new Error('timed out waiting for condition'));
        return;
      }
      setTimeout(tick, stepMs);
    };
    tick();
  });
}


test('feedClaudeLoginCode and runGhLoginWithToken feed secrets via stdin only and scrub argv/env/stderr', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t33-unit-'));
  try {
    const tmuxLog = join(dir, 'tmux-calls.ndjson');
    const tmuxFailMode = join(dir, 'tmux-fail.txt');
    const fakeTmux = join(dir, 'fake-tmux');
    writeFileSync(
      fakeTmux,
      `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
const mode = fs.existsSync(${JSON.stringify(tmuxFailMode)}) ? fs.readFileSync(${JSON.stringify(tmuxFailMode)}, 'utf8').trim() : 'ok';
let stdinData = '';
if (args.includes('load-buffer')) {
  stdinData = fs.readFileSync(0, 'utf8');
}
fs.appendFileSync(${JSON.stringify(tmuxLog)}, JSON.stringify({ args, stdinData }) + '\\n');
if (args.includes('list-panes')) {
  if (mode === 'no-pane') {
    process.stderr.write('can\\'t find session\\n');
    process.exit(1);
  }
  process.stdout.write('%42\\n');
  process.exit(0);
}
if (args.includes('paste-buffer') && mode === 'paste-fail') {
  process.stderr.write('paste failed with leak ' + 'secret-oauth-code-9988' + '\\n');
  process.exit(1);
}
process.exit(0);
`,
      { mode: 0o755 },
    );
    chmodSync(fakeTmux, 0o755);

    const ghLog = join(dir, 'gh-calls.ndjson');
    const fakeGh = join(dir, 'fake-gh');
    writeFileSync(
      fakeGh,
      `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
const stdinData = fs.readFileSync(0, 'utf8');
fs.appendFileSync(${JSON.stringify(ghLog)}, JSON.stringify({
  args,
  stdinData,
  hasGhTokenEnv: Object.hasOwn(process.env, 'GH_TOKEN'),
  hasGithubTokenEnv: Object.hasOwn(process.env, 'GITHUB_TOKEN'),
}) + '\\n');
process.stdout.write('Logged in cleanly\\n');
`,
      { mode: 0o755 },
    );
    chmodSync(fakeGh, 0o755);

    // 1. Happy path claude-login via tmux stdin load-buffer + paste-buffer + send-keys Enter
    const oauthCode = 'pkce_auth_code_secret_xyz123';
    const feedRes = await feedClaudeLoginCode({
      target: 'master:0.0',
      code: oauthCode,
      tmuxBin: fakeTmux,
      tmuxSocket: '/tmp/angelia-tmux.sock',
    });
    assert.equal(feedRes.ok, true);
    assert.equal(feedRes.paneId, '%42');

    const tmuxLines = readFileSync(tmuxLog, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(tmuxLines.length, 4);
    assert.deepEqual(tmuxLines[0].args, ['-S', '/tmp/angelia-tmux.sock', 'list-panes', '-t', 'master:0.0', '-F', '#{pane_id}']);
    assert.equal(tmuxLines[1].args[2], 'load-buffer');
    assert.equal(tmuxLines[1].stdinData, oauthCode);
    assert.equal(tmuxLines[2].args[2], 'paste-buffer');
    assert.ok(tmuxLines[2].args.includes('-p'));
    assert.deepEqual(tmuxLines[3].args, ['-S', '/tmp/angelia-tmux.sock', 'send-keys', '-t', 'master:0.0', 'Enter']);
    assert.equal(tmuxLines.map((x) => x.args.join(' ')).join('\n').includes(oauthCode), false, 'code must never enter argv');

    // Rejects terminal injection control chars & invalid targets
    await assert.rejects(() => feedClaudeLoginCode({ target: 'master:0.0', code: 'abc\ndef', tmuxBin: fakeTmux }), /single line/);
    await assert.rejects(() => feedClaudeLoginCode({ target: 'master:0.0', code: 'abc\x1b[31m', tmuxBin: fakeTmux }), /control characters/);
    await assert.rejects(() => feedClaudeLoginCode({ target: '-bad-target', code: 'abc', tmuxBin: fakeTmux }), /invalid tmux target/);

    // Failure cleanup deletes buffer and scrubs leaked code from stderr
    writeFileSync(tmuxLog, '');
    writeFileSync(tmuxFailMode, 'paste-fail');
    await assert.rejects(
      () => feedClaudeLoginCode({ target: 'master:0.0', code: 'secret-oauth-code-9988', tmuxBin: fakeTmux }),
      (err) => !err.message.includes('secret-oauth-code-9988') && err.message.includes('[REDACTED]'),
    );
    const failLines = readFileSync(tmuxLog, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(failLines.at(-1).args[0], 'delete-buffer', 'buffer must be cleaned up on paste-buffer failure');

    // Missing pane rejected cleanly
    writeFileSync(tmuxFailMode, 'no-pane');
    await assert.rejects(() => feedClaudeLoginCode({ target: 'master:0.0', code: oauthCode, tmuxBin: fakeTmux }), /find session/);

    // 2. gh-login strips GH_TOKEN/GITHUB_TOKEN, sends token strictly via stdin
    const ghToken = 'ghp_UnitTestToken1234567890';
    const ghRes = await runGhLoginWithToken({
      token: ghToken,
      hostname: 'github.com',
      gitProtocol: 'https',
      ghBin: fakeGh,
      env: { PATH: process.env.PATH, HOME: dir, GH_TOKEN: 'ambient-leak', GITHUB_TOKEN: 'ambient-leak-2' },
    });
    assert.equal(ghRes.ok, true);
    const ghRecorded = JSON.parse(readFileSync(ghLog, 'utf8').trim());
    assert.deepEqual(ghRecorded.args, ['auth', 'login', '--hostname', 'github.com', '--git-protocol', 'https', '--with-token']);
    assert.equal(ghRecorded.stdinData, `${ghToken}\n`);
    assert.equal(ghRecorded.hasGhTokenEnv, false);
    assert.equal(ghRecorded.hasGithubTokenEnv, false);
    assert.equal(ghRecorded.args.join(' ').includes(ghToken), false);

    await assert.rejects(() => runGhLoginWithToken({ token: 'bad\nline', ghBin: fakeGh }), /single line/);
    await assert.rejects(() => runGhLoginWithToken({ token: ghToken, hostname: '-bad.host', ghBin: fakeGh }), /invalid GitHub hostname/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('E2E /secret once claude-login & gh-login through plugin + WebCrypto drop + /daemon/drop-claim security', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t33-e2e-'));
  // Cleanup runs even when an assertion fails, so no socket or timer keeps the file alive.
  const cleanups = [];
  t.after(async () => {
    for (const fn of cleanups.reverse()) await Promise.resolve().then(fn).catch(() => {});
  });
  try {
    const tmuxFeedPath = join(dir, 'e2e-tmux.txt');
    const fakeTmux = join(dir, 'e2e-tmux');
    writeFileSync(
      fakeTmux,
      `#!${process.execPath}
const fs = require('node:fs');
const args = process.argv.slice(2);
if (args.includes('list-panes')) {
  process.stdout.write('%7\\n');
  process.exit(0);
}
if (args.includes('load-buffer')) {
  fs.writeFileSync(${JSON.stringify(tmuxFeedPath)}, fs.readFileSync(0, 'utf8'));
}
process.exit(0);
`,
      { mode: 0o755 },
    );
    chmodSync(fakeTmux, 0o755);

    const ghFeedPath = join(dir, 'e2e-gh.txt');
    const fakeGh = join(dir, 'e2e-gh');
    writeFileSync(
      fakeGh,
      `#!${process.execPath}
const fs = require('node:fs');
fs.writeFileSync(${JSON.stringify(ghFeedPath)}, fs.readFileSync(0, 'utf8'));
`,
      { mode: 0o755 },
    );
    chmodSync(fakeGh, 0o755);

    const vaultPath = join(dir, 'vault.enc');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('e2e-pass-1');
    const unlockMgr = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'v.key') });
    const brokerPolicy = parseAndValidatePolicy(
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${vaultPath}
  unlock: unattended
  keyfile: ${join(dir, 'v.key')}
transport:
  drop_default: localhost
  daemon_systemd_unit: angelia.service
profiles: {}
`,
      { forbidGit: false, enforceOwnership: false },
    );
    mkdirSync(join(dir, 'staging'), { recursive: true, mode: 0o700 });
    const e2eBroker = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy: brokerPolicy,
      vault,
      unlockManager: unlockMgr,
      audit: new AuditLogger(join(dir, 'audit.jsonl')),
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      expectedDaemonUid: process.getuid(),
      checkMainPid: async () => ({ ok: true, pid: process.pid }),
    });
    const agentSock = join(dir, 'agent.sock');
    const adminSock = join(dir, 'admin.sock');
    const sockets = await e2eBroker.startSocketServers({
      agentSocket: agentSock,
      adminSocket: adminSock,
    });
    cleanups.push(() => e2eBroker.shutdown(), () => sockets.close());

    const cfg = {
      defaults: { handoff: 'whatsapp:owner1' },
      turn_origin: { owners: ['whatsapp:owner1'] },
      routes: [],
      profiles: { master: { backend: 'claude-code', sandbox: false } },
    };
    const pluginCfg = {
      mode: 'broker',
      agent_socket: agentSock,
      approval_chat: 'whatsapp:owner1',
      tmux_bin: fakeTmux,
      gh_bin: fakeGh,
      claude_login_tmux_target: 'claude-auth:0.0',
    };

    const commands = [];
    const sentMessages = [];
    const replies = [];
    let onStart = null;
    let onStop = null;
    cleanups.push(() => onStop?.());

    plugin.register({
      features: ['private-paths', 'cli-call'],
      stateDir: join(dir, 'state'),
      cfg,
      config: pluginCfg,
      log: () => {},
      notifyOwner: async () => true,
      onStart: (fn) => { onStart = fn; },
      onStop: (fn) => { onStop = fn; },
      registerChatCommand: (c) => commands.push(c),
      registerApiRoute: () => {},
      registerConfigChecker: () => {},
      registerStatusProvider: () => {},
    });
    await onStart({
      send: async (chat, text) => { sentMessages.push({ chat, text }); },
    });

    const secretCmd = commands.find((c) => c.name === 'secret');
    const ctx = (args) => ({
      key: 'whatsapp:owner1',
      inbound: { platform: 'whatsapp', sender: 'owner1', chat: 'owner1', isGroup: false },
      args,
      config: pluginCfg,
      reply: async (t) => { replies.push(t); },
    });

    // 1. Trigger /secret once claude-login
    await secretCmd.run(ctx('once claude-login'));
    assert.equal(replies.length, 1);
    const claudeUrlLine = replies[0].split('\n')[1];
    assert.ok(claudeUrlLine, `expected drop URL in reply, got: ${replies[0]}`);
    const parsedClaude = parseDropUrl(claudeUrlLine);

    const claudeSubmitRes = await fetch(`${parsedClaude.baseUrl}/d/${parsedClaude.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedClaude, secret: 'e2e-pkce-code-777' })),
    });
    assert.equal(claudeSubmitRes.status, 200);
    assert.equal((await claudeSubmitRes.json()).status, 'accepted');

    await waitUntil(() => sentMessages.some((m) => m.text.includes('Claude login code fed')));
    assert.equal(readFileSync(tmuxFeedPath, 'utf8'), 'e2e-pkce-code-777');
    assert.equal(JSON.stringify(sentMessages).includes('e2e-pkce-code-777'), false, 'status notice must never include OAuth code');

    // 2. Trigger /secret once gh-login
    await secretCmd.run(ctx('once gh-login github.com'));
    assert.equal(replies.length, 2);
    const ghUrlLine = replies[1].split('\n')[1];
    assert.ok(ghUrlLine, `expected gh drop URL in reply, got: ${replies[1]}`);
    const parsedGh = parseDropUrl(ghUrlLine);

    const ghSubmitRes = await fetch(`${parsedGh.baseUrl}/d/${parsedGh.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedGh, secret: 'ghp_E2eTokenValue888' })),
    });
    assert.equal(ghSubmitRes.status, 200);
    await waitUntil(() => sentMessages.some((m) => m.text.includes('GitHub CLI login succeeded')));
    assert.equal(readFileSync(ghFeedPath, 'utf8'), 'ghp_E2eTokenValue888\n');
    assert.equal(JSON.stringify(sentMessages).includes('ghp_E2eTokenValue888'), false);

    // 3. Cancel active claude-login drop via /secret cancel <id>
    await secretCmd.run(ctx('once claude-login'));
    assert.equal(replies.length, 3);
    const idMatch = /id: ([0-9a-f]{16})/.exec(replies[2]);
    assert.ok(idMatch);
    await secretCmd.run(ctx(`cancel ${idMatch[1]}`));
    assert.match(replies[3], /Cancelled 1 drop/);

    await onStop();
    await e2eBroker.shutdown();
    await sockets.close();

    // 3. Direct BrokerCore security checks for /daemon/drop-claim & peer auth
    const secVaultPath = join(dir, 'sec-vault.enc');
    const secVault = new LocalAesVault(secVaultPath, { kdf: FAST_KDF });
    await secVault.create('sec-pass-1');
    const secUnlock = new UnlockManager({ vault: secVault, mode: 'unattended', keyfilePath: join(dir, 'sec.key') });
    const secPolicy = parseAndValidatePolicy(
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${secVaultPath}
  unlock: unattended
  keyfile: ${join(dir, 'sec.key')}
transport:
  drop_default: localhost
  daemon_systemd_unit: angelia.service
profiles: {}
`,
      { forbidGit: false, enforceOwnership: false },
    );
    mkdirSync(join(dir, 'sec-staging'), { recursive: true, mode: 0o700 });
    let callerPid = process.pid + 50;
    const broker = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy: secPolicy,
      vault: secVault,
      unlockManager: secUnlock,
      audit: new AuditLogger(join(dir, 'sec-audit.jsonl')),
      stagingRoot: join(dir, 'sec-staging'),
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      expectedDaemonUid: process.getuid(),
      checkMainPid: async () => ({ ok: true, pid: process.pid }),
      getPeerCred: async () => ({ uid: process.getuid(), gid: process.getgid(), pid: callerPid, identity: `test:${callerPid}` }),
      processIdentity: async (pid) => `test:${pid}`,
    });
    cleanups.push(() => broker.shutdown());

    // Admin CLI cannot create claude-login drop directly (daemon-owner route only)
    const adminLoginDenied = await broker.handleAdminRequest('POST', '/admin/drop/create', {
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'claude-login', target: 'master:0.0' },
    });
    assert.equal(adminLoginDenied.status, 403);

    // Unauthenticated/wrong-PID peer cannot call /owner/drop/create or /daemon/drop-claim
    const nonDaemonCreate = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'MY_SEC',
    });
    assert.equal(nonDaemonCreate.status, 403);

    // Matching daemon MainPID creates claude-login drop + set drop
    callerPid = process.pid;
    const daemonLogin = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'claude-login', target: 'master:0.0' },
    });
    assert.equal(daemonLogin.status, 200);
    const setDrop = await broker.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'set',
      target: 'VAULT_ONLY_SEC',
    });
    assert.equal(setDrop.status, 200);

    // Regular set drop cannot be claimed via /daemon/drop-claim
    const claimSetDenied = await broker.handleAgentRequest('POST', '/daemon/drop-claim', {
      id: setDrop.json.id,
      claimToken: 'a'.repeat(64),
      waitMs: 0,
    });
    assert.equal(claimSetDenied.status, 404);

    // Wrong claimToken rejected 403
    const badClaimToken = await broker.handleAgentRequest('POST', '/daemon/drop-claim', {
      id: daemonLogin.json.id,
      claimToken: 'b'.repeat(64),
      waitMs: 0,
    });
    assert.equal(badClaimToken.status, 403);

    // Submit claude-login payload via web, claim once cleanly, then replay fails 404
    const loginDropParsed = parseDropUrl(daemonLogin.json.url);
    const subRes = await fetch(`${loginDropParsed.baseUrl}/d/${loginDropParsed.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...loginDropParsed, secret: 'one-shot-oauth-99' })),
    });
    assert.equal(subRes.status, 200);

    const claimOk = await broker.handleAgentRequest('POST', '/daemon/drop-claim', {
      id: daemonLogin.json.id,
      claimToken: daemonLogin.json.claimToken,
      waitMs: 0,
    });
    assert.equal(claimOk.status, 200);
    assert.equal(claimOk.json.payload, 'one-shot-oauth-99');

    const replayClaim = await broker.handleAgentRequest('POST', '/daemon/drop-claim', {
      id: daemonLogin.json.id,
      claimToken: daemonLogin.json.claimToken,
      waitMs: 0,
    });
    assert.equal(replayClaim.status, 404);

    await broker.shutdown();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('regressions: L6 C1/non-ASCII/bidi control rejection and L5 burned handoff 410 + owner alert', async () => {
  // : sanitizeSingleLineSecretBuffer rejects C1 controls, invalid UTF-8, bidi overrides, and non-ASCII
  const badBufs = [
    Buffer.from([0x61, 0xc2, 0x85, 0x62]), // U+0085 NEL (C1 control)
    Buffer.from([0x61, 0xc2, 0x9b, 0x62]), // U+009B CSI (C1 control)
    Buffer.from([0xff, 0xfe, 0x61]), // Invalid UTF-8
    Buffer.from('abc\u202edef', 'utf8'), // Bidi RLO override
    Buffer.from('tok\u00e9n', 'utf8'), // Non-ASCII
  ];
  for (const buf of badBufs) {
    assert.throws(() => sanitizeSingleLineSecretBuffer(buf, 'OAuth code'), /printable ASCII/);
  }
  const clean = sanitizeSingleLineSecretBuffer(Buffer.from('ghp_ValidAscii123!\r\n', 'utf8'), 'OAuth code');
  assert.equal(clean.toString('utf8'), 'ghp_ValidAscii123!');

  // : Burned claude-login drop returns 410 status='burned' on /daemon/drop-claim & notifies owner
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t33-burn-'));
  let e2eBroker = null;
  let sockets = null;
  let onStop = null;
  try {
    const fakeTmux = join(dir, 'fake-tmux');
    writeFileSync(
      fakeTmux,
      '#!' + process.execPath + '\nconst a=process.argv.slice(2);\nif(a.includes("list-panes")){process.stdout.write("%1\\n");}\nprocess.exit(0);\n',
      { mode: 0o755 },
    );
    chmodSync(fakeTmux, 0o755);
    const vaultPath = join(dir, 'vault.enc');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('pass-1');
    const unlockMgr = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'v.key') });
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
transport:
  drop_default: localhost
actions: {}
profiles: {}
`,
      { forbidGit: false, enforceOwnership: false },
    );
    const customDropStore = new DropStore({
      maxFailures: 3,
      failureBackoffMs: 0,
      onDropInactive: (d) => e2eBroker?.dropServer?.handleDropInactive(d),
    });
    e2eBroker = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      vault,
      unlockManager: unlockMgr,
      dropStore: customDropStore,
      audit: new AuditLogger(join(dir, 'audit.jsonl')),
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    const agentSock = join(dir, 'agent.sock');
    const adminSock = join(dir, 'admin.sock');
    sockets = await e2eBroker.startSocketServers({
      agentSocket: agentSock,
      adminSocket: adminSock,
      agentMode: 0o600,
      adminMode: 0o600,
    });

    const sentMessages = [];
    const replies = [];
    const commands = [];
    let onStart = null;
    const pluginCfg = {
      mode: 'broker',
      agent_socket: agentSock,
      approval_chat: 'whatsapp:owner1',
      tmux_bin: fakeTmux,
      claude_login_tmux_target: 'auth:0.0',
    };
    plugin.register({
      features: ['private-paths', 'cli-call'],
      stateDir: join(dir, 'state'),
      cfg: { turn_origin: { owners: ['whatsapp:owner1'] }, routes: [], profiles: {} },
      config: pluginCfg,
      log: () => {},
      notifyOwner: async () => true,
      onStart: (fn) => { onStart = fn; },
      onStop: (fn) => { onStop = fn; },
      registerChatCommand: (c) => commands.push(c),
      registerApiRoute: () => {},
      registerConfigChecker: () => {},
      registerStatusProvider: () => {},
    });
    await onStart({ send: async (chat, text) => { sentMessages.push({ chat, text }); } });
    const secretCmd = commands.find((c) => c.name === 'secret');
    await secretCmd.run({
      key: 'whatsapp:owner1',
      inbound: { platform: 'whatsapp', sender: 'owner1', chat: 'owner1', isGroup: false },
      args: 'once claude-login',
      config: pluginCfg,
      reply: async (t) => { replies.push(t); },
    });
    const parsed = parseDropUrl(replies[0].split('\n')[1]);

    // 3 invalid HMAC proof submissions burn the drop (maxFailures: 3, failureBackoffMs: 0)
    const wrongHmacBody = JSON.stringify({
      clientPub: Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 1)]).toString('base64url'),
      salt: Buffer.alloc(32, 2).toString('base64url'),
      iv: Buffer.alloc(12, 3).toString('base64url'),
      ciphertext: Buffer.alloc(32, 4).toString('base64url'),
      proof: Buffer.alloc(32, 5).toString('base64url'),
    });
    for (let attempt = 0; attempt < 3; attempt++) {
      const r = await fetch(`${parsed.baseUrl}/d/${parsed.dropId}/submit`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: wrongHmacBody,
      });
      if (attempt === 2) assert.equal(r.status, 410);
      else assert.equal(r.status, 403);
    }

    await waitUntil(() => sentMessages.some((m) => m.text.includes('burned')), 4000);

    await onStop();
    await sockets.close();
    await e2eBroker.shutdown();
  } finally {
    await onStop?.().catch(() => {});
    await sockets?.close?.().catch(() => {});
    await e2eBroker?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});

test('startLoginDropWatcher transient retry + post-paste notice separation and dropCreateTimeoutMs alignment', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t33-lows-'));
  let e2eBroker = null;
  let sockets = null;
  let onStop = null;
  try {
    const tmuxFeedPath = join(dir, 'tmux-feed.txt');
    const fakeTmux = join(dir, 'fake-tmux');
    writeFileSync(
      fakeTmux,
      `#!${process.execPath}
const fs = require('node:fs');
const a = process.argv.slice(2);
if (a.includes('list-panes')) { process.stdout.write('%5\\n'); process.exit(0); }
if (a.includes('load-buffer')) { fs.writeFileSync(${JSON.stringify(tmuxFeedPath)}, fs.readFileSync(0, 'utf8')); }
process.exit(0);
`,
      { mode: 0o755 },
    );
    chmodSync(fakeTmux, 0o755);

    const vaultPath = join(dir, 'vault.enc');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('lows-pass-33');
    const unlockMgr = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'v.key') });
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
transport:
  drop_default: localhost
`,
      { forbidGit: false, enforceOwnership: false },
    );
    e2eBroker = new BrokerCore({
      platform: 'linux',
      ...macPeer,
      policy,
      vault,
      unlockManager: unlockMgr,
      audit: new AuditLogger(join(dir, 'audit.jsonl')),
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    const agentSock = join(dir, 'agent.sock');
    const adminSock = join(dir, 'admin.sock');
    sockets = await e2eBroker.startSocketServers({
      agentSocket: agentSock,
      adminSocket: adminSock,
      agentMode: 0o600,
      adminMode: 0o600,
    });

    // Proxy agent.sock with transient HTTP 503 on first /daemon/drop-claim call and slow drop/create (> socket_timeout_ms=100)
    const { request: httpReq, createServer: createHttpServer } = await import('node:http');
    let dropClaimAttempts = 0;
    const proxySock = join(dir, 'proxy.sock');
    const proxySrv = createHttpServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        if (req.url === '/daemon/drop-claim') {
          dropClaimAttempts += 1;
          if (dropClaimAttempts === 1) {
            res.writeHead(503, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: 'transient broker busy' }));
            return;
          }
        }
        const forward = () => {
          const up = httpReq({ socketPath: agentSock, method: req.method, path: req.url, headers: req.headers }, (upRes) => {
            res.writeHead(upRes.statusCode, upRes.headers);
            upRes.pipe(res);
          });
          up.end(body);
        };
        if (req.url === '/owner/drop/create') {
          setTimeout(forward, 150);
        } else {
          forward();
        }
      });
    });
    await new Promise((r) => proxySrv.listen(proxySock, r));

    const logs = [];
    const commands = [];
    let onStart = null;
    const replies = [];
    const pluginCfg = {
      mode: 'broker',
      agent_socket: proxySock,
      socket_timeout_ms: 100, // deliberately tiny, yet dropCreateTimeoutMs must tolerate >= 22s (passes 150ms proxy delay!)
      approval_chat: 'whatsapp:owner1',
      tmux_bin: fakeTmux,
      claude_login_tmux_target: 'auth:0.0',
    };
    plugin.register({
      features: ['private-paths', 'cli-call'],
      stateDir: join(dir, 'state'),
      cfg: { turn_origin: { owners: ['whatsapp:owner1'] }, routes: [], profiles: {} },
      config: pluginCfg,
      log: (line) => logs.push(line),
      notifyOwner: async () => true,
      onStart: (fn) => { onStart = fn; },
      onStop: (fn) => { onStop = fn; },
      registerChatCommand: (c) => commands.push(c),
      registerApiRoute: () => {},
      registerConfigChecker: () => {},
      registerStatusProvider: () => {},
    });

    const failedSends = [];
    await onStart({
      send: async (_chat, text) => {
        failedSends.push(text);
        throw new Error('whatsapp transiently down');
      },
    });
    const secretCmd = commands.find((c) => c.name === 'secret');
    await secretCmd.run({
      key: 'whatsapp:owner1',
      inbound: { platform: 'whatsapp', sender: 'owner1', chat: 'owner1', isGroup: false },
      args: 'once claude-login',
      config: pluginCfg,
      reply: async (t) => { replies.push(t); },
    });
    assert.equal(replies.length, 1);
    const parsed = parseDropUrl(replies[0].split('\n')[1]);

    // Wait for first transient 503 claim attempt, then submit payload; watcher retries and feeds tmux!
    await waitUntil(() => dropClaimAttempts >= 1, 3000);
    const subRes = await fetch(`${parsed.baseUrl}/d/${parsed.dropId}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'retried-oauth-code-77' })),
    });
    assert.equal(subRes.status, 200);

    await waitUntil(() => logs.some((l) => l.includes('post-paste notice delivery failed')), 5000);
    assert.equal(readFileSync(tmuxFeedPath, 'utf8'), 'retried-oauth-code-77');
    assert.equal(failedSends.some((t) => t.includes('One-time claude-login failed')), false);

    await onStop();
    await new Promise((r) => proxySrv.close(r));
    await sockets.close();
    await e2eBroker.shutdown();
  } finally {
    await onStop?.().catch(() => {});
    await sockets?.close?.().catch(() => {});
    await e2eBroker?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});
