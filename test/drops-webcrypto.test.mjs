import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { createConnection } from 'node:net';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { DropStore, encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { DropServer } from '../src/broker/web/drop-server.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { ApprovalEngine, TwoFactorStore } from '../src/broker/approvals.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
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


function makeWrongHmacBody() {
  return JSON.stringify({
    clientPub: Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 1)]).toString('base64url'),
    salt: Buffer.alloc(32, 2).toString('base64url'),
    iv: Buffer.alloc(12, 3).toString('base64url'),
    ciphertext: Buffer.alloc(32, 4).toString('base64url'),
    proof: Buffer.alloc(32, 5).toString('base64url'),
  });
}

test('static preview-safe GET/HEAD, HTML WebCrypto script parity, set/unlock/once E2E, M9 backoff/burn, and idle shutdown', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t31-'));
  try {
    let nowMs = 1_700_000_000_000;
    const vaultPath = join(dir, 'vault.enc');
    const auditPath = join(dir, 'audit.jsonl');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('initial-passphrase-123');
    const unlockMgr = new UnlockManager({ vault, mode: 'sealed', keyfilePath: join(dir, 'unused.key') });
    const audit = new AuditLogger(auditPath, { now: () => nowMs });

    let serverRef = null;
    const dropStore = new DropStore({
      now: () => nowMs,
      failureBackoffMs: 1000,
      onDropInactive: (drop) => serverRef?.handleDropInactive(drop),
    });

    const submittedEvents = [];
    const dropServer = new DropServer({
      dropStore,
      audit,
      onSubmit: async (drop, { secretBuf, notes }) => {
        submittedEvents.push({ kind: drop.kind, target: drop.target, len: secretBuf.length, notes });
        if (drop.kind === 'set') {
          await vault.set(drop.target, secretBuf, notes ? { notes } : {});
          return { status: 200, json: { ok: true, status: 'stored', name: drop.target } };
        }
        if (drop.kind === 'unlock') {
          try {
            await unlockMgr.unlock(secretBuf);
            return { ok: true, status: 200, json: { ok: true, status: 'unlocked' } };
          } catch {
            return { ok: false, invalidPassphrase: true, status: 403, json: { ok: false, error: 'invalid vault passphrase' } };
          }
        }
        return { status: 200, json: { ok: true, status: 'executed' } };
      },
    });
    serverRef = dropServer;

    // 1. Create SET drop and verify static GET / HEAD link-preview safety & script compilation
    const dSet = dropStore.createDrop({
      kind: 'set',
      target: 'STRIPE_SECRET_TEST',
      transport: 'localhost',
      ttlSeconds: 300,
    });
    const tSet = await dropServer.openDropTransport(dSet, 'localhost');
    assert.equal(dropServer.isListening, true);
    const parsedSet = parseDropUrl(tSet.url);
    assert.equal(parsedSet.kind, 'set');
    assert.equal(parsedSet.target, 'STRIPE_SECRET_TEST');

    const getRes = await rawHttp({
      port: dropServer.port,
      method: 'GET',
      path: `/d/${parsedSet.dropId}`,
      headers: { host: `127.0.0.1:${dropServer.port}` },
    });
    assert.equal(getRes.status, 200);
    assert.match(getRes.headers['content-security-policy'], /default-src 'none'/);
    assert.match(getRes.headers['content-security-policy'], /script-src 'nonce-[0-9a-f]{32}'/);
    assert.match(getRes.headers['content-security-policy'], /frame-ancestors 'none'/);
    assert.match(getRes.headers['cache-control'], /no-store/);
    assert.equal(getRes.headers['referrer-policy'], 'no-referrer');
    assert.equal(getRes.headers['x-frame-options'], 'DENY');
    assert.equal(getRes.text.includes('STRIPE_SECRET_TEST'), false, 'HTML must not contain secret name');
    assert.equal(getRes.text.includes('history.replaceState'), true);

    const scriptMatch = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(getRes.text);
    assert.ok(scriptMatch, 'rendered HTML should contain inline script');
    new vm.Script(scriptMatch[1]);

    // HEAD preview and unknown dropId GET return identical non-consuming static response
    const headRes = await rawHttp({
      port: dropServer.port,
      method: 'HEAD',
      path: `/d/${parsedSet.dropId}`,
      headers: { host: `127.0.0.1:${dropServer.port}` },
    });
    assert.equal(headRes.status, 200);
    assert.equal(headRes.text, '');

    const unknownGet = await rawHttp({
      port: dropServer.port,
      method: 'GET',
      path: `/d/${'a'.repeat(64)}`,
      headers: { host: `127.0.0.1:${dropServer.port}` },
    });
    assert.equal(unknownGet.status, 200);
    assert.equal(dropStore.activeCount, 1, 'GET/HEAD previews must never consume drop');

    // 2. Host, Sec-Fetch-Site, Content-Type, Size Cap, AAD tamper & M9 failure checks
    const badHost = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: { host: 'evil.example', 'content-type': 'application/json' },
      body: '{}',
    });
    assert.equal(badHost.status, 403);

    const crossSite = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: {
        host: `127.0.0.1:${dropServer.port}`,
        'content-type': 'application/json',
        'sec-fetch-site': 'cross-site',
      },
      body: '{}',
    });
    assert.equal(crossSite.status, 403);

    const badCt = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'text/plain' },
      body: 'hello',
    });
    assert.equal(badCt.status, 415);

    try {
      const tooBig = await rawHttp({
        port: dropServer.port,
        method: 'POST',
        path: `/d/${parsedSet.dropId}/submit`,
        headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
        body: Buffer.alloc(73 * 1024, 0x61),
      });
      assert.equal(tooBig.status, 413);
    } catch (err) {
      assert.match(err.code || err.message, /ECONNRESET|EPIPE|aborted/);
    }

    // Tampered AAD fails GCM auth (403) without burning drop on 1st try
    const badAadPayload = await encryptDropSubmission({
      ...parsedSet,
      target: 'WRONG_TARGET',
      secret: 'should-not-decrypt',
    });
    const badAadRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(badAadPayload),
    });
    assert.equal(badAadRes.status, 403);
    assert.equal(badAadRes.json.attemptsRemaining, 4);

    // Backoff blocks immediate retry with 429 WITHOUT incrementing failure count
    const backoffRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(badAadPayload),
    });
    assert.equal(backoffRes.status, 429);
    assert.equal(dropStore.getById(dSet.id).failures, 1);

    // Advance past 1s backoff and submit valid WebCrypto payload
    nowMs += 1500;
    const goodSetPayload = await encryptDropSubmission({
      ...parsedSet,
      secret: 'sk_live_secret_value_001',
      notes: 'prod test note',
    });
    const goodSetRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(goodSetPayload),
    });
    assert.equal(goodSetRes.status, 200);
    assert.equal(goodSetRes.json.ok, true);
    assert.equal(goodSetRes.json.status, 'stored');
    await dropServer.waitForIdle();
    assert.equal(dropServer.isListening, false, 'DropServer should stop cleanly when idle');
    assert.equal(vault.getSecretBuffer('STRIPE_SECRET_TEST').toString('utf8'), 'sk_live_secret_value_001');
    assert.equal(vault.list().find((e) => e.name === 'STRIPE_SECRET_TEST')?.notes, 'prod test note');

    // Replay against reopened server or store fails (404 / missing)
    const dSet2 = dropStore.createDrop({ kind: 'set', target: 'TEMP_B', transport: 'localhost', ttlSeconds: 300 });
    await dropServer.openDropTransport(dSet2, 'localhost');
    const replayRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedSet.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(goodSetPayload),
    });
    assert.equal(replayRes.status, 404);
    dropStore.cancel(dSet2.id);
    await dropServer.waitForIdle();
    assert.equal(dropServer.isListening, false);

    // 3. Sealed vault unlock drop: wrong passphrase x1 -> 403 + backoff, then correct passphrase -> 200
    vault.lock();
    assert.equal(vault.isUnlocked(), false);
    const dUnlock = dropStore.createDrop({ kind: 'unlock', target: 'vault', transport: 'localhost', ttlSeconds: 300 });
    const tUnlock = await dropServer.openDropTransport(dUnlock, 'localhost');
    const parsedUnlock = parseDropUrl(tUnlock.url);

    const wrongUnlockPayload = await encryptDropSubmission({ ...parsedUnlock, secret: 'wrong-pass' });
    const wrongUnlockRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedUnlock.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(wrongUnlockPayload),
    });
    assert.equal(wrongUnlockRes.status, 403);
    assert.equal(vault.isUnlocked(), false);

    nowMs += 1500;
    const rightUnlockPayload = await encryptDropSubmission({ ...parsedUnlock, secret: 'initial-passphrase-123' });
    const rightUnlockRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedUnlock.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(rightUnlockPayload),
    });
    assert.equal(rightUnlockRes.status, 200);
    assert.equal(vault.isUnlocked(), true);
    await dropServer.waitForIdle();
    assert.equal(dropServer.isListening, false);

    // 4. Malformed pre-proof payloads return 400 and NEVER burn the drop, while 5 submissions with the right proof and changed content burn with 410 and log drop-burned.
    const dMalformed = dropStore.createDrop({ kind: 'set', target: 'NO_BURN_MALFORMED', transport: 'localhost', ttlSeconds: 300 });
    const tMalformed = await dropServer.openDropTransport(dMalformed, 'localhost');
    const parsedMalformed = parseDropUrl(tMalformed.url);
    const poisonBody = JSON.stringify({
      clientPub: { toString: null },
      salt: 'abc',
      iv: 'abc',
      ciphertext: 'abc',
      proof: 'abc',
    });
    for (let attempt = 1; attempt <= 6; attempt++) {
      nowMs += 20_000;
      const malRes = await rawHttp({
        port: dropServer.port,
        method: 'POST',
        path: `/d/${parsedMalformed.dropId}/submit`,
        headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
        body: poisonBody,
      });
      assert.equal(malRes.status, 400);
    }
    nowMs += 20_000;
    const afterMalOk = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedMalformed.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedMalformed, secret: 'still-alive-ok' })),
    });
    assert.equal(afterMalOk.status, 200);
    assert.equal(vault.getSecretBuffer('NO_BURN_MALFORMED').toString('utf8'), 'still-alive-ok');
    await dropServer.waitForIdle();

    const dBurn = dropStore.createDrop({ kind: 'set', target: 'BURN_TARGET', transport: 'localhost', ttlSeconds: 300 });
    const tBurn = await dropServer.openDropTransport(dBurn, 'localhost');
    const parsedBurn = parseDropUrl(tBurn.url);
    const wrongContent = JSON.stringify(await encryptDropSubmission({ ...parsedBurn, target: 'WRONG_TARGET', secret: 'x' }));
    for (let attempt = 1; attempt <= 5; attempt++) {
      nowMs += 20_000;
      const failRes = await rawHttp({
        port: dropServer.port,
        method: 'POST',
        path: `/d/${parsedBurn.dropId}/submit`,
        headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
        body: wrongContent,
      });
      assert.equal(failRes.status, attempt < 5 ? 403 : 410);
    }
    await dropServer.waitForIdle();
    assert.equal(dropServer.isListening, false);

    // 5. TTL expiry auto-wipes drop and stops server
    const dExpire = dropStore.createDrop({ kind: 'set', target: 'EXPIRE_TARGET', transport: 'localhost', ttlSeconds: 60 });
    await dropServer.openDropTransport(dExpire, 'localhost');
    assert.equal(dropServer.isListening, true);
    nowMs += 61_000;
    dropStore.pruneExpired();
    await dropServer.waitForIdle();
    assert.equal(dropStore.activeCount, 0);
    assert.equal(dropServer.isListening, false);

    const auditContent = readFileSync(auditPath, 'utf8');
    assert.match(auditContent, /"op":"drop-burned"/);
    assert.equal(auditContent.includes('sk_live_secret_value_001'), false);
    assert.equal(auditContent.includes('initial-passphrase-123'), false);

    await dropServer.shutdown();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('concurrent POST double-consume race executes once-action at most once and respects staging scrub', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t31-race-'));
  try {
    const scriptsDir = join(dir, 'scripts');
    const stagingRoot = join(dir, 'staging');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });
    mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });

    const scriptPath = join(scriptsDir, 'once-echo.sh');
    const scriptContent = `#!${process.execPath}
const fs = require('node:fs');
const secrets = JSON.parse(fs.readFileSync(3, 'utf8'));
setTimeout(() => {
  process.stdout.write('ONCE:' + secrets.OTP_TOKEN + '\\n');
}, 60);
`;
    writeFileSync(scriptPath, scriptContent, { mode: 0o700 });
    const scriptHash = createHash('sha256').update(scriptContent).digest('hex');

    const vaultPath = join(dir, 'vault.enc');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('vault-pass-1');
    const unlockMgr = new UnlockManager({ vault, mode: 'unattended', keyfilePath: join(dir, 'v.key') });

    const policyText = `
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
actions:
  run-once:
    script: ${scriptPath}
    sha256: ${scriptHash}
    secrets: [OTP_TOKEN]
    inject: fd
    allow_args: []
    approval: auto
    timeout_seconds: 10
profiles: {}
`;
    const policy = parseAndValidatePolicy(policyText, { forbidGit: false, enforceOwnership: false });
    const notices = [];
    const broker = new BrokerCore({
      policy,
      vault,
      unlockManager: unlockMgr,
      stagingRoot,
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      onNotice: (n) => notices.push(n),
    });

    const created = await broker.handleAdminRequest('POST', '/admin/drop/create', {
      kind: 'once',
      transport: 'localhost',
      consumer: { kind: 'action', action: 'run-once', args: [] },
    });
    assert.equal(created.status, 200);
    const parsed = parseDropUrl(created.json.url);
    const body1 = JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'one-time-otp-998877' }));
    const body2 = JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'one-time-otp-replay' }));

    const [r1, r2] = await Promise.all([
      rawHttp({
        port: broker.dropServer.port,
        method: 'POST',
        path: `/d/${parsed.dropId}/submit`,
        headers: { host: `127.0.0.1:${broker.dropServer.port}`, 'content-type': 'application/json' },
        body: body1,
      }),
      rawHttp({
        port: broker.dropServer.port,
        method: 'POST',
        path: `/d/${parsed.dropId}/submit`,
        headers: { host: `127.0.0.1:${broker.dropServer.port}`, 'content-type': 'application/json' },
        body: body2,
      }),
    ]);

    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.equal(statuses[0], 200);
    assert.ok(statuses[1] === 404 || statuses[1] === 409, `expected 404/409 for loser, got ${statuses[1]}`);
    const winner = r1.status === 200 ? r1 : r2;
    assert.equal(winner.json.status, 'executed');
    assert.equal(winner.json.exitCode, 0);
    assert.equal(vault.has('OTP_TOKEN'), false, 'one-time secret must never be persisted to vault');
    assert.equal(JSON.stringify(notices).includes('one-time-otp-998877'), false);

    await broker.dropServer.waitForIdle();
    assert.equal(broker.dropServer.isListening, false);
    await broker.shutdown();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('regressions: L7 Content-Length pre-check, L8 unlock I/O vs auth failure, M-2 failed POST preserves tunnel, L9 Auth2faServer CF parity', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t31-reg-'));
  try {
    const vaultPath = join(dir, 'vault.enc');
    const auditPath = join(dir, 'audit.jsonl');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('correct-unlock-pass-99');
    vault.lock();
    const audit = new AuditLogger(auditPath);

    let nowMs = 1_700_100_000_000;
    let serverRef = null;
    const dropStore = new DropStore({
      now: () => nowMs,
      failureBackoffMs: 0,
      onDropInactive: (drop) => serverRef?.handleDropInactive(drop),
    });

    let acquireCalls = 0;
    let releaseCalls = 0;
    const fakeTunnelManager = {
      async acquire() {
        acquireCalls += 1;
        return {
          baseUrl: 'https://fake.ts.net:8443',
          allowedHosts: ['fake.ts.net:8443', 'fake.ts.net'],
          handle: { transport: 'tailscale', generation: acquireCalls },
        };
      },
      async release() {
        releaseCalls += 1;
      },
      async verifyNotFunneled() {},
      async stopAll() {},
    };

    let ioFailMode = false;
    const realUnlockMgr = new UnlockManager({ vault, mode: 'sealed', keyfilePath: join(dir, 'unused.key') });
    const fakeUnlockMgr = {
      mode: 'sealed',
      touch() { realUnlockMgr.touch(); },
      async unlock(buf) {
        if (ioFailMode) {
          throw Object.assign(new Error('EACCES: permission denied'), { code: 'EACCES' });
        }
        return realUnlockMgr.unlock(buf);
      },
    };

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
  drop_default: tailscale
actions: {}
profiles: {}
`,
      { forbidGit: false, enforceOwnership: false },
    );

    const core = new BrokerCore({
      policy,
      vault,
      unlockManager: fakeUnlockMgr,
      audit,
      dropStore,
      tunnelManager: fakeTunnelManager,
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    serverRef = core.dropServer;

    // 1. L7 + M-2 + L8 via real DropServer & BrokerCore
    const dropRes = await core.handleAdminRequest('POST', '/admin/drop/create', {
      kind: 'unlock',
      transport: 'tailscale',
    });
    assert.equal(dropRes.status, 200);
    assert.equal(acquireCalls, 1);
    const parsed = parseDropUrl(dropRes.json.url);
    const port = core.dropServer.port;

    // : oversized Content-Length pre-check returns 413 cleanly without destroying connection mid-body
    const oversizedRes = await rawHttp({
      port,
      method: 'POST',
      path: `/d/${parsed.dropId}/submit`,
      headers: {
        host: `127.0.0.1:${port}`,
        'content-type': 'application/json',
        'content-length': '999999',
      },
    });
    assert.equal(oversizedRes.status, 413);
    assert.equal(releaseCalls, 0);

    const badClRes = await rawHttp({
      port,
      method: 'POST',
      path: `/d/${parsed.dropId}/submit`,
      headers: {
        host: `127.0.0.1:${port}`,
        'content-type': 'application/json',
        'content-length': 'not-a-number',
      },
    });
    assert.equal(badClRes.status, 400);

    // : Failed proof submission (403) MUST keep tunnel alive and drop active
    const badProofRes = await rawHttp({
      port,
      method: 'POST',
      path: `/d/${parsed.dropId}/submit`,
      headers: { host: `127.0.0.1:${port}`, 'content-type': 'application/json' },
      body: makeWrongHmacBody(),
    });
    assert.equal(badProofRes.status, 403);
    assert.equal(dropStore.activeCount, 1);
    assert.equal(releaseCalls, 0, 'failed proof POST must NOT tear down active drop tunnel (M-2)');
    assert.equal(core.dropServer.isListening, true);

    // : 3 consecutive storage I/O errors during unlock return 500 and MUST NOT burn the drop
    ioFailMode = true;
    for (let i = 0; i < 3; i++) {
      const ioBody = JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'correct-unlock-pass-99' }));
      const ioRes = await rawHttp({
        port,
        method: 'POST',
        path: `/d/${parsed.dropId}/submit`,
        headers: { host: `127.0.0.1:${port}`, 'content-type': 'application/json' },
        body: ioBody,
      });
      assert.equal(ioRes.status, 500);
      assert.equal(dropStore.activeCount, 1, 'I/O failure must not increment burn counter');
      assert.equal(releaseCalls, 0);
    }

    // Wrong passphrase still counts as auth failure (403) and keeps tunnel alive before 3rd strike
    ioFailMode = false;
    const wrongPassBody = JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'wrong-passphrase' }));
    const wrongPassRes = await rawHttp({
      port,
      method: 'POST',
      path: `/d/${parsed.dropId}/submit`,
      headers: { host: `127.0.0.1:${port}`, 'content-type': 'application/json' },
      body: wrongPassBody,
    });
    assert.equal(wrongPassRes.status, 403);
    assert.equal(dropStore.activeCount, 1);
    assert.equal(releaseCalls, 0, 'single wrong passphrase POST must keep unlock tunnel alive (M-2)');

    // Correct passphrase succeeds and ONLY then releases tunnel & stops DropServer
    const okBody = JSON.stringify(await encryptDropSubmission({ ...parsed, secret: 'correct-unlock-pass-99' }));
    const okRes = await rawHttp({
      port,
      method: 'POST',
      path: `/d/${parsed.dropId}/submit`,
      headers: { host: `127.0.0.1:${port}`, 'content-type': 'application/json' },
      body: okBody,
    });
    assert.equal(okRes.status, 200);
    assert.equal(vault.isUnlocked(), true);
    await core.dropServer.waitForIdle();
    assert.equal(releaseCalls, 1);
    assert.equal(core.dropServer.isListening, false);

    // : Auth2faServer rejects cf-ipcountry and cdn-loop headers (parity with DropServer)
    const twoFaStore = new TwoFactorStore(join(dir, '2fa.json'));
    const approvalEngine = new ApprovalEngine({ twoFactorStore: twoFaStore });
    const authServer = new Auth2faServer({ approvalEngine, twoFactorStore: twoFaStore, audit, host: '127.0.0.1', port: 0 });
    await authServer.start();
    try {
      for (const cfHeader of ['cf-ipcountry', 'cdn-loop']) {
        const cfRes = await rawHttp({
          port: authServer.port,
          method: 'GET',
          path: '/healthz',
          headers: {
            host: `127.0.0.1:${authServer.port}`,
            [cfHeader]: cfHeader === 'cdn-loop' ? 'cloudflare' : 'US',
          },
        });
        assert.equal(cfRes.status, 403, `Auth2faServer must reject ${cfHeader}`);
      }
    } finally {
      await authServer.stop();
    }

    await core.shutdown();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('regressions: bounded idle close, global unlock lockout and create limit, cancel race, burned handoff', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t31-r1-'));
  let broker1 = null;
  let broker2 = null;
  const openSockets = [];
  try {
    // : pruneExpired must preserve burned terminal handoff status
    let nowMs = 1_700_300_000_000;
    const storeBurn = new DropStore({ now: () => nowMs, maxFailures: 2, failureBackoffMs: 0, handoffTtlMs: 500 });
    const burnDrop = storeBurn.createDrop({
      kind: 'once',
      target: 'claude-login',
      transport: 'localhost',
      consumer: { kind: 'claude-login', target: 'auth:0.0' },
    });
    const burnInternal = storeBurn.getById(burnDrop.id);
    storeBurn.recordFailure(burnInternal);
    storeBurn.recordFailure(burnInternal); // burned!
    nowMs += 60_000;
    storeBurn.pruneExpired();
    const burnedClaim = await storeBurn.claimDaemonHandoff({
      id: burnDrop.id,
      claimToken: burnDrop.claimToken,
      waitMs: 0,
    });
    assert.equal(burnedClaim.status, 'burned', 'pruneExpired must not overwrite burned handoff to expired');
    storeBurn.shutdown();

    // : cancel during pending verifyNotFunneled aborts unlock & set without invoking onSubmit
    let funnelGateResolve = null;
    const cancelRaceStore = new DropStore({ onDropInactive: (d) => cancelRaceServer.handleDropInactive(d) });
    let submittedInRace = 0;
    const cancelRaceTunnel = {
      async acquire() {
        return {
          baseUrl: 'https://race.ts.net:8443',
          allowedHosts: ['race.ts.net:8443', 'race.ts.net'],
          handle: { transport: 'tailscale', generation: 1 },
        };
      },
      async release() {},
      verifyNotFunneled() {
        return new Promise((r) => {
          funnelGateResolve = r;
        });
      },
      async stopAll() {},
    };
    const cancelRaceServer = new DropServer({
      dropStore: cancelRaceStore,
      tunnelManager: cancelRaceTunnel,
      idleCloseGraceMs: 80,
      onSubmit: async () => {
        submittedInRace += 1;
        return { status: 200, json: { ok: true } };
      },
    });
    const raceDrop = cancelRaceStore.createDrop({
      kind: 'set',
      target: 'RACE_KEY',
      transport: 'tailscale',
      forbidCloudflared: true,
    });
    const raceOpen = await cancelRaceServer.openDropTransport(raceDrop, 'tailscale');
    const parsedRace = parseDropUrl(raceOpen.url);
    const raceSubmitPromise = rawHttp({
      port: cancelRaceServer.port,
      method: 'POST',
      path: `/d/${parsedRace.dropId}/submit`,
      headers: { host: `127.0.0.1:${cancelRaceServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(await encryptDropSubmission({ ...parsedRace, secret: 'should-not-commit' })),
    });
    while (!funnelGateResolve) await new Promise((r) => setTimeout(r, 10));
    cancelRaceStore.cancel(raceDrop.id);
    funnelGateResolve();
    const raceRes = await raceSubmitPromise;
    assert.equal(raceRes.status, 410);
    assert.equal(submittedInRace, 0, 'cancelled drop must never dispatch onSubmit after verifyNotFunneled');
    await cancelRaceServer.shutdown();

    // : dangling half-sent HTTP request must NOT wedge waitForIdle() or shutdown()
    const idleStore = new DropStore({ onDropInactive: (d) => idleServer.handleDropInactive(d) });
    const idleServer = new DropServer({
      dropStore: idleStore,
      idleCloseGraceMs: 100,
      onSubmit: async () => ({ status: 200, json: { ok: true } }),
    });
    const d1 = idleStore.createDrop({ kind: 'set', target: 'IDLE_1', transport: 'localhost' });
    await idleServer.openDropTransport(d1, 'localhost');
    const dangling1 = createConnection({ host: '127.0.0.1', port: idleServer.port });
    openSockets.push(dangling1);
    dangling1.on('error', () => {});
    await new Promise((r) => dangling1.once('connect', r));
    dangling1.write('POST /d/incomplete/submit HTTP/1.1\r\nHost: 127.0.0.1\r\n');

    idleStore.cancel(d1.id);
    const t0 = Date.now();
    await Promise.race([
      idleServer.waitForIdle(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('waitForIdle hung on half-open socket')), 1500)),
    ]);
    assert.ok(Date.now() - t0 < 1500);
    assert.equal(idleServer.isListening, false, 'idle close must complete promptly despite dangling HTTP socket');

    // Subsequent drop opens cleanly & shutdown also completes with a dangling half-open connection
    const d2 = idleStore.createDrop({ kind: 'set', target: 'IDLE_2', transport: 'localhost' });
    await idleServer.openDropTransport(d2, 'localhost');
    assert.equal(idleServer.isListening, true);
    const dangling2 = createConnection({ host: '127.0.0.1', port: idleServer.port });
    openSockets.push(dangling2);
    dangling2.on('error', () => {});
    await new Promise((r) => dangling2.once('connect', r));
    dangling2.write('GET /d/half HTTP/1.1\r\n');
    await Promise.race([
      idleServer.shutdown(),
      new Promise((_, rej) => setTimeout(() => rej(new Error('shutdown hung on half-open socket')), 1500)),
    ]);

    // : global unlock drop create rate limit (5 per window -> 6th 429)
    const vaultPath1 = join(dir, 'v1.enc');
    const vault1 = new LocalAesVault(vaultPath1, { kdf: FAST_KDF });
    await vault1.create('unlock-secret-1');
    vault1.lock();
    const policy1 = parseAndValidatePolicy(
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${vaultPath1}
  unlock: sealed
transport:
  drop_default: localhost
actions: {}
profiles: {}
`,
      { forbidGit: false, enforceOwnership: false },
    );
    broker1 = new BrokerCore({
      policy: policy1,
      vault: vault1,
      unlockManager: new UnlockManager({ vault: vault1, mode: 'sealed', keyfilePath: join(dir, 'unused1.key') }),
      audit: new AuditLogger(join(dir, 'audit1.jsonl')),
      stagingRoot: join(dir, 'staging1'),
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    for (let i = 0; i < 5; i++) {
      const cr = await broker1.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1',
        kind: 'unlock',
        transport: 'localhost',
      });
      assert.equal(cr.status, 200);
      await broker1.handleAgentRequest('POST', '/owner/drop/cancel', {
        ownerId: 'whatsapp:owner1',
        id: cr.json.id,
      });
    }
    const crBlocked = await broker1.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'unlock',
      transport: 'localhost',
    });
    assert.equal(crBlocked.status, 429, '6th unlock drop create in 15m window must be rate-limited');
    await broker1.shutdown();
    broker1 = null;

    // : 8 global wrong passphrase attempts across separate drops trigger global lockout + owner alert
    const vaultPath2 = join(dir, 'v2.enc');
    const vault2 = new LocalAesVault(vaultPath2, { kdf: FAST_KDF });
    await vault2.create('unlock-secret-2');
    vault2.lock();
    const audit2Path = join(dir, 'audit2.jsonl');
    const notices2 = [];
    const policy2 = parseAndValidatePolicy(
      `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${vaultPath2}
  unlock: sealed
transport:
  drop_default: localhost
actions: {}
profiles: {}
`,
      { forbidGit: false, enforceOwnership: false },
    );
    const fastStore = new DropStore({
      maxFailures: 5,
      failureBackoffMs: 0,
      onDropInactive: (d) => broker2?.dropServer?.handleDropInactive(d),
    });
    broker2 = new BrokerCore({
      policy: policy2,
      vault: vault2,
      unlockManager: new UnlockManager({ vault: vault2, mode: 'sealed', keyfilePath: join(dir, 'unused2.key') }),
      dropStore: fastStore,
      audit: new AuditLogger(audit2Path),
      stagingRoot: join(dir, 'staging2'),
      enforceRootOwnership: false,
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      onNotice: (n) => notices2.push(n),
    });

    // Open 3 drops cleanly (under 5 create limit); 4 wrong guesses on drop A + 4 wrong guesses on drop B = 8 global -> lockout cancels drop C!
    const uA = await broker2.handleAgentRequest('POST', '/owner/drop/create', { ownerId: 'whatsapp:owner1', kind: 'unlock', transport: 'localhost' });
    const uB = await broker2.handleAgentRequest('POST', '/owner/drop/create', { ownerId: 'whatsapp:owner1', kind: 'unlock', transport: 'localhost' });
    const uC = await broker2.handleAgentRequest('POST', '/owner/drop/create', { ownerId: 'whatsapp:owner1', kind: 'unlock', transport: 'localhost' });
    assert.equal(uA.status, 200);
    assert.equal(uB.status, 200);
    assert.equal(uC.status, 200);

    for (let uIdx = 0; uIdx < 2; uIdx++) {
      const p = parseDropUrl([uA, uB][uIdx].json.url);
      for (let g = 0; g < 4; g++) {
        const res = await rawHttp({
          port: broker2.dropServer.port,
          method: 'POST',
          path: `/d/${p.dropId}/submit`,
          headers: { host: `127.0.0.1:${broker2.dropServer.port}`, 'content-type': 'application/json' },
          body: JSON.stringify(await encryptDropSubmission({ ...p, secret: `guess-${g}` })),
        });
        const expectedStatus = uIdx === 1 && g === 3 ? 410 : 403;
        assert.equal(res.status, expectedStatus);
      }
    }

    assert.equal(fastStore.activeCount, 0, 'global unlock lockout must cancel active unlock drop C');
    assert.ok(notices2.some((n) => n.type === 'security-alert' && n.text.includes('locked')), 'owner security alert must be emitted');
    assert.match(readFileSync(audit2Path, 'utf8'), /"op":"drop-unlock-lockout"/);

    // Subsequent create is rejected 429 until /admin/unlock succeeds
    const afterLockoutCreate = await broker2.handleAgentRequest('POST', '/owner/drop/create', {
      ownerId: 'whatsapp:owner1',
      kind: 'unlock',
      transport: 'localhost',
    });
    assert.equal(afterLockoutCreate.status, 429);

    const adminUnlock = await broker2.handleAdminRequest('POST', '/admin/unlock', { passphrase: 'unlock-secret-2' });
    assert.equal(adminUnlock.status, 200);
    assert.equal(vault2.isUnlocked(), true);

    await broker2.shutdown();
    broker2 = null;
  } finally {
    for (const s of openSockets) {
      try { s.destroy(); } catch { /* ignore */ }
    }
    await broker1?.shutdown?.().catch(() => {});
    await broker2?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});

test('DropPage browser script WebCrypto DOM execution, 48 KiB payload cap alignment, exact exponential backoff timing, and drop-burned audit reserve', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t31-lows-'));
  let dropServer = null;
  try {
    let nowMs = 1_700_500_000_000;
    const vaultPath = join(dir, 'vault.enc');
    const auditPath = join(dir, 'audit.jsonl');
    const vault = new LocalAesVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('lows-pass-1');
    const audit = new AuditLogger(auditPath, {
      maxBytes: 180,
      maxArchives: 4,
      reserveArchivesForCritical: 2,
    });
    const dropStore = new DropStore({
      now: () => nowMs,
      maxFailures: 5,
      failureBackoffMs: 1000,
      onDropInactive: (d) => dropServer?.handleDropInactive(d),
    });
    dropServer = new DropServer({
      dropStore,
      audit,
      onSubmit: async (drop, { secretBuf, notes }) => {
        await vault.set(drop.target, secretBuf, notes ? { notes } : {});
        return { status: 200, json: { ok: true, status: 'stored', name: drop.target } };
      },
    });

    // 1. Real DropPage inline <script> executed in vm.Context with real WebCrypto SubtleCrypto -> submits to live DropServer!
    const domDrop = dropStore.createDrop({ kind: 'set', target: 'DOM_VM_SECRET', transport: 'localhost', ttlSeconds: 300 });
    const domOpen = await dropServer.openDropTransport(domDrop, 'localhost');
    const parsedDomUrl = new URL(domOpen.url);
    const getHtml = await fetch(`${parsedDomUrl.origin}${parsedDomUrl.pathname}`);
    assert.equal(getHtml.status, 200);
    const html = await getHtml.text();
    const scriptBody = /<script nonce="[^"]+">([\s\S]*?)<\/script>/.exec(html)[1];

    const mkEl = (initVal = '') => {
      const attrs = new Map();
      const listeners = new Map();
      return {
        value: initVal,
        textContent: '',
        disabled: false,
        classList: { add() {}, remove() {} },
        setAttribute(k, v) { attrs.set(k, v); },
        addEventListener(ev, fn) { listeners.set(ev, fn); },
        async trigger(ev, evObj) {
          const fn = listeners.get(ev);
          if (fn) return fn(evObj);
        },
      };
    };
    const elements = {
      title: mkEl(),
      subtitle: mkEl(),
      'secret-label': mkEl(),
      'secret-input': mkEl('dom-webcrypto-val-99'),
      'passphrase-input': mkEl(),
      'notes-wrap': mkEl(),
      'notes-input': mkEl('from vm dom'),
      'submit-btn': mkEl(),
      status: mkEl(),
      'drop-form': mkEl(),
      'login-top': mkEl(),
      'login-otp': mkEl(),
      'username-input': mkEl(),
      'url-input': mkEl(),
      'otp-input': mkEl(),
    };
    let replacedUrl = null;
    const vmLocation = {
      hash: parsedDomUrl.hash,
      pathname: parsedDomUrl.pathname,
    };
    const vmContext = vm.createContext({
      window: { crypto: globalThis.crypto },
      crypto: globalThis.crypto,
      TextEncoder,
      URLSearchParams,
      atob: (b64) => Buffer.from(b64, 'base64').toString('binary'),
      btoa: (bin) => Buffer.from(bin, 'binary').toString('base64'),
      location: vmLocation,
      history: {
        replaceState: (_s, _t, u) => {
          replacedUrl = u;
          vmLocation.hash = '';
        },
      },
      document: {
        getElementById: (id) => elements[id],
      },
      fetch: (path, init) => fetch(`${parsedDomUrl.origin}${path}`, init),
    });
    vm.runInContext(scriptBody, vmContext);
    assert.equal(replacedUrl, parsedDomUrl.pathname);
    assert.equal(vmLocation.hash, '');
    await elements['drop-form'].trigger('submit', { preventDefault() {} });
    assert.match(elements.status.textContent, /^Success: stored/);
    assert.equal(elements['secret-input'].value, '');
    assert.equal(elements['notes-input'].value, '');
    assert.equal(vault.getSecretBuffer('DOM_VM_SECRET').toString('utf8'), 'dom-webcrypto-val-99');
    assert.equal(vault.list().find((e) => e.name === 'DOM_VM_SECRET')?.notes, 'from vm dom');
    await dropServer.waitForIdle();

    // 2. 48 KiB ciphertext alignment: large secret producing ~47 KiB ciphertext fits inside MAX_DROP_BODY_BYTES (72 KiB).
    const bigDrop = dropStore.createDrop({ kind: 'set', target: 'BIG_32K_SECRET', transport: 'localhost', ttlSeconds: 300 });
    const bigOpen = await dropServer.openDropTransport(bigDrop, 'localhost');
    const parsedBig = parseDropUrl(bigOpen.url);
    const bigSecret = 'A'.repeat(32 * 1024);
    const bigPayload = await encryptDropSubmission({ ...parsedBig, secret: bigSecret });
    const bigRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedBig.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(bigPayload),
    });
    assert.equal(bigRes.status, 200);
    assert.equal(vault.getSecretBuffer('BIG_32K_SECRET').length, 32 * 1024);
    await dropServer.waitForIdle();

    // 3. Exact deterministic exponential backoff timing: 1000ms -> 2000ms -> 4000ms -> 8000ms -> burn on 5th!
    const backoffDrop = dropStore.createDrop({ kind: 'set', target: 'BACKOFF_EXACT', transport: 'localhost', ttlSeconds: 600 });
    const backoffOpen = await dropServer.openDropTransport(backoffDrop, 'localhost');
    const parsedBackoff = parseDropUrl(backoffOpen.url);
    const wrongContent = JSON.stringify(await encryptDropSubmission({ ...parsedBackoff, target: 'WRONG_TARGET', secret: 'x' }));
    const expectedDelays = [1000, 2000, 4000, 8000];
    for (let attempt = 1; attempt <= 4; attempt++) {
      const failRes = await rawHttp({
        port: dropServer.port,
        method: 'POST',
        path: `/d/${parsedBackoff.dropId}/submit`,
        headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
        body: wrongContent,
      });
      assert.equal(failRes.status, 403);
      const delayMs = expectedDelays[attempt - 1];
      nowMs += delayMs - 1;
      const tooEarly = await rawHttp({
        port: dropServer.port,
        method: 'POST',
        path: `/d/${parsedBackoff.dropId}/submit`,
        headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
        body: wrongContent,
      });
      assert.equal(tooEarly.status, 429);
      assert.equal(tooEarly.headers['retry-after'], '1');
      nowMs += 1;
    }
    const fifthBurn = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedBackoff.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: wrongContent,
    });
    assert.equal(fifthBurn.status, 410);
    await dropServer.waitForIdle();

    // 4. Burning multiple drops does NOT exhaust critical audit archive reserve.
    for (let b = 0; b < 6; b++) {
      const bd = dropStore.createDrop({ kind: 'set', target: `BURN_FLOOD_${b}`, transport: 'localhost', ttlSeconds: 300 });
      const bdOpen = await dropServer.openDropTransport(bd, 'localhost');
      const bdBody = JSON.stringify(await encryptDropSubmission({ ...parseDropUrl(bdOpen.url), target: 'WRONG_TARGET', secret: 'x' }));
      for (let g = 0; g < 5; g++) {
        nowMs += 20_000;
        await rawHttp({
          port: dropServer.port,
          method: 'POST',
          path: `/d/${bd.dropId}/submit`,
          headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
          body: bdBody,
        });
      }
    }
    assert.equal(audit.getArchiveStatus().archiveCount <= 2, true);

    // Who has only the path of the link (a log, the tunnel provider) can neither end the drop nor make its owner wait.
    for (const kind of ['set', 'unlock']) {
      const seen = dropStore.createDrop({ kind, target: kind === 'set' ? 'PATH_SEEN' : 'vault', transport: 'localhost', ttlSeconds: 600 });
      const seenOpen = await dropServer.openDropTransport(seen, 'localhost');
      const parsedSeen = parseDropUrl(seenOpen.url);
      const post = (body) => rawHttp({
        port: dropServer.port, method: 'POST', path: `/d/${parsedSeen.dropId}/submit`,
        headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' }, body,
      });
      for (let g = 0; g < 8; g++) {
        nowMs += 20_000;
        assert.equal((await post(makeWrongHmacBody())).status, 403);
        assert.equal((await post(makeWrongHmacBody())).status, 429);
      }
      const own = await post(JSON.stringify(await encryptDropSubmission({ ...parsedSeen, secret: kind === 'set' ? 'the owner is not slowed down' : 'any' })));
      if (kind === 'set') assert.equal(vault.getSecretBuffer('PATH_SEEN').toString('utf8'), 'the owner is not slowed down');
      assert.ok(![410, 429].includes(own.status), String(own.status));
      dropStore.cancel(seen.id);
      await dropServer.waitForIdle();
    }

    // Malformed submissions trigger 429 nextMalformedAt without blocking valid-HMAC submitter.
    const malDrop = dropStore.createDrop({ kind: 'set', target: 'MALFORMED_ISOLATION', transport: 'localhost', ttlSeconds: 300 });
    const malOpen = await dropServer.openDropTransport(malDrop, 'localhost');
    const parsedMal = parseDropUrl(malOpen.url);
    const bad1 = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedMal.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify({ v: 1 }),
    });
    assert.equal(bad1.status, 400);
    const bad2 = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedMal.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify({ v: 1 }),
    });
    assert.equal(bad2.status, 429);
    assert.match(bad2.json.error, /malformed/);

    // While malformed backoff is active (without advancing nowMs), a valid-HMAC encrypted submit succeeds!
    const validMalPayload = await encryptDropSubmission({ ...parsedMal, secret: 'valid-hmac-bypasses-malformed-backoff' });
    const validMalRes = await rawHttp({
      port: dropServer.port,
      method: 'POST',
      path: `/d/${parsedMal.dropId}/submit`,
      headers: { host: `127.0.0.1:${dropServer.port}`, 'content-type': 'application/json' },
      body: JSON.stringify(validMalPayload),
    });
    assert.equal(validMalRes.status, 200);
    assert.equal(vault.getSecretBuffer('MALFORMED_ISOLATION').toString('utf8'), 'valid-hmac-bypasses-malformed-backoff');
    await dropServer.waitForIdle();
  } finally {
    await dropServer?.shutdown?.().catch(() => {});
    rmSync(dir, { recursive: true, force: true });
  }
});
