import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createVerify, generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import { ApprovalEngine, TwoFactorStore, base32Decode, computeTotp } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { ensurePrivateDir } from '../src/broker/security/fs-safe.mjs';
import { createSyncAdapterFromPolicy, createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { ensureKdbxArgon2Wired, KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { GDriveKdbxSync, sanitizeGDriveError } from '../src/broker/storage/sync-gdrive.mjs';
import { initVaultWithUnattendedRecovery, UnlockManager } from '../src/broker/storage/unlock.mjs';
import { TunnelManager } from '../src/broker/web/tunnels.mjs';
import { fakeServeStatus } from './helpers/index.mjs';
import { zeroBuffer } from '../src/broker/storage/vault.mjs';
import { register as registerSecretsPlugin } from '../src/plugin/index.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };

function makeTempDir(prefix = 'secrets-t43-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

function md5Hex(buf) {
  return createHash('md5').update(buf).digest('hex');
}

function createMockDriveServer({
  fileId = 'driveFileId_0001',
  initialBytes,
  expectedRefreshToken = 'refresh-tok-secret-01',
  expectedClientSecret = 'client-sec-secret-01',
  serviceAccountPublicKey = null,
} = {}) {
  const revisions = [];
  let revSeq = 0;
  let trashed = false;
  let overrideSize = null;
  let overrideMd5 = null;
  let injectTransientCount = 0;
  let force401Once = false;
  let force401Always = false;
  let forceInvalidGrant = false;
  let customOauthError = null;
  let forceDriveInvalidJsonOnce = false;
  let force412Once = false;
  let force403RateLimitOnce = false;
  let redirectOnce = false;
  let concurrentRaceRevsQueue = [];
  let revisionsStatus = null;
  let revisionsStatusOnce = null;
  let failRevDownloadOnCall = 0;
  let revDownloadCallCount = 0;
  let omitEtag = false;
  let patchGatePromise = null;
  let metaDelayMs = 0;
  let patchCount = 0;
  let currentAccessToken = 'access-tok-0';
  let tokenIssueCount = 0;
  const lastAuthHeaders = [];
  const tokenPayloads = [];

  const pushRevision = (buf, forcedMd5 = null) => {
    revSeq += 1;
    const rev = {
      id: `rev_${revSeq}`,
      bytes: Buffer.from(buf),
      md5Checksum: forcedMd5 ?? md5Hex(buf),
      modifiedTime: new Date(1_700_600_000_000 + revSeq * 1000).toISOString(),
    };
    revisions.push(rev);
    return rev;
  };

  if (initialBytes) {
    pushRevision(initialBytes);
  }

  const readBody = (req) => new Promise((resolveReq, rejectReq) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolveReq(Buffer.concat(chunks)));
    req.on('error', rejectReq);
  });

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1');

      if (redirectOnce) {
        redirectOnce = false;
        res.writeHead(302, { location: 'http://127.0.0.1:9/leak' });
        res.end();
        return;
      }

      if (url.pathname === '/oauth/token' && req.method === 'POST') {
        const raw = (await readBody(req)).toString('utf8');
        const params = new URLSearchParams(raw);
        const grantType = params.get('grant_type');
        tokenPayloads.push(Object.fromEntries(params.entries()));

        if (customOauthError) {
          res.writeHead(customOauthError.status ?? 400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: customOauthError.error }));
          return;
        }
        if (forceInvalidGrant) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'Token has been revoked' }));
          return;
        }

        if (grantType === 'refresh_token') {
          if (
            params.get('refresh_token') !== expectedRefreshToken ||
            params.get('client_secret') !== expectedClientSecret
          ) {
            res.writeHead(401, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid_client' }));
            return;
          }
        } else if (grantType === 'urn:ietf:params:oauth:grant-type:jwt-bearer') {
          const assertion = params.get('assertion') ?? '';
          const parts = assertion.split('.');
          if (parts.length !== 3 || !serviceAccountPublicKey) {
            res.writeHead(400, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid_grant' }));
            return;
          }
          const verifier = createVerify('RSA-SHA256');
          verifier.update(`${parts[0]}.${parts[1]}`, 'utf8');
          verifier.end();
          if (!verifier.verify(serviceAccountPublicKey, Buffer.from(parts[2], 'base64url'))) {
            res.writeHead(401, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: 'invalid_grant' }));
            return;
          }
        } else {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'unsupported_grant_type' }));
          return;
        }

        tokenIssueCount += 1;
        currentAccessToken = `access-tok-${tokenIssueCount}`;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          access_token: currentAccessToken,
          token_type: 'Bearer',
          expires_in: 3600,
        }));
        return;
      }

      const authHeader = req.headers.authorization ?? '';
      lastAuthHeaders.push(authHeader);
      if (force401Once || force401Always || authHeader !== `Bearer ${currentAccessToken}`) {
        force401Once = false;
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { code: 401, message: 'Invalid Credentials' } }));
        return;
      }

      if (force403RateLimitOnce) {
        force403RateLimitOnce = false;
        res.writeHead(403, { 'content-type': 'application/json', 'retry-after': '0' });
        res.end(
          JSON.stringify({
            error: {
              code: 403,
              message: 'Rate Limit Exceeded',
              errors: [{ reason: 'userRateLimitExceeded', message: 'User Rate Limit Exceeded' }],
            },
          }),
        );
        return;
      }

      if (injectTransientCount > 0) {
        injectTransientCount -= 1;
        const code = injectTransientCount % 2 === 0 ? 429 : 503;
        res.writeHead(code, {
          'content-type': 'application/json',
          ...(code === 429 ? { 'retry-after': '0' } : {}),
        });
        res.end(JSON.stringify({ error: { code, message: 'Transient backend limit' } }));
        return;
      }

      const encId = encodeURIComponent(fileId);
      const revPrefix = `/drive/v3/files/${encId}/revisions`;

      if (url.pathname === revPrefix && req.method === 'GET') {
        if (revisionsStatusOnce) {
          const code = revisionsStatusOnce;
          revisionsStatusOnce = null;
          res.writeHead(code, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code, message: 'Temporary revisions failure' } }));
          return;
        }
        if (revisionsStatus) {
          res.writeHead(revisionsStatus, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: revisionsStatus, message: 'Revisions access denied' } }));
          return;
        }
        const pageSize = Math.min(2, Number(url.searchParams.get('pageSize') || 100));
        const offset = Number(url.searchParams.get('pageToken') || '0');
        const slice = revisions.slice(offset, offset + pageSize);
        const nextOffset = offset + slice.length;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          revisions: slice.map((r) => ({ id: r.id, md5Checksum: r.md5Checksum, modifiedTime: r.modifiedTime })),
          ...(nextOffset < revisions.length ? { nextPageToken: String(nextOffset) } : {}),
        }));
        return;
      }

      if (url.pathname.startsWith(`${revPrefix}/`) && req.method === 'GET') {
        revDownloadCallCount += 1;
        if (failRevDownloadOnCall > 0 && revDownloadCallCount === failRevDownloadOnCall) {
          failRevDownloadOnCall = 0;
          res.writeHead(503, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 503, message: 'Temporary revision download failure' } }));
          return;
        }
        const revId = decodeURIComponent(url.pathname.slice(revPrefix.length + 1));
        const rev = revisions.find((r) => r.id === revId);
        if (!rev) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 404, message: 'Revision not found' } }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end(rev.bytes);
        return;
      }

      if (url.pathname === `/drive/v3/files/${encId}` && req.method === 'GET') {
        if (forceDriveInvalidJsonOnce && url.searchParams.get('alt') !== 'media') {
          forceDriveInvalidJsonOnce = false;
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end('{broken-drive-json');
          return;
        }
        if (metaDelayMs > 0 && url.searchParams.get('alt') !== 'media') {
          await new Promise((r) => setTimeout(r, metaDelayMs));
        }
        const head = revisions[revisions.length - 1];
        if (!head) {
          res.writeHead(404, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 404, message: 'File not found' } }));
          return;
        }
        if (url.searchParams.get('alt') === 'media') {
          res.writeHead(200, { 'content-type': 'application/octet-stream' });
          res.end(head.bytes);
          return;
        }
        res.writeHead(200, {
          'content-type': 'application/json',
          ...(omitEtag ? {} : { etag: `"${head.id}"` }),
        });
        res.end(JSON.stringify({
          id: fileId,
          md5Checksum: overrideMd5 ?? head.md5Checksum,
          headRevisionId: head.id,
          modifiedTime: head.modifiedTime,
          size: String(overrideSize ?? head.bytes.length),
          trashed,
        }));
        return;
      }

      if (url.pathname === `/upload/drive/v3/files/${encId}` && req.method === 'PATCH') {
        if (patchGatePromise) {
          await patchGatePromise;
        }
        const head = revisions[revisions.length - 1];
        if (force412Once) {
          force412Once = false;
          res.writeHead(412, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 412, message: 'Precondition Failed' } }));
          return;
        }
        const uploaded = await readBody(req);
        if (concurrentRaceRevsQueue.length > 0) {
          for (const raceBytes of concurrentRaceRevsQueue) {
            pushRevision(raceBytes);
          }
          concurrentRaceRevsQueue = [];
        } else if (req.headers['if-match'] && head && req.headers['if-match'] !== `"${head.id}"`) {
          res.writeHead(412, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 412, message: 'ETag mismatch' } }));
          return;
        }
        patchCount += 1;
        const saved = pushRevision(uploaded);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          id: fileId,
          md5Checksum: saved.md5Checksum,
          headRevisionId: saved.id,
          modifiedTime: saved.modifiedTime,
        }));
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 404, message: 'Not found' } }));
    } catch (err) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { code: 500, message: err?.message || 'error' } }));
    }
  });

  return {
    server,
    async start() {
      await new Promise((r) => server.listen(0, '127.0.0.1', r));
      const { port } = server.address();
      return `http://127.0.0.1:${port}`;
    },
    async stop() {
      await new Promise((r) => {
        server.close(() => r());
        server.closeAllConnections?.();
      });
    },
    getHead: () => revisions[revisions.length - 1],
    getRevisions: () => revisions,
    getPatchCount: () => patchCount,
    pushRevision,
    getTokenIssueCount: () => tokenIssueCount,
    getTokenPayloads: () => tokenPayloads,
    setTrashed: (v) => { trashed = v; },
    setOverrideSize: (s) => { overrideSize = s; },
    setOverrideMd5: (m) => { overrideMd5 = m; },
    setInjectTransientCount: (n) => { injectTransientCount = n; },
    setForce401Once: (v) => { force401Once = v; },
    setForce401Always: (v) => { force401Always = v; },
    setForceInvalidGrant: (v) => { forceInvalidGrant = v; },
    setCustomOauthError: (v) => { customOauthError = v; },
    setForceDriveInvalidJsonOnce: (v) => { forceDriveInvalidJsonOnce = v; },
    setForce412Once: (v) => { force412Once = v; },
    setForce403RateLimitOnce: (v) => { force403RateLimitOnce = v; },
    setRedirectOnce: (v) => { redirectOnce = v; },
    setConcurrentRaceRevBytes: (b) => { concurrentRaceRevsQueue = b ? [b] : []; },
    setConcurrentRaceRevsQueue: (arr) => { concurrentRaceRevsQueue = Array.isArray(arr) ? arr : []; },
    setRevisionsStatus: (s) => { revisionsStatus = s; },
    setRevisionsStatusOnce: (s) => { revisionsStatusOnce = s; },
    setFailRevDownloadOnCall: (n) => {
      failRevDownloadOnCall = n;
      revDownloadCallCount = 0;
    },
    setOmitEtag: (v) => { omitEtag = v; },
    setPatchGatePromise: (p) => { patchGatePromise = p; },
    setMetaDelayMs: (ms) => { metaDelayMs = ms; },
  };
}

test('SSRF/endpoint/redirect/credential guards and sanitizeGDriveError', async () => {
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const vaultPath = join(dir, 'vault.kdbx');
    const credsPath = join(dir, 'gdrive-creds.json');
    const statePath = join(dir, 'gdrive-sync-state.json');

    const vault = new KdbxVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('guard-pw');

    writeFileSync(
      credsPath,
      JSON.stringify({
        type: 'authorized_user',
        client_id: 'cid-1',
        client_secret: 'super-client-secret-value',
        refresh_token: '1//refresh-secret-token',
      }),
      { mode: 0o600 },
    );

    // Reject non-Google hosts and HTTP in production mode (allowInsecureTestUrls = false)
    assert.throws(
      () => new GDriveKdbxSync({
        vault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath,
        apiBaseUrl: 'http://127.0.0.1:8080',
      }),
      /must use https:\/\/ with an official Google endpoint/,
    );
    assert.throws(
      () => new GDriveKdbxSync({
        vault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath,
        tokenUri: 'https://evil.example/oauth/token',
      }),
      /must use https:\/\/ with an official Google endpoint/,
    );
    assert.throws(
      () => new GDriveKdbxSync({
        vault,
        fileId: 'bad/id',
        credentialsPath: credsPath,
        statePath,
      }),
      /must match 8\.\.128/,
    );

    // Non-Google https token_uri inside creds file is rejected at token fetch too!
    writeFileSync(
      credsPath,
      JSON.stringify({
        type: 'authorized_user',
        client_id: 'cid-1',
        client_secret: 'sec-1',
        refresh_token: 'ref-1',
        token_uri: 'https://evil.example/steal',
      }),
      { mode: 0o600 },
    );
    const prodSync = new GDriveKdbxSync({
      vault,
      fileId: 'driveFileId_0001',
      credentialsPath: credsPath,
      statePath,
    });
    await assert.rejects(() => prodSync.sync(), /must use https:\/\/ with an official Google endpoint/);

    // 0644 credentials, symlink credentials, and git repo credentials are refused
    chmodSync(credsPath, 0o644);
    await assert.rejects(() => prodSync.sync(), /group-accessible/);
    chmodSync(credsPath, 0o600);

    const symCreds = join(dir, 'sym-creds.json');
    symlinkSync(credsPath, symCreds);
    const symSync = new GDriveKdbxSync({
      vault,
      fileId: 'driveFileId_0001',
      credentialsPath: symCreds,
      statePath,
      allowInsecureTestUrls: true,
      apiBaseUrl: 'http://127.0.0.1:1',
      tokenUri: 'http://127.0.0.1:1/oauth/token',
    });
    await assert.rejects(() => symSync.sync(), /symbolic link|ELOOP/i);

    const gitDir = join(dir, 'gitrepo');
    mkdirSync(gitDir);
    execFileSync('git', ['init', '-q'], { cwd: gitDir });
    assert.throws(
      () => new GDriveKdbxSync({
        vault,
        fileId: 'driveFileId_0001',
        credentialsPath: join(gitDir, 'creds.json'),
        statePath,
      }),
      /git repository/,
    );

    // Redirect (302) must fail closed without following location header
    const mock = createMockDriveServer({ initialBytes: readFileSync(vaultPath) });
    const baseUrl = await mock.start();
    try {
      writeFileSync(
        credsPath,
        JSON.stringify({
          type: 'authorized_user',
          client_id: 'cid-1',
          client_secret: 'client-sec-secret-01',
          refresh_token: 'refresh-tok-secret-01',
        }),
        { mode: 0o600 },
      );
      mock.setRedirectOnce(true);
      const redirSync = new GDriveKdbxSync({
        vault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath,
        allowInsecureTestUrls: true,
        apiBaseUrl: baseUrl,
        tokenUri: `${baseUrl}/oauth/token`,
        maxTransientRetries: 0,
      });
      await assert.rejects(() => redirSync.sync(), /redirect/i);
    } finally {
      await mock.stop();
    }

    // sanitizeGDriveError strips tokens, secrets, PEMs, fileId, and credentialsPath
    const sanitized = sanitizeGDriveError(
      new Error(`Failed at ${credsPath} for driveFileId_0001: Bearer ya29.abcSecretTok {"access_token":"t1","refresh_token":"r1"}`),
      { fileId: 'driveFileId_0001', credentialsPath: credsPath },
    );
    assert.equal(sanitized.includes(credsPath), false);
    assert.equal(sanitized.includes('driveFileId_0001'), false);
    assert.equal(sanitized.includes('ya29.abcSecretTok'), false);
    assert.equal(sanitized.includes('t1'), false);
    assert.equal(sanitized.includes('r1'), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Drive bootstrap, noop, pull-without-pingpong, push, CRDT merge/tombstones, 412 & revision race recovery', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const localVaultPath = join(dir, 'local.kdbx');
    const seedPath = join(dir, 'seed.kdbx');
    const credsPath = join(dir, 'gdrive.json');
    const statePath = join(dir, 'gdrive-state.json');

    const seed = new KdbxVault(seedPath, { kdf: FAST_KDF });
    await seed.create('sync-master-pw');
    await seed.set('BASE_KEY', 'base-v0');
    await seed.set('DEL_KEY', 'will-be-deleted');
    const seedBytes = readFileSync(seedPath);
    seed.lock();

    const mock = createMockDriveServer({ initialBytes: seedBytes });
    const baseUrl = await mock.start();
    try {
      writeFileSync(
        credsPath,
        JSON.stringify({
          type: 'authorized_user',
          client_id: 'cid-1',
          client_secret: 'client-sec-secret-01',
          refresh_token: 'refresh-tok-secret-01',
        }),
        { mode: 0o600 },
      );

      const vault = new KdbxVault(localVaultPath, { kdf: FAST_KDF });
      const alerts = [];
      const sync = new GDriveKdbxSync({
        vault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath,
        allowInsecureTestUrls: true,
        apiBaseUrl: baseUrl,
        tokenUri: `${baseUrl}/oauth/token`,
        baseBackoffMs: 5,
        onSecurityAlert: (a) => alerts.push(a),
      });

      // 1. Bootstrap from Drive quarantines to .bootstrap until first valid open() promotes it
      const boot = await sync.bootstrapFromRemote();
      assert.equal(boot.bootstrapped, true);
      assert.equal(boot.quarantined, true);
      assert.equal(vault.exists(), false);
      assert.equal(vault.hasBootstrapPending(), true);
      assert.equal(statSync(vault.bootstrapPath).mode & 0o777, 0o600);
      await vault.open('sync-master-pw');
      assert.equal(vault.exists(), true);
      assert.equal(vault.hasBootstrapPending(), false);
      assert.equal(statSync(localVaultPath).mode & 0o777, 0o600);
      assert.equal(vault.has('BASE_KEY'), true);

      // 2. Immediate sync is noop (cached token reused)
      const noopRes = await sync.sync();
      assert.equal(noopRes.action, 'noop');
      assert.equal(noopRes.pulled, false);
      assert.equal(noopRes.pushed, false);
      assert.equal(mock.getTokenIssueCount(), 1);

      // 3. Remote-only edit pulls cleanly WITHOUT upload ping-pong (tokens still cached across sync)
      const kdbxCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('sync-master-pw'));
      await kdbxCreds.ready;
      const remoteEditDb = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
      const remOnlyEntry = remoteEditDb.createEntry(remoteEditDb.getDefaultGroup());
      remOnlyEntry.fields.set('Title', 'REMOTE_ONLY');
      remOnlyEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('from-phone-1'));
      mock.pushRevision(Buffer.from(await remoteEditDb.save()));

      const revCountBeforePull = mock.getRevisions().length;
      const pullRes = await sync.sync();
      assert.equal(pullRes.action, 'pulled');
      assert.equal(pullRes.pulled, true);
      assert.equal(pullRes.pushed, false);
      assert.equal(mock.getRevisions().length, revCountBeforePull, 'clean pull must not upload back to Drive');
      const remVal = vault.getSecretBuffer('REMOTE_ONLY');
      assert.equal(remVal.toString('utf8'), 'from-phone-1');
      zeroBuffer(remVal);

      // 4. Local-only edit pushes cleanly + transient 429/503 + 401 refresh recovery + 403 rateLimitExceeded retry
      await vault.set('LOCAL_ONLY', 'from-broker-1');
      mock.setForce401Once(true);
      mock.setInjectTransientCount(2);
      const pushRes = await sync.sync();
      assert.equal(pushRes.action, 'pushed');
      assert.equal(pushRes.pushed, true);
      assert.equal(vault.hasLocalEdits(), false);
      assert.equal(mock.getTokenIssueCount(), 2);

      // HTTP 403 with userRateLimitExceeded reason retries cleanly
      await vault.set('RATE_LIMIT_403_TEST', 'v-rl');
      mock.setForce403RateLimitOnce(true);
      const rlRes = await sync.sync();
      assert.equal(rlRes.action, 'pushed');

      // stale replay rollback & resurrection attempt when local is CLEAN must merge & push, NEVER adopt blindly!
      const staleHeadSnapshot = mock.getHead().bytes;
      await vault.set('LOCAL_ONLY', 'from-broker-rotated');
      await vault.set('POST_REPLAY_ADDED', 'must-survive');
      const prepRes = await sync.sync();
      assert.equal(prepRes.action, 'pushed');
      assert.equal(vault.hasLocalEdits(), false);
      // Replay older snapshot (without POST_REPLAY_ADDED and with old LOCAL_ONLY) as remote head
      mock.pushRevision(staleHeadSnapshot);
      const replayRes = await sync.sync();
      assert.equal(replayRes.action, 'merged');
      assert.equal(replayRes.pushed, true);
      const afterReplaySecret = vault.getSecretBuffer('LOCAL_ONLY');
      assert.equal(afterReplaySecret.toString('utf8'), 'from-broker-rotated');
      zeroBuffer(afterReplaySecret);
      assert.equal(vault.has('POST_REPLAY_ADDED'), true);

      // 5. Concurrent bidirectional merge: local sets LOCAL_CONCURRENT & permanently deletes DEL_KEY;
      // stale remote (still containing DEL_KEY!) adds REMOTE_CONCURRENT; also force 412 once -> retries & merges!
      const preRemoteDb = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
      const remConcEntry = preRemoteDb.createEntry(preRemoteDb.getDefaultGroup());
      remConcEntry.fields.set('Title', 'REMOTE_CONCURRENT');
      remConcEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('remote-conc-pw'));
      mock.pushRevision(Buffer.from(await preRemoteDb.save()));

      await vault.set('LOCAL_CONCURRENT', 'local-conc-pw');
      assert.equal(await vault.delete('DEL_KEY'), true);

      mock.setForce412Once(true);
      const mergeRes = await sync.sync();
      assert.equal(mergeRes.action, 'merged');
      assert.equal(mergeRes.pulled, true);
      assert.equal(mergeRes.pushed, true);
      assert.equal(vault.has('LOCAL_CONCURRENT'), true);
      assert.equal(vault.has('REMOTE_CONCURRENT'), true);
      assert.equal(vault.has('DEL_KEY'), false, 'DeletedObjects tombstone must survive bidirectional Drive merge');

      // 6. Simultaneous mid-upload multi-writer race (2 concurrent revisions) caught by paginated /revisions check
      const raceDbA = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
      const raceEntryA = raceDbA.createEntry(raceDbA.getDefaultGroup());
      raceEntryA.fields.set('Title', 'RACE_MISSED_BY_GET_A');
      raceEntryA.fields.set('Password', kdbxweb.ProtectedValue.fromString('race-pw-42a'));
      const raceDbB = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
      const raceEntryB = raceDbB.createEntry(raceDbB.getDefaultGroup());
      raceEntryB.fields.set('Title', 'RACE_MISSED_BY_GET_B');
      raceEntryB.fields.set('Password', kdbxweb.ProtectedValue.fromString('race-pw-42b'));
      mock.setConcurrentRaceRevsQueue([
        Buffer.from(await raceDbA.save()),
        Buffer.from(await raceDbB.save()),
      ]);

      await vault.set('RACE_LOCAL_EDIT', 'local-race-pw');
      const raceRes = await sync.sync();
      assert.equal(raceRes.recoveredConflict, true);
      assert.equal(raceRes.pushed, true);
      assert.equal(vault.has('RACE_MISSED_BY_GET_A'), true);
      assert.equal(vault.has('RACE_MISSED_BY_GET_B'), true);
      assert.equal(vault.has('RACE_LOCAL_EDIT'), true);

      // Also verify stale replay AFTER permanent deletion does NOT resurrect deleted DEL_KEY when local is clean!
      mock.pushRevision(preRemoteDb ? seedBytes : staleHeadSnapshot);
      const replayDelRes = await sync.sync();
      assert.equal(replayDelRes.action, 'merged');
      assert.equal(replayDelRes.pushed, true);
      assert.equal(vault.has('DEL_KEY'), false);

      // Verify uploaded head on mock server contains BOTH concurrent entries and zero resurrected DEL_KEY
      const finalServerDb = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
      const finalTitles = Array.from(finalServerDb.getDefaultGroup().allEntries()).map((e) => e.fields.get('Title'));
      assert.equal(finalTitles.includes('RACE_MISSED_BY_GET_A'), true);
      assert.equal(finalTitles.includes('RACE_MISSED_BY_GET_B'), true);
      assert.equal(finalTitles.includes('RACE_LOCAL_EDIT'), true);
      assert.equal(finalTitles.includes('DEL_KEY'), false);

      // :
      // 1) Without ETag (real Drive behavior) and working /revisions, conflictCheckSkipped stays false.
      mock.setOmitEtag(true);
      await vault.set('NO_ETAG_WORKING_REV', 'v-ok');
      const noEtagOk = await sync.sync();
      assert.equal(noEtagOk.ok, true);
      assert.equal(noEtagOk.conflictCheckSkipped, false);
      mock.setOmitEtag(false);

      // 2) Even WITH ETag returned, /revisions 403 triggers conflictCheckSkipped + degraded status + alert!
      mock.setRevisionsStatus(403);
      await vault.set('DEGRADED_CHECK_KEY', 'val-deg');
      const degRes = await sync.sync();
      assert.equal(degRes.ok, true);
      assert.equal(degRes.conflictCheckSkipped, true);
      assert.equal(degRes.conflictCheckReason, 'revisions_http_403');
      assert.equal(sync.status().conflictDetectionDegraded, true);
      assert.equal(alerts.some((a) => a.type === 'gdrive-conflict-check-degraded'), true);
      mock.setRevisionsStatus(null);
      await vault.set('RECOVERED_CHECK_KEY', 'val-ok');
      const normRes = await sync.sync();
      assert.equal(normRes.conflictCheckSkipped, false);
      assert.equal(sync.status().conflictDetectionDegraded, false);

      // 7. status() hides fileId/paths/tokens, and invalid_grant emits owner security alert
      const st = sync.status();
      assert.equal(st.kind, 'gdrive');
      assert.equal(st.lastError, null);
      assert.equal(JSON.stringify(st).includes('driveFileId_0001'), false);
      assert.equal(JSON.stringify(st).includes(credsPath), false);

      mock.setForce401Once(true);
      mock.setForceInvalidGrant(true);
      await vault.set('NEED_AUTH', 'x');
      await assert.rejects(() => sync.sync(), (err) => err.authExpired === true);
      assert.equal(alerts.some((a) => a.type === 'gdrive-auth-expired'), true);
      assert.equal(sync.status().lastError?.includes('invalid_grant'), true);
      assert.equal(JSON.stringify(alerts).includes('refresh-tok-secret-01'), false);
      mock.setForceInvalidGrant(false);
    } finally {
      await mock.stop();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('service_account RS256 JWT auth and fail-closed corruption/trashed/UUID/oversized guards', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    const publicPem = publicKey.export({ type: 'spki', format: 'pem' });

    const vaultPath = join(dir, 'sa.kdbx');
    const credsPath = join(dir, 'sa-creds.json');
    const statePath = join(dir, 'sa-state.json');

    const vault = new KdbxVault(vaultPath, { kdf: FAST_KDF });
    await vault.create('sa-pw-1');
    await vault.set('SA_KEY', 'v1');

    const mock = createMockDriveServer({
      initialBytes: readFileSync(vaultPath),
      serviceAccountPublicKey: publicPem,
    });
    const baseUrl = await mock.start();
    try {
      writeFileSync(
        credsPath,
        JSON.stringify({
          type: 'service_account',
          client_email: 'secrets-bot@example.iam.gserviceaccount.com',
          private_key: privatePem,
        }),
        { mode: 0o600 },
      );

      const sync = new GDriveKdbxSync({
        vault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath,
        allowInsecureTestUrls: true,
        apiBaseUrl: baseUrl,
        tokenUri: `${baseUrl}/oauth/token`,
        maxVaultBytes: 64 * 1024,
        baseBackoffMs: 5,
      });

      const firstRes = await sync.sync();
      assert.equal(firstRes.ok, true);
      assert.equal(mock.getTokenPayloads().length, 1);

      // Fail-closed remote anomalies must preserve intact local vault
      const checkSafeLocal = () => {
        const b = vault.getSecretBuffer('SA_KEY');
        assert.equal(b.toString('utf8'), 'v1');
        zeroBuffer(b);
      };

      // trashed remote file
      mock.setTrashed(true);
      await assert.rejects(() => sync.sync(), /trashed/);
      checkSafeLocal();
      mock.setTrashed(false);

      // oversized remote metadata
      mock.setOverrideSize(5 * 1024 * 1024);
      await assert.rejects(() => sync.sync(), /exceeds safe limit/);
      checkSafeLocal();
      mock.setOverrideSize(null);

      // MD5 checksum mismatch
      const kdbxCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('sa-pw-1'));
      await kdbxCreds.ready;
      const changedDb = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
      changedDb.createEntry(changedDb.getDefaultGroup()).fields.set('Title', 'MISMATCH');
      mock.pushRevision(Buffer.from(await changedDb.save()), '00000000000000000000000000000000');
      await assert.rejects(() => sync.sync(), /MD5 mismatch/);
      checkSafeLocal();

      // Corrupt non-KDBX bytes
      mock.pushRevision(Buffer.from('<html>Bad Gateway</html>'));
      await assert.rejects(() => sync.sync(), /invalid KDBX header magic/);
      checkSafeLocal();

      // Wrong password on remote vault
      const wrongPath = join(dir, 'wrong-pw.kdbx');
      const vWrong = new KdbxVault(wrongPath, { kdf: FAST_KDF });
      await vWrong.create('different-password');
      mock.pushRevision(readFileSync(wrongPath));
      await assert.rejects(() => sync.sync(), (err) => err.invalidPassphrase === true);
      checkSafeLocal();

      // Foreign root UUID even with same password
      const foreignPath = join(dir, 'foreign-uuid.kdbx');
      const vForeign = new KdbxVault(foreignPath, { kdf: FAST_KDF });
      await vForeign.create('sa-pw-1');
      mock.pushRevision(readFileSync(foreignPath));
      await assert.rejects(() => sync.sync(), /UUID does not match/i);
      checkSafeLocal();
    } finally {
      await mock.stop();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('E2E Broker, Admin CLI sync, Plugin /secret sync, auto_sync_on_write, and reload-policy guard', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const stateDir = join(dir, 'state');
    const stagingDir = join(dir, 'staging');
    const wsDir = join(dir, 'workspace');
    ensurePrivateDir(stateDir, 0o700);
    ensurePrivateDir(stagingDir, 0o700);
    ensurePrivateDir(wsDir, 0o700);

    const kdbxPath = join(stateDir, 'vault.kdbx');
    const credsPath = join(stateDir, 'gdrive.json');
    const policyPath = join(dir, 'policy.yaml');

    // Seed remote vault with one entry so bootstrapFromRemote / broker start opens it cleanly
    const seedPath = join(dir, 'seed.kdbx');
    const seed = new KdbxVault(seedPath, { kdf: FAST_KDF });
    await seed.create('e2e-vault-pw');
    await seed.set('INIT_KEY', 'init-1');
    const seedBytes = readFileSync(seedPath);
    seed.lock();

    const mock = createMockDriveServer({ initialBytes: seedBytes });
    const baseUrl = await mock.start();
    try {
      writeFileSync(
        credsPath,
        JSON.stringify({
          type: 'authorized_user',
          client_id: 'cid-1',
          client_secret: 'client-sec-secret-01',
          refresh_token: 'refresh-tok-secret-01',
        }),
        { mode: 0o600 },
      );

      const writePolicyYaml = ({ fileId = 'driveFileId_0001', autoSync = true, syncKind = 'gdrive' } = {}) => `
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${kdbxPath}
  unlock: sealed
  sync:
    kind: ${syncKind}
${syncKind === 'gdrive' ? `    file_id: ${fileId}\n    credentials_path: ${credsPath}\n    auto_sync_on_write: ${autoSync}` : ''}
transport:
  drop_default: localhost
  daemon_systemd_unit: angelia-test.service
actions: {}
profiles: {}
`;
      writeFileSync(policyPath, writePolicyYaml(), { mode: 0o600 });
      const policy = parseAndValidatePolicy(readFileSync(policyPath, 'utf8'));

      const vault = createVaultFromPolicy(policy, { workspaceDirs: [wsDir], kdf: FAST_KDF });
      const unlockManager = new UnlockManager({
        vault,
        mode: 'sealed',
        allowCreate: false,
        workspaceDirs: [wsDir],
      });
      const notices = [];
      let broker = null;
      const syncAdapter = createSyncAdapterFromPolicy(
        policy,
        {
          vault,
          stateDir,
          workspaceDirs: [wsDir],
          onSecurityAlert: (a) => broker?.emitNotice(a),
          syncOpts: { apiBaseUrl: 'http://127.0.0.1:9/must-ignore' },
        },
        {
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
          baseBackoffMs: 5,
          maxTransientRetries: 0,
        },
      );
      await syncAdapter.bootstrapFromRemote();
      assert.equal(vault.exists(), false);
      assert.equal(vault.hasBootstrapPending(), true);

      let nowMs = 1_700_700_000_000;
      const audit = new AuditLogger(join(stateDir, 'audit.jsonl'), { now: () => nowMs });
      let daemonPid = process.pid;
      const daemonUid = typeof process.getuid === 'function' ? process.getuid() : 1000;

      broker = new BrokerCore({
        platform: 'linux',
        policy,
        policyPath,
        policyLoadOpts: { enforceOwnership: false, workspaceDirs: [wsDir] },
        vault,
        unlockManager,
        syncAdapter,
        audit,
        stagingRoot: stagingDir,
        workspaceDirs: [wsDir],
        enforceRootOwnership: false,
        enforceRootSocketParent: false,
        checkMainPid: async () => ({ ok: true, pid: daemonPid }),
        expectedDaemonUid: daemonUid,
        getPeerCred: async () => ({ pid: process.pid, uid: daemonUid, identity: `test:${process.pid}` }),
        processIdentity: async (pid) => `test:${pid}`,
        onNotice: (n) => notices.push(n),
        now: () => nowMs,
      });

      const agentSock = join(dir, 'agent.sock');
      const adminSock = join(dir, 'admin.sock');
      const servers = await broker.startSocketServers({ agentSocket: agentSock, adminSocket: adminSock });

      try {
        // Locked vault refuses /admin/sync and /owner/sync with 423
        const lockedSync = await broker.handleAdminRequest('POST', '/admin/sync', {});
        assert.equal(lockedSync.status, 423);

        // Unlock vault promotes quarantined .bootstrap atomically to vault.path
        assert.equal((await broker.handleAdminRequest('POST', '/admin/unlock', { passphrase: 'e2e-vault-pw' })).status, 200);
        assert.equal(vault.exists(), true);
        assert.equal(vault.hasBootstrapPending(), false);

        // Admin set returns IMMEDIATELY without waiting for detached auto_sync_on_write
        let releaseGate;
        mock.setPatchGatePromise(new Promise((r) => { releaseGate = r; }));
        const revBeforeAuto = mock.getRevisions().length;
        const setRes = await broker.handleAdminRequest('POST', '/admin/set', { name: 'AUTO_SECRET', value: 'auto-val-1' });
        assert.equal(setRes.status, 200);
        assert.equal(mock.getRevisions().length, revBeforeAuto, 'auto_sync_on_write must not block /admin/set response');
        releaseGate();
        mock.setPatchGatePromise(null);
        await broker.waitForAutoSync();
        assert.equal(mock.getRevisions().length, revBeforeAuto + 1);

        // auto_sync_on_write failure (503) STILL preserves committed local write + emits owner notice (sans credentialsPath)
        mock.setInjectTransientCount(1);
        const setOffline = await broker.handleAdminRequest('POST', '/admin/set', { name: 'OFFLINE_SECRET', value: 'offline-v1' });
        assert.equal(setOffline.status, 200);
        await broker.waitForAutoSync();
        assert.equal(vault.has('OFFLINE_SECRET'), true);
        assert.equal(notices.some((n) => n.type === 'sync-error'), true);
        assert.equal(JSON.stringify(notices).includes(credsPath), false);

        // Admin CLI `sync` over real admin.sock recovers & pushes OFFLINE_SECRET cleanly
        const cliOut = [];
        const code = await runAdminCli(['--socket', adminSock, 'sync'], {
          stdout: (s) => cliOut.push(s),
          stderr: () => {},
        });
        assert.equal(code, 0);
        assert.match(cliOut.join(''), /Sync ok \(action=(pushed|merged), pulled=(true|false), pushed=true/);
        assert.equal(cliOut.join('').includes('driveFileId_0001'), false);

        // Check /admin/status and /status expose sanitized sync metadata without fileId/tokens
        const adminSt = await broker.handleAdminRequest('GET', '/admin/status', {});
        assert.equal(adminSt.json.sync.kind, 'gdrive');
        assert.equal(JSON.stringify(adminSt.json).includes('driveFileId_0001'), false);
        const agentSt = await broker.handleAgentRequest('GET', '/status', {});
        assert.equal(agentSt.json.sync.kind, 'gdrive');

        // Register thin plugin talking over real agent.sock to test /secret sync
        let secretCmd = null;
        const pluginReplies = [];
        registerSecretsPlugin({
          features: ['private-paths', 'cli-call'],
          cfg: { turn_origin: { owners: ['whatsapp:owner1'] }, defaults: { handoff: 'whatsapp:owner1' } },
          config: { mode: 'broker', agent_socket: agentSock, approval_chat: 'whatsapp:owner1' },
          registerChatCommand(cmd) {
            if (cmd.name === 'secret') secretCmd = cmd;
          },
          registerApiRoute() {},
          log() {},
        });

        // Unauthorized peer PID rejected on /owner/sync (403)
        daemonPid = process.pid + 12345;
        const badPeer = await broker.handleAgentRequest(
          'POST',
          '/owner/sync',
          { ownerId: 'whatsapp:owner1' },
          { getPeerCred: async () => ({ pid: process.pid, uid: daemonUid, identity: `test:${process.pid}` }) },
        );
        assert.equal(badPeer.status, 403);
        daemonPid = process.pid;

        // Non-owner DM rejected cleanly by owner gate before hitting broker
        await secretCmd.run({
          key: 'whatsapp:attacker',
          args: 'sync',
          inbound: { platform: 'whatsapp', chat: 'attacker', sender: 'attacker', isGroup: false },
          reply: async (t) => pluginReplies.push(t),
        });
        assert.match(pluginReplies.pop(), /Permission denied/);

        // Remote puts a new entry on Drive -> owner DM /secret sync returns immediately (202) and notifies on completion!
        const kdbxCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('e2e-vault-pw'));
        await kdbxCreds.ready;
        const rDb = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), kdbxCreds);
        const rEntry = rDb.createEntry(rDb.getDefaultGroup());
        rEntry.fields.set('Title', 'FROM_DRIVE_E2E');
        rEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('drive-pw-9'));
        mock.pushRevision(Buffer.from(await rDb.save()));

        let releaseOwnerSyncGate;
        mock.setPatchGatePromise(new Promise((r) => { releaseOwnerSyncGate = r; }));
        await secretCmd.run({
          key: 'whatsapp:owner1',
          args: 'sync',
          inbound: { platform: 'whatsapp', chat: 'owner1', sender: 'owner1', isGroup: false },
          reply: async (t) => pluginReplies.push(t),
        });
        assert.match(pluginReplies.pop(), /Vault sync started; result will follow via notice/);
        releaseOwnerSyncGate();
        mock.setPatchGatePromise(null);
        await broker.waitForSyncs();
        assert.equal(vault.has('FROM_DRIVE_E2E'), true);
        const ownerSyncNotice = notices.filter((n) => n.type === 'owner-sync').pop();
        assert.ok(ownerSyncNotice);
        assert.match(ownerSyncNotice.text, /Vault sync ok \(action=pulled, pulled=true, pushed=false/);

        // /owner/sync rate limits after 6 calls in 5m window (and alreadyInFlight returns 202)
        for (let i = 0; i < 5; i++) {
          const r = await broker.handleAgentRequest(
            'POST',
            '/owner/sync',
            { ownerId: 'whatsapp:owner1' },
            { getPeerCred: async () => ({ pid: process.pid, uid: daemonUid, identity: `test:${process.pid}` }) },
          );
          assert.equal(r.status, 202);
        }
        const rateBlocked = await broker.handleAgentRequest(
          'POST',
          '/owner/sync',
          { ownerId: 'whatsapp:owner1' },
          { getPeerCred: async () => ({ pid: process.pid, uid: daemonUid, identity: `test:${process.pid}` }) },
        );
        assert.equal(rateBlocked.status, 429);
        await broker.waitForSyncs();

        // reload-policy refuses live change to vault.sync.file_id, kdbx_cipher, and unlock, allows toggling auto_sync_on_write
        writeFileSync(policyPath, writePolicyYaml({ fileId: 'differentDriveFile99' }), { mode: 0o600 });
        const rejectReload = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
        assert.equal(rejectReload.status, 400);
        assert.match(rejectReload.json.error, /broker restart is required/);

        writeFileSync(
          policyPath,
          writePolicyYaml({ fileId: 'driveFileId_0001' }).replace('unlock: sealed', 'unlock: unattended\n  keyfile: ' + join(stateDir, 'v.key')),
          { mode: 0o600 },
        );
        const rejectUnlockReload = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
        assert.equal(rejectUnlockReload.status, 400);
        assert.match(rejectUnlockReload.json.error, /broker restart is required/);

        writeFileSync(
          policyPath,
          writePolicyYaml({ fileId: 'driveFileId_0001' }).replace('kind: gdrive', 'kind: gdrive\n    scope: drive'),
          { mode: 0o600 },
        );
        const rejectScopeReload = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
        assert.equal(rejectScopeReload.status, 400);

        writeFileSync(policyPath, writePolicyYaml({ fileId: 'driveFileId_0001', autoSync: false }), { mode: 0o600 });
        const okReload = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
        assert.equal(okReload.status, 200);
        assert.equal(broker.policy.vault.sync.auto_sync_on_write, false);
      } finally {
        await servers.close();
        await broker.shutdown();
      }

      // Unconfigured sync adapter (sync.kind: none) returns 400 cleanly
      const noSyncPolicy = parseAndValidatePolicy(writePolicyYaml({ syncKind: 'none' }));
      assert.equal(createSyncAdapterFromPolicy(noSyncPolicy), null);
      const localNoSync = new BrokerCore({
        platform: 'linux',
        policy: noSyncPolicy,
        vault: createVaultFromPolicy(noSyncPolicy, { workspaceDirs: [wsDir], kdf: FAST_KDF }),
        unlockManager: new UnlockManager({ vault, mode: 'sealed', workspaceDirs: [wsDir] }),
        stagingRoot: stagingDir,
        workspaceDirs: [wsDir],
        enforceRootOwnership: false,
        allowInsecureDaemonRoutes: true,
        requireChatAuth: false,
      });
      try {
        assert.equal((await localNoSync.handleAdminRequest('POST', '/admin/sync', {})).status, 400);
        assert.equal((await localNoSync.handleAgentRequest('POST', '/owner/sync', { ownerId: 'whatsapp:owner1' })).status, 400);
      } finally {
        await localNoSync.shutdown();
      }
    } finally {
      await mock.stop();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('security regressions: quarantined bootstrap, rebootstrap, allowCreate=false, rootUUID push guard, deadline, 0755 creds dir, AES DoS, and scope', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const stateDir = join(dir, 'state');
    const stagingDir = join(dir, 'staging');
    const credsDir = join(dir, 'creds');
    ensurePrivateDir(stateDir, 0o700);
    ensurePrivateDir(stagingDir, 0o700);
    ensurePrivateDir(credsDir, 0o700);

    const kdbxPath = join(stateDir, 'vault.kdbx');
    const credsPath = join(credsDir, 'gdrive.json');
    const badPath = join(dir, 'wrong-bootstrap.kdbx');
    const realPath = join(dir, 'real-remote.kdbx');

    const vBad = new KdbxVault(badPath, { kdf: FAST_KDF });
    await vBad.create('attacker-pw');
    const badBytes = readFileSync(badPath);
    vBad.lock();

    const vReal = new KdbxVault(realPath, { kdf: FAST_KDF });
    await vReal.create('owner-real-pw');
    await vReal.set('REAL_KEY', 'real-val');
    const realBytes = readFileSync(realPath);
    vReal.lock();

    const mock = createMockDriveServer({ initialBytes: badBytes });
    const baseUrl = await mock.start();
    try {
      writeFileSync(
        credsPath,
        JSON.stringify({
          type: 'authorized_user',
          client_id: 'cid-1',
          client_secret: 'client-sec-secret-01',
          refresh_token: 'refresh-tok-secret-01',
        }),
        { mode: 0o600 },
      );

      const policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: kdbx
  path: ${kdbxPath}
  unlock: sealed
  sync:
    kind: gdrive
    file_id: driveFileId_0001
    credentials_path: ${credsPath}
    scope: drive
    auto_sync_on_write: false
transport:
  drop_default: localhost
`);
      const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
      const unlockManager = new UnlockManager({
        vault,
        mode: 'sealed',
        allowCreate: false,
      });

      // allowCreate=false refuses creating fresh empty vault when local file is absent
      await assert.rejects(() => unlockManager.unlock('owner-real-pw'), (err) => err.status === 409);
      assert.equal(vault.exists(), false);

      const syncAdapter = createSyncAdapterFromPolicy(
        policy,
        { vault, stateDir },
        {
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
          baseBackoffMs: 5,
          maxTransientRetries: 0,
          totalSyncDeadlineMs: 1200,
        },
      );

      // stale .editstate.json is removed by quarantined bootstrap
      writeFileSync(`${kdbxPath}.editstate.json`, '{"version":1,"dirty":true}', { mode: 0o600 });
      const bootRes = await syncAdapter.bootstrapFromRemote();
      assert.equal(bootRes.quarantined, true);
      assert.equal(existsSync(`${kdbxPath}.editstate.json`), false);
      assert.equal(vault.exists(), false);
      assert.equal(vault.hasBootstrapPending(), true);

      let nowMs = 1_700_800_000_000;
      const notices = [];
      const broker = new BrokerCore({
        platform: 'linux',
        policy,
        vault,
        unlockManager,
        syncAdapter,
        stagingRoot: stagingDir,
        enforceRootOwnership: false,
        allowInsecureDaemonRoutes: true,
        requireChatAuth: false,
        maxUnlockFailures: 3,
        onNotice: (n) => notices.push(n),
        now: () => nowMs,
      });

      try {
        // Wrong-key unverified .bootstrap does NOT count toward unlock lockout (allows 4 > maxUnlockFailures=3 attempts)
        for (let i = 0; i < 4; i++) {
          const dropRes = await broker.handleAdminRequest('POST', '/admin/drop/create', {
            kind: 'unlock',
            transport: 'localhost',
          });
          assert.equal(dropRes.status, 200);
          const u = new URL(dropRes.json.url);
          const hp = new URLSearchParams(u.hash.slice(1));
          const dropId = u.pathname.replace(/^\/d\//, '');
          const payload = await encryptDropSubmission({
            dropId,
            serverPubB64u: hp.get('k'),
            submitTokenB64u: hp.get('t'),
            kind: hp.get('m'),
            target: hp.get('l'),
            secret: 'owner-real-pw',
          });
          const subRes = await fetch(`http://127.0.0.1:${broker.dropServer.port}/d/${dropId}/submit`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(payload),
          });
          assert.equal(subRes.status, 403);
          const subJson = await subRes.json();
          assert.equal(subJson.unverifiedBootstrap, true);
          assert.equal(notices.some((n) => n.type === 'security-alert'), false);
        }

        // Restore real KDBX on Drive and invoke /admin/rebootstrap + CLI `rebootstrap`
        mock.pushRevision(realBytes);
        const rebootRes = await broker.handleAdminRequest('POST', '/admin/rebootstrap', {});
        assert.equal(rebootRes.status, 200);
        assert.equal(rebootRes.json.quarantined, true);

        const cliOut = [];
        const rebootCli = await runAdminCli(['rebootstrap'], {
          requestFn: (method, path, body) => broker.handleAdminRequest(method, path, body),
          stdout: (s) => cliOut.push(s),
          stderr: () => {},
        });
        assert.equal(rebootCli, 0);
        assert.match(cliOut.join(''), /Rebootstrap ok/);

        // Valid unlock promotes .bootstrap -> live vault.path atomically!
        const okUnlock = await broker.handleAdminRequest('POST', '/admin/unlock', { passphrase: 'owner-real-pw' });
        assert.equal(okUnlock.status, 200);
        assert.equal(vault.exists(), true);
        assert.equal(vault.hasBootstrapPending(), false);
        assert.equal(vault.has('REAL_KEY'), true);
        assert.equal((await broker.handleAdminRequest('POST', '/admin/rebootstrap', {})).status, 409);

        // First sync records vaultRootUuid
        assert.equal((await syncAdapter.sync()).action, 'noop');

        // Replacing local vault with a foreign-UUID KDBX refuses push BEFORE any PATCH reaches mock Drive!
        vault.lock();
        const foreignPath = join(dir, 'swap-foreign.kdbx');
        const vForeign = new KdbxVault(foreignPath, { kdf: FAST_KDF });
        await vForeign.create('owner-real-pw');
        vForeign.lock();
        writeFileSync(kdbxPath, readFileSync(foreignPath), { mode: 0o600 });
        await vault.open('owner-real-pw');
        const patchesBeforeSwap = mock.getPatchCount();
        await assert.rejects(
          () => syncAdapter.sync(),
          (err) => err.status === 409 && /UUID does not match/.test(err.message),
        );
        assert.equal(mock.getPatchCount(), patchesBeforeSwap, 'UUID mismatch must abort BEFORE uploading PATCH');
        // Restore real vault cleanly for subsequent checks
        vault.lock();
        writeFileSync(kdbxPath, realBytes, { mode: 0o600 });
        await vault.open('owner-real-pw');

        // 0755 credentials parent dir refused AND path scrubbed from thrown/stored error
        chmodSync(credsDir, 0o755);
        const failCredsAdapter = new GDriveKdbxSync({
          vault,
          fileId: 'driveFileId_0001',
          credentialsPath: credsPath,
          statePath: join(stateDir, 'state-perm.json'),
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
        });
        await assert.rejects(
          () => failCredsAdapter.sync(),
          (err) => {
            assert.match(err.message, /too open/);
            assert.equal(err.message.includes(credsDir), false);
            assert.equal(err.message.includes(credsPath), false);
            return true;
          },
        );
        chmodSync(credsDir, 0o700);

        // crafted KDBX 4 AES-KDF R=2^45 remote uploaded to Drive fails pre-KDF on sync() and bootstrapFromRemote()
        const hAes = kdbxweb.KdbxHeader.create();
        hAes.createKdfParameters(kdbxweb.Consts.KdfId.Aes);
        hAes.kdfParameters.set('R', kdbxweb.VarDictionary.ValueType.UInt64, new kdbxweb.Int64(0, 1 << 13));
        hAes.generateSalts();
        const stmAes = new kdbxweb.BinaryStream();
        hAes.write(stmAes);
        const aesRemoteBytes = Buffer.from(stmAes.getWrittenBytes());
        mock.pushRevision(aesRemoteBytes);
        await assert.rejects(() => syncAdapter.sync(), /unsupported KDF algorithm/);

        const aesVault = new KdbxVault(join(stateDir, 'aes-check.kdbx'), { kdf: FAST_KDF });
        const aesSync = new GDriveKdbxSync({
          vault: aesVault,
          fileId: 'driveFileId_0001',
          credentialsPath: credsPath,
          statePath: join(stateDir, 'aes-state.json'),
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
        });
        await assert.rejects(() => aesSync.bootstrapFromRemote(), /unsupported KDF algorithm/);
        mock.pushRevision(realBytes);

        // totalSyncDeadlineMs aborts stalled Drive metadata call with status=504 syncTimeout=true
        mock.setMetaDelayMs(250);
        const shortSync = new GDriveKdbxSync({
          vault,
          fileId: 'driveFileId_0001',
          credentialsPath: credsPath,
          statePath: join(stateDir, 'short-state.json'),
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
          totalSyncDeadlineMs: 80,
          timeoutMs: 500,
          maxTransientRetries: 1,
          baseBackoffMs: 50,
        });
        await vault.set('TIMEOUT_PENDING', 'val');
        await assert.rejects(
          () => shortSync.sync(),
          (err) => err.status === 504 && err.syncTimeout === true,
        );
        mock.setMetaDelayMs(0);

        // policy scope 'drive' is mapped to full Google Drive scope in JWT claims
        const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
        const saMock = createMockDriveServer({
          initialBytes: realBytes,
          serviceAccountPublicKey: publicKey.export({ type: 'spki', format: 'pem' }),
        });
        const saUrl = await saMock.start();
        try {
          const saCredsPath = join(credsDir, 'sa-scope.json');
          writeFileSync(
            saCredsPath,
            JSON.stringify({
              type: 'service_account',
              client_email: 'sa@example.iam.gserviceaccount.com',
              private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
            }),
            { mode: 0o600 },
          );
          const saPolicy = parseAndValidatePolicy(`
version: 1
vault:
  backend: kdbx
  path: ${kdbxPath}
  unlock: sealed
  sync:
    kind: gdrive
    file_id: driveFileId_0001
    credentials_path: ${saCredsPath}
    scope: drive
`);
          const saAdapter = createSyncAdapterFromPolicy(
            saPolicy,
            { vault, stateDir },
            {
              allowInsecureTestUrls: true,
              apiBaseUrl: saUrl,
              tokenUri: `${saUrl}/oauth/token`,
            },
          );
          await saAdapter.sync();
          const jwtAssertion = saMock.getTokenPayloads()[0].assertion;
          const claims = JSON.parse(Buffer.from(jwtAssertion.split('.')[1], 'base64url').toString('utf8'));
          assert.equal(claims.scope, 'https://www.googleapis.com/auth/drive');

          // : clearTokenCache() + lock clears cached token so next sync fetches fresh token
          await saAdapter.sync();
          assert.equal(saMock.getTokenPayloads().length, 1);
          saAdapter.clearTokenCache();
          await saAdapter.sync();
          assert.equal(saMock.getTokenPayloads().length, 2);
        } finally {
          await saMock.stop();
        }

        // Durable pendingVerification prevents silent lost update across #listRevisions or #downloadRevisionMedia failure!
        const m1StatePath = join(stateDir, 'm1-state.json');
        const m1Sync = new GDriveKdbxSync({
          vault,
          fileId: 'driveFileId_0001',
          credentialsPath: credsPath,
          statePath: m1StatePath,
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
          maxTransientRetries: 0,
        });
        await m1Sync.sync();

        const m1Creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('owner-real-pw'));
        await m1Creds.ready;

        // Case A: 503 on #listRevisions right after concurrent upload leaves pendingVerification persisted; next sync resumes, merges & pushes!
        const raceM1ADb = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), m1Creds);
        const eM1A = raceM1ADb.createEntry(raceM1ADb.getDefaultGroup());
        eM1A.fields.set('Title', 'M1_CASE_A_REMOTE');
        eM1A.fields.set('Password', kdbxweb.ProtectedValue.fromString('m1-a-pw'));
        mock.setConcurrentRaceRevBytes(Buffer.from(await raceM1ADb.save()));
        mock.setOmitEtag(true);
        mock.setRevisionsStatusOnce(503);
        await vault.set('M1_CASE_A_LOCAL', 'local-a-pw');
        await assert.rejects(() => m1Sync.sync(), /HTTP 503/);
        const stAfterFailA = JSON.parse(readFileSync(m1StatePath, 'utf8'));
        assert.ok(stAfterFailA.pendingVerification, 'pendingVerification must persist on #listRevisions failure');
        assert.equal(vault.has('M1_CASE_A_REMOTE'), false);

        const recoverResA = await m1Sync.sync();
        assert.equal(recoverResA.ok, true);
        assert.equal(recoverResA.recoveredConflict, true);
        assert.equal(recoverResA.pushed, true);
        assert.equal(vault.has('M1_CASE_A_REMOTE'), true);
        assert.equal(vault.has('M1_CASE_A_LOCAL'), true);
        const stAfterOkA = JSON.parse(readFileSync(m1StatePath, 'utf8'));
        assert.equal(stAfterOkA.pendingVerification, null);

        // Case B: 2 simultaneous revisions where #downloadRevisionMedia fails on 2nd; next sync resumes & merges 2nd without re-merging 1st!
        const raceM1B1Db = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), m1Creds);
        raceM1B1Db.createEntry(raceM1B1Db.getDefaultGroup()).fields.set('Title', 'M1_CASE_B_REV1');
        const raceM1B2Db = await kdbxweb.Kdbx.load(toArrayBuffer(mock.getHead().bytes), m1Creds);
        raceM1B2Db.createEntry(raceM1B2Db.getDefaultGroup()).fields.set('Title', 'M1_CASE_B_REV2');
        mock.setConcurrentRaceRevsQueue([
          Buffer.from(await raceM1B1Db.save()),
          Buffer.from(await raceM1B2Db.save()),
        ]);
        mock.setFailRevDownloadOnCall(2);
        await vault.set('M1_CASE_B_LOCAL', 'local-b-pw');
        await assert.rejects(() => m1Sync.sync(), /HTTP 503/);
        const stAfterFailB = JSON.parse(readFileSync(m1StatePath, 'utf8'));
        assert.ok(stAfterFailB.pendingVerification);
        assert.equal(stAfterFailB.pendingVerification.mergedRevisionIds.length, 1);
        assert.equal(vault.has('M1_CASE_B_REV1'), true);
        assert.equal(vault.has('M1_CASE_B_REV2'), false);

        const recoverResB = await m1Sync.sync();
        assert.equal(recoverResB.ok, true);
        assert.equal(recoverResB.recoveredConflict, true);
        assert.equal(recoverResB.pushed, true);
        assert.equal(vault.has('M1_CASE_B_REV1'), true);
        assert.equal(vault.has('M1_CASE_B_REV2'), true);
        assert.equal(vault.has('M1_CASE_B_LOCAL'), true);
        assert.equal(JSON.parse(readFileSync(m1StatePath, 'utf8')).pendingVerification, null);
        mock.setOmitEtag(false);

        // : Malformed JSON in credentials file must NOT leak credential snippets in SyntaxError!
        const badCredsPath = join(credsDir, 'malformed-creds.json');
        const badStatePath = join(stateDir, 'bad-creds-state.json');
        writeFileSync(badCredsPath, '{"client_secret":"top-secret-frag-999",', { mode: 0o600 });
        const badCredsSync = new GDriveKdbxSync({
          vault,
          fileId: 'driveFileId_0001',
          credentialsPath: badCredsPath,
          statePath: badStatePath,
          allowInsecureTestUrls: true,
          apiBaseUrl: baseUrl,
          tokenUri: `${baseUrl}/oauth/token`,
        });
        await assert.rejects(
          () => badCredsSync.sync(),
          (err) => {
            assert.match(err.message, /not valid JSON/);
            assert.equal(err.message.includes('top-secret-frag-999'), false);
            return true;
          },
        );
        assert.equal(readFileSync(badStatePath, 'utf8').includes('top-secret-frag-999'), false);
      } finally {
        await broker.shutdown();
      }
    } finally {
      await mock.stop();
    }
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('authExpired dedup & repeated 401, remoteMasterKeyMismatch 409, unattended bootstrap recovery + offline rebootstrap, and 5-fail bootstrap lockout', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir('secrets-t43-lows-');
  try {
    chmodSync(dir, 0o700);
    const stateDir = join(dir, 'state');
    const stagingDir = join(dir, 'staging');
    const wsDir = join(dir, 'ws');
    const seedDir = join(dir, 'seed');
    ensurePrivateDir(stateDir, 0o700);
    ensurePrivateDir(stagingDir, 0o700);
    ensurePrivateDir(wsDir, 0o700);
    ensurePrivateDir(seedDir, 0o700);

    const kdbxPath = join(stateDir, 'vault.kdbx');
    const keyfilePath = join(stateDir, 'vault.key');
    const credsPath = join(stateDir, 'gdrive.json');
    const policyPath = join(dir, 'policy.yaml');
    writeFileSync(keyfilePath, 'unattended-pass-12345\n', { mode: 0o600 });
    writeFileSync(
      credsPath,
      JSON.stringify({
        type: 'authorized_user',
        client_id: 'cid-lows',
        client_secret: 'client-sec-secret-01',
        refresh_token: 'refresh-tok-secret-01',
      }),
      { mode: 0o600 },
    );

    const seedPath = join(seedDir, 'seed.kdbx');
    const seedVault = new KdbxVault(seedPath, { kdf: FAST_KDF });
    await seedVault.create('unattended-pass-12345');
    await seedVault.set('SEED_KEY', 'seed-val');
    const realBytes = readFileSync(seedPath);
    seedVault.lock();

    const rekeyedPath = join(seedDir, 'rekeyed.kdbx');
    const rekeyedVault = new KdbxVault(rekeyedPath, { kdf: FAST_KDF });
    await rekeyedVault.create('completely-different-master-key');
    await rekeyedVault.set('OTHER', 'other-val');
    const rekeyedBytes = readFileSync(rekeyedPath);
    rekeyedVault.lock();

    const mock = createMockDriveServer({ initialBytes: realBytes });
    const baseUrl = await mock.start();
    try {
      const makeYaml = (unlockMode) => `
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${kdbxPath}
  unlock: ${unlockMode}
  ${unlockMode === 'unattended' ? `keyfile: ${keyfilePath}` : ''}
  sync:
    kind: gdrive
    file_id: driveFileId_0001
    credentials_path: ${credsPath}
transport:
  drop_default: localhost
`;
      writeFileSync(policyPath, makeYaml('unattended'), { mode: 0o600 });
      const unattendedPolicy = parseAndValidatePolicy(readFileSync(policyPath, 'utf8'));
      const syncOverrides = {
        allowInsecureTestUrls: true,
        apiBaseUrl: baseUrl,
        tokenUri: `${baseUrl}/oauth/token`,
        baseBackoffMs: 5,
        maxTransientRetries: 0,
      };

      // offline rebootstrap CLI works without running broker, and refuses when live vault exists
      let cliOut = '';
      let cliErr = '';
      const offlineCode = await runAdminCli(
        [
          'rebootstrap',
          '--offline',
          '--policy',
          policyPath,
          '--state-dir',
          stateDir,
          '--no-policy-root-check',
        ],
        {
          testSyncOverrides: syncOverrides,
          stdout: (s) => { cliOut += s; },
          stderr: (s) => { cliErr += s; },
        },
      );
      assert.equal(offlineCode, 0);
      assert.match(cliOut, /Rebootstrap ok \(offline=true/);
      assert.match(cliErr, /--no-policy-root-check/);
      assert.equal(
        new AuditLogger(join(stateDir, 'audit.jsonl')).tail(10).some((e) => e.op === 'admin-rebootstrap-offline'),
        true,
      );
      assert.equal(existsSync(`${kdbxPath}.bootstrap`), true);
      assert.equal(existsSync(kdbxPath), false);

      // Poison .bootstrap with wrong-key KDBX; remote already has realBytes matching keyfile -> 1x forced re-fetch recovers!
      writeFileSync(`${kdbxPath}.bootstrap`, rekeyedBytes, { mode: 0o600 });
      const recVault = createVaultFromPolicy(unattendedPolicy, { workspaceDirs: [wsDir], kdf: FAST_KDF });
      const recUnlock = new UnlockManager({
        vault: recVault,
        mode: 'unattended',
        keyfilePath,
        allowCreate: false,
        workspaceDirs: [wsDir],
      });
      const recSync = createSyncAdapterFromPolicy(
        unattendedPolicy,
        { vault: recVault, stateDir, workspaceDirs: [wsDir] },
        syncOverrides,
      );
      const initRes = await initVaultWithUnattendedRecovery({
        policy: unattendedPolicy,
        policyPath,
        stateDir,
        vault: recVault,
        unlockManager: recUnlock,
        syncAdapter: recSync,
      });
      assert.equal(initRes.unlocked, true);
      assert.equal(recVault.has('SEED_KEY'), true);
      assert.equal(existsSync(kdbxPath), true);

      // Offline rebootstrap refuses once live vault exists
      await assert.rejects(
        () =>
          runAdminCli(
            ['rebootstrap', '--offline', '--policy', policyPath, '--state-dir', stateDir, '--no-policy-root-check'],
            { testSyncOverrides: syncOverrides, stdout: () => {}, stderr: () => {} },
          ),
        /local live vault already exists/,
      );

      // When remote ALSO fails decryption, error directs to angelia-secrets-admin rebootstrap --offline
      rmSync(kdbxPath, { force: true });
      writeFileSync(`${kdbxPath}.bootstrap`, rekeyedBytes, { mode: 0o600 });
      mock.pushRevision(rekeyedBytes);
      await assert.rejects(
        () =>
          initVaultWithUnattendedRecovery({
            policy: unattendedPolicy,
            policyPath,
            stateDir,
            vault: createVaultFromPolicy(unattendedPolicy, { workspaceDirs: [wsDir], kdf: FAST_KDF }),
            unlockManager: new UnlockManager({
              vault: createVaultFromPolicy(unattendedPolicy, { workspaceDirs: [wsDir], kdf: FAST_KDF }),
              mode: 'unattended',
              keyfilePath,
              allowCreate: false,
            }),
            syncAdapter: recSync,
          }),
        /angelia-secrets-admin rebootstrap --offline/,
      );
      rmSync(`${kdbxPath}.bootstrap`, { force: true });

      // invalid_grant dedup, repeated 401 -> authExpired, remote master key mismatch -> 409
      mock.pushRevision(realBytes);
      const s4Alerts = [];
      const syncL9Path = join(dir, 'sync-l9.kdbx');
      writeFileSync(syncL9Path, realBytes, { mode: 0o600 });
      const syncVault = new KdbxVault(syncL9Path, { kdf: FAST_KDF });
      await syncVault.open('unattended-pass-12345');
      const syncAdapter = new GDriveKdbxSync({
        vault: syncVault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath: join(dir, 'sync-l9-state.json'),
        workspaceDirs: [wsDir],
        onSecurityAlert: (a) => s4Alerts.push(a),
        ...syncOverrides,
      });

      mock.setForceInvalidGrant(true);
      await assert.rejects(() => syncAdapter.sync(), (err) => err.authExpired === true);
      await assert.rejects(() => syncAdapter.sync(), (err) => err.authExpired === true);
      assert.equal(s4Alerts.filter((a) => a.type === 'gdrive-auth-expired').length, 1);

      mock.setForceInvalidGrant(false);
      await syncAdapter.sync(); // resets authExpired alert dedup on healthy token fetch

      mock.setForce401Always(true);
      await assert.rejects(() => syncAdapter.sync(), (err) => err.status === 401 && err.authExpired === true);
      assert.equal(s4Alerts.filter((a) => a.type === 'gdrive-auth-expired').length, 2);
      mock.setForce401Always(false);

      // Remote master rekey triggers 409 + remoteMasterKeyMismatch + deduplicated gdrive-remote-rekey alert + Broker /admin/sync 409
      mock.pushRevision(rekeyedBytes);
      await assert.rejects(
        () => syncAdapter.sync(),
        (err) => err.status === 409 && err.remoteMasterKeyMismatch === true,
      );
      await assert.rejects(
        () => syncAdapter.sync(),
        (err) => err.status === 409 && err.remoteMasterKeyMismatch === true,
      );
      assert.equal(s4Alerts.filter((a) => a.type === 'gdrive-remote-rekey').length, 1);

      const syncBrokerUnlock = new UnlockManager({ vault: syncVault, mode: 'sealed', allowCreate: false });
      const syncBroker = new BrokerCore({
        platform: 'linux',
        policy: parseAndValidatePolicy(makeYaml('sealed')),
        vault: syncVault,
        unlockManager: syncBrokerUnlock,
        syncAdapter,
        stagingRoot: stagingDir,
        enforceRootOwnership: false,
        allowInsecureDaemonRoutes: true,
        requireChatAuth: false,
      });
      const adminSyncErr = await syncBroker.handleAdminRequest('POST', '/admin/sync', {});
      assert.equal(adminSyncErr.status, 409);
      assert.equal(adminSyncErr.json.remoteMasterKeyMismatch, true);
      await syncBroker.shutdown();
      syncVault.lock();

      // separate 5-fail unverifiedBootstrap lockout + /admin/rebootstrap reset
      const bootDir = join(dir, 'boot-lockout');
      ensurePrivateDir(bootDir, 0o700);
      const bootKdbx = join(bootDir, 'vault.kdbx');
      writeFileSync(`${bootKdbx}.bootstrap`, rekeyedBytes, { mode: 0o600 });
      const bootPolicy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${bootKdbx}
  unlock: sealed
  sync:
    kind: gdrive
    file_id: driveFileId_0001
    credentials_path: ${credsPath}
transport:
  drop_default: localhost
`);
      const bootVault = createVaultFromPolicy(bootPolicy, { workspaceDirs: [wsDir], kdf: FAST_KDF });
      const bootUnlock = new UnlockManager({ vault: bootVault, mode: 'sealed', allowCreate: false });
      const bootSync = createSyncAdapterFromPolicy(
        bootPolicy,
        { vault: bootVault, stateDir: bootDir, workspaceDirs: [wsDir] },
        syncOverrides,
      );
      const bootAudit = new AuditLogger(join(bootDir, 'audit.jsonl'));
      const bootNotices = [];
      let bootNow = 1_700_900_000_000;
      const bootBroker = new BrokerCore({
        platform: 'linux',
        policy: bootPolicy,
        vault: bootVault,
        unlockManager: bootUnlock,
        syncAdapter: bootSync,
        audit: bootAudit,
        stagingRoot: stagingDir,
        enforceRootOwnership: false,
        allowInsecureDaemonRoutes: true,
        requireChatAuth: false,
        maxUnlockFailures: 3,
        onNotice: (n) => bootNotices.push(n),
        now: () => bootNow,
      });
      try {
        for (let i = 0; i < 5; i++) {
          const dr = await bootBroker.handleAdminRequest('POST', '/admin/drop/create', {
            kind: 'unlock',
            transport: 'localhost',
          });
          assert.equal(dr.status, 200);
          const u = new URL(dr.json.url);
          const hp = new URLSearchParams(u.hash.slice(1));
          const dropId = u.pathname.replace(/^\/d\//, '');
          const enc = await encryptDropSubmission({
            dropId,
            serverPubB64u: hp.get('k'),
            submitTokenB64u: hp.get('t'),
            kind: hp.get('m'),
            target: hp.get('l'),
            secret: 'wrong-pw-for-bootstrap',
          });
          const sub = await fetch(`http://127.0.0.1:${bootBroker.dropServer.portForTransport('localhost')}/d/${dropId}/submit`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(enc),
          });
          assert.equal(sub.status, i < 4 ? 403 : 410);
          if (i < 4) {
            assert.equal(bootNotices.some((n) => n.type === 'security-alert'), false);
          }
        }
        assert.equal(bootNotices.some((n) => n.type === 'security-alert' && /rebootstrap/.test(n.text)), true);
        assert.equal(bootAudit.tail(10).some((e) => e.op === 'drop-bootstrap-unlock-lockout'), true);

        const lockedDrop = await bootBroker.handleAdminRequest('POST', '/admin/drop/create', {
          kind: 'unlock',
          transport: 'localhost',
        });
        assert.equal(lockedDrop.status, 429);

        mock.pushRevision(realBytes);
        const resetReoot = await bootBroker.handleAdminRequest('POST', '/admin/rebootstrap', {});
        assert.equal(resetReoot.status, 200);

        const unlockedDrop = await bootBroker.handleAdminRequest('POST', '/admin/drop/create', {
          kind: 'unlock',
          transport: 'localhost',
        });
        assert.equal(unlockedDrop.status, 200);
      } finally {
        await bootBroker.shutdown();
      }

      // remoteKdfOverLimit, Drive 502/OAuth code, recovery guards, and #handle2faApproved NAME#field
      const r1Dir = join(dir, 'r1-gdrive-checks');
      ensurePrivateDir(r1Dir, 0o700);
      const r1Kdbx = join(r1Dir, 'r1.kdbx');
      writeFileSync(r1Kdbx, realBytes, { mode: 0o600 });
      const r1Vault = new KdbxVault(r1Kdbx, {
        kdf: FAST_KDF,
        remoteCostMultiplier: 2,
        argon2Limits: { maxMemoryKib: 65536, maxIterations: 8, maxParallelism: 2, maxCostProduct: 524288 },
      });
      await r1Vault.open('unattended-pass-12345');
      await r1Vault.set('BANK_LOGIN', 'bank-pw-val', { url: 'https://bank.example/r1', notes: 'bank-note' });

      const r1Alerts = [];
      const r1Sync = new GDriveKdbxSync({
        vault: r1Vault,
        fileId: 'driveFileId_0001',
        credentialsPath: credsPath,
        statePath: join(r1Dir, 'state.json'),
        workspaceDirs: [wsDir],
        onSecurityAlert: (a) => r1Alerts.push(a),
        ...syncOverrides,
      });

      const heavyVaultPath = join(r1Dir, 'heavy-32m.kdbx');
      const heavyVault = new KdbxVault(heavyVaultPath, {
        kdf: { algorithm: 'argon2id', memory: 32768, passes: 1, parallelism: 1 },
      });
      await heavyVault.create('unattended-pass-12345');
      mock.pushRevision(readFileSync(heavyVaultPath));

      await assert.rejects(
        () => r1Sync.sync(),
        (err) => err.status === 409 && err.remoteKdfOverLimit === true && /kdbx_remote_cost_multiplier/.test(err.message),
      );
      await assert.rejects(
        () => r1Sync.sync(),
        (err) => err.status === 409 && err.remoteKdfOverLimit === true,
      );
      assert.equal(r1Alerts.filter((a) => a.type === 'gdrive-remote-kdf-over-limit').length, 1);

      let r1TotpNow = 1_700_850_000_000;
      const twoFaR1 = new TwoFactorStore(join(r1Dir, '2fa.json'), { now: () => r1TotpNow });
      twoFaR1.load();
      const totpBegR1 = twoFaR1.beginTotpEnrollment({ label: 'owner' });
      twoFaR1.confirmTotpEnrollment({
        enrollmentId: totpBegR1.enrollmentId,
        code: computeTotp(base32Decode(totpBegR1.secretBase32), Math.floor(r1TotpNow / 1000 / 30)),
      });
      const appEngR1 = new ApprovalEngine({ twoFactorStore: twoFaR1, now: () => r1TotpNow });
      const r1Audit = new AuditLogger(join(r1Dir, 'audit.jsonl'));
      const auth2faR1 = new Auth2faServer({
        approvalEngine: appEngR1,
        twoFactorStore: twoFaR1,
        audit: r1Audit,
        host: '127.0.0.1',
        port: 0,
        origin: 'https://r1.tailnet.ts.net:9443',
        rpId: 'r1.tailnet.ts.net',
      });
      await auth2faR1.start();

      const onceScriptPath = join(r1Dir, 'once-field.mjs');
      const onceScriptBody = '#!' + process.execPath + '\nprocess.exit(0);\n';
      writeFileSync(onceScriptPath, onceScriptBody, { mode: 0o750 });
      const onceScriptSha = createHash('sha256').update(onceScriptBody).digest('hex');
      const r1Policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${r1Kdbx}
  unlock: sealed
actions:
  with-field:
    script: ${onceScriptPath}
    sha256: ${onceScriptSha}
    secrets:
      - ONCE_INPUT
      - BANK_LOGIN#URL
    inject: fd
    approval:
      - ask-2fa
transport:
  drop_default: localhost
  tailnet_2fa_port: 9443
  tailnet_origin: https://r1.tailnet.ts.net:9443
  rp_id: r1.tailnet.ts.net
`);
      const r1Unlock = new UnlockManager({ vault: r1Vault, mode: 'sealed', allowCreate: false });
      const r1Notices = [];
      const r1Broker = new BrokerCore({
        platform: 'linux',
        policy: r1Policy,
        vault: r1Vault,
        unlockManager: r1Unlock,
        syncAdapter: r1Sync,
        twoFactorStore: twoFaR1,
        approvalEngine: appEngR1,
        auth2faServer: auth2faR1,
        tunnelManager: new TunnelManager({ tailscaleBin: '/opt/tailscale', execFileFn: fakeServeStatus() }),
        audit: r1Audit,
        stagingRoot: stagingDir,
        enforceRootOwnership: false,
        allowInsecureDaemonRoutes: true,
        requireChatAuth: false,
        onNotice: (n) => r1Notices.push(n),
      });
      try {
        const kdfSyncErr = await r1Broker.handleAdminRequest('POST', '/admin/sync', {});
        assert.equal(kdfSyncErr.status, 409);
        assert.equal(kdfSyncErr.json.remoteKdfOverLimit, true);

        // Drive API 2xx invalid JSON throws cleanly with status 502; OAuth non-invalid_grant preserves actual errCode.
        mock.pushRevision(realBytes);
        mock.setForceDriveInvalidJsonOnce(true);
        await assert.rejects(() => r1Sync.sync(), (err) => err.status === 502 && /invalid JSON/.test(err.message));

        mock.setCustomOauthError({ status: 400, error: '<script>evil injected text</script>' });
        const hostileOauthSync = new GDriveKdbxSync({
          vault: r1Vault,
          fileId: 'driveFileId_0001',
          credentialsPath: credsPath,
          statePath: join(r1Dir, 'hostile-oauth-state.json'),
          workspaceDirs: [wsDir],
          ...syncOverrides,
        });
        await assert.rejects(
          () => hostileOauthSync.sync(),
          (err) => err.status === 400 && !err.message.includes('<script>'),
        );
        mock.setCustomOauthError({ status: 400, error: 'unauthorized_client' });
        const freshAuthSync = new GDriveKdbxSync({
          vault: r1Vault,
          fileId: 'driveFileId_0001',
          credentialsPath: credsPath,
          statePath: join(r1Dir, 'fresh-oauth-state.json'),
          workspaceDirs: [wsDir],
          ...syncOverrides,
        });
        await assert.rejects(
          () => freshAuthSync.sync(),
          (err) => err.status === 400 && err.authExpired !== true && /unauthorized_client/.test(err.message),
        );
        mock.setCustomOauthError(null);

        // #handle2faApproved for a once drop containing NAME#field in otherSecrets passes #hasSecretRef!
        const onceFieldPend = await r1Broker.handleAgentRequest('POST', '/owner/drop/create', {
          ownerId: 'whatsapp:owner1',
          kind: 'once',
          transport: 'localhost',
          consumer: { kind: 'action', action: 'with-field', secretName: 'ONCE_INPUT' },
        });
        assert.equal(onceFieldPend.status, 202);
        const onceNotice = r1Notices.find((n) => n.approvalId === onceFieldPend.json.approvalId);
        assert.ok(onceNotice);
        const onceVerifyPath = new URL(/https?:\/\/[^\s]+/.exec(onceNotice.text)[0]).pathname;
        r1TotpNow += 30_000;
        const r1Totp = computeTotp(base32Decode(totpBegR1.secretBase32), Math.floor(r1TotpNow / 1000 / 30));
        const onceVerifyRes = await fetch(`http://127.0.0.1:${auth2faR1.port}${onceVerifyPath}/verify`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'totp', code: r1Totp }),
        });
        assert.equal(onceVerifyRes.status, 200);
        const onceVerifyJson = await onceVerifyRes.json();
        assert.ok(onceVerifyJson.dropUrl);

        // initVaultWithUnattendedRecovery skips re-fetch on keyfile perm errors and preserves both causes if re-fetch fails.
        let bootCalls = 0;
        const permKeyPath = join(r1Dir, 'bad-perm.key');
        writeFileSync(permKeyPath, 'unattended-pass-12345\n', { mode: 0o644 });
        chmodSync(permKeyPath, 0o644);
        const permVault = new KdbxVault(r1Kdbx, { kdf: FAST_KDF });
        const permUnlock = new UnlockManager({
          vault: permVault,
          mode: 'unattended',
          keyfilePath: permKeyPath,
          allowCreate: false,
        });
        await assert.rejects(
          () =>
            initVaultWithUnattendedRecovery({
              policy: { vault: { unlock: 'unattended', sync: { kind: 'gdrive' } } },
              policyPath,
              stateDir: r1Dir,
              unlockManager: permUnlock,
              syncAdapter: {
                async bootstrapFromRemote() {
                  bootCalls += 1;
                },
              },
            }),
          /permissions too permissive|group|world/i,
        );
        assert.equal(bootCalls, 0);

        const failBootKdbx = join(r1Dir, 'fail-boot.kdbx');
        writeFileSync(`${failBootKdbx}.bootstrap`, rekeyedBytes, { mode: 0o600 });
        const failBootVault = new KdbxVault(failBootKdbx, { kdf: FAST_KDF });
        const failBootUnlock = new UnlockManager({
          vault: failBootVault,
          mode: 'unattended',
          keyfilePath,
          allowCreate: false,
        });
        let failBootCalls = 0;
        await assert.rejects(
          () =>
            initVaultWithUnattendedRecovery({
              policy: { vault: { unlock: 'unattended', sync: { kind: 'gdrive' } } },
              policyPath,
              stateDir: r1Dir,
              unlockManager: failBootUnlock,
              syncAdapter: {
                async bootstrapFromRemote() {
                  failBootCalls += 1;
                  throw new Error('drive network timeout');
                },
              },
            }),
          (err) =>
            /automatic unattended \.bootstrap re-fetch failed \(drive network timeout\)/.test(err.message) &&
            /bootstrap/i.test(err.message),
        );
        assert.equal(failBootCalls, 1);
        // marker prevents repeating double-Argon2 re-fetch loop on next restart.
        await assert.rejects(
          () =>
            initVaultWithUnattendedRecovery({
              policy: { vault: { unlock: 'unattended', sync: { kind: 'gdrive' } } },
              policyPath,
              stateDir: r1Dir,
              unlockManager: failBootUnlock,
              syncAdapter: {
                async bootstrapFromRemote() {
                  failBootCalls += 1;
                  throw new Error('should not be called');
                },
              },
            }),
          /marker present/,
        );
        assert.equal(failBootCalls, 1);
      } finally {
        await r1Broker.shutdown();
        await auth2faR1.stop();
        r1Vault.lock();
      }
    } finally {
      await mock.stop();
    }
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});
