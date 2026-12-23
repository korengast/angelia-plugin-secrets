import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseBrokerArgs, parsePortValue } from '../bin/angelia-secrets-broker.mjs';
import { adminSocketRequest } from '../bin/angelia-secrets-admin.mjs';
import { BrokerSocketClient } from '../src/plugin/socket-client.mjs';
import { DEFAULT_MAX_RESPONSE_BYTES, ResponseTooLargeError, readJsonBody } from '../src/shared/http-transport.mjs';

// A JSON body of exactly `size` bytes: {"ok":true,"pad":"xxxx"}.
function jsonOfSize(size) {
  const shell = JSON.stringify({ ok: true, pad: '' });
  return JSON.stringify({ ok: true, pad: 'x'.repeat(size - shell.length) });
}

async function withSocketServer(handler, fn) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'simplify-')));
  const sock = join(dir, 's.sock');
  const srv = createServer(handler);
  await new Promise((r) => srv.listen(sock, r));
  try {
    return await fn(sock);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
    rmSync(dir, { recursive: true, force: true });
  }
}

const sizedServer = (req, res) => {
  const size = Number(new URL(req.url, 'http://x').searchParams.get('size'));
  // Chunked, with no content-length, so the client cannot rely on the header.
  res.writeHead(200, { 'content-type': 'application/json' });
  const body = jsonOfSize(size);
  for (let i = 0; i < body.length; i += 65536) res.write(body.slice(i, i + 65536));
  res.end();
};

test('admin client: a response at the 1 MiB limit parses; one byte above is a clear size error, never a cut parse', async () => {
  assert.equal(DEFAULT_MAX_RESPONSE_BYTES, 1024 * 1024);
  await withSocketServer(sizedServer, async (sock) => {
    const at = await adminSocketRequest({ socketPath: sock, method: 'GET', path: `/x?size=${DEFAULT_MAX_RESPONSE_BYTES}` });
    assert.equal(at.status, 200);
    assert.equal(at.json.ok, true);
    assert.equal(at.json.pad.length, DEFAULT_MAX_RESPONSE_BYTES - JSON.stringify({ ok: true, pad: '' }).length);
    await assert.rejects(
      adminSocketRequest({ socketPath: sock, method: 'GET', path: `/x?size=${DEFAULT_MAX_RESPONSE_BYTES + 1}` }),
      (err) => err instanceof ResponseTooLargeError && /admin response exceeds 1048576 bytes/.test(err.message),
    );
    await assert.rejects(
      adminSocketRequest({ socketPath: sock, method: 'GET', path: `/x?size=${3 * DEFAULT_MAX_RESPONSE_BYTES}` }),
      ResponseTooLargeError,
    );
  });
});

test('plugin socket client: same limit and the same size error', async () => {
  await withSocketServer(sizedServer, async (sock) => {
    const client = new BrokerSocketClient({ socketPath: sock });
    assert.equal((await client.request('GET', `/x?size=${DEFAULT_MAX_RESPONSE_BYTES}`)).json.ok, true);
    await assert.rejects(
      client.request('GET', `/x?size=${DEFAULT_MAX_RESPONSE_BYTES + 1}`),
      (err) => err instanceof ResponseTooLargeError && /broker response exceeds/.test(err.message),
    );
    const small = new BrokerSocketClient({ socketPath: sock, maxResponseBytes: 100 });
    assert.equal((await small.request('GET', '/x?size=100')).status, 200);
    await assert.rejects(small.request('GET', '/x?size=101'), ResponseTooLargeError);
  });
});

test('socket clients: non-JSON answer becomes { ok: false, error } and the request body is sent as JSON', async () => {
  const seen = [];
  await withSocketServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seen.push({ method: req.method, type: req.headers['content-type'], body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(500);
      res.end(req.method === 'POST' ? 'boom' : '');
    });
  }, async (sock) => {
    const post = await adminSocketRequest({ socketPath: sock, method: 'POST', path: '/a', body: { a: 1 } });
    assert.deepEqual(post, { status: 500, json: { ok: false, error: 'boom' } });
    const get = await new BrokerSocketClient({ socketPath: sock }).request('GET', '/b', { ignored: true });
    assert.deepEqual(get, { status: 500, json: { ok: false, error: 'HTTP 500' } });
  });
  assert.deepEqual(seen[0], { method: 'POST', type: 'application/json', body: '{"a":1}' });
  assert.equal(seen[1].body, '');
});

test('readJsonBody: limit is per caller; 413 above it, 400 for bad JSON or a non-object, {} for empty', async () => {
  const serverErrors = [];
  await withSocketServer(async (req, res) => {
    try {
      const body = await readJsonBody(req, { maxBytes: 32 });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, body }));
    } catch (err) {
      serverErrors.push({ status: err.status, message: err.message });
      res.writeHead(err.status ?? 500, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ ok: false, error: err.message }));
    }
  }, async (sock) => {
    const call = (body) => new Promise((resolve, reject) => {
      import('node:http').then(({ request }) => {
        const req = request({ socketPath: sock, method: 'POST', path: '/', agent: false, headers: { 'content-type': 'application/json' } }, (res) => {
          const c = [];
          res.on('data', (d) => c.push(d));
          res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(Buffer.concat(c).toString('utf8')) }));
        });
        req.on('error', reject);
        req.end(body);
      });
    });
    assert.deepEqual(await call('{"a":"b"}'), { status: 200, json: { ok: true, body: { a: 'b' } } });
    assert.deepEqual(await call(''), { status: 200, json: { ok: true, body: {} } });
    assert.equal((await call('{"a":')).status, 400);
    assert.match((await call('[1,2]')).json.error, /JSON object body required/);
    // The server destroys an oversized request, so the client may only see a reset: assert on the server side.
    await call(JSON.stringify({ a: 'x'.repeat(40) })).catch(() => null);
  });
  assert.deepEqual(serverErrors.map((e) => e.status), [400, 400, 413]);
  assert.equal(serverErrors[2].message, 'request body exceeds 32 bytes');
  // Callers keep their own texts (the 2FA server keeps its wire texts).
  const { Readable } = await import('node:stream');
  const fakeReq = (text) => Object.assign(Readable.from([Buffer.from(text)]), { destroy() {} });
  await assert.rejects(readJsonBody(fakeReq('{bad'), { maxBytes: 64, invalidJsonMessage: 'invalid JSON body' }), /^Error: invalid JSON body$/);
  await assert.rejects(readJsonBody(fakeReq('x'.repeat(65)), { maxBytes: 64, tooLargeMessage: 'request body too large' }), (e) => e.status === 413 && e.message === 'request body too large');
  assert.throws(() => readJsonBody({}, {}), /positive maxBytes/);
});

test('broker CLI flags: node:util parseArgs, strict numbers, missing values and unknown flags refused', () => {
  const base = parseBrokerArgs([], {});
  assert.equal(base.policy, '/etc/angelia-secrets/policy.yaml');
  assert.equal(base.port2fa, undefined);
  const full = parseBrokerArgs([
    '--policy', '/p.yaml', '--state-dir', '/s', '--agent-socket', '/a.sock', '--admin-socket', '/b.sock',
    '--staging-dir', '/st', '--agent-group', 'g', '--workspace-dir', '/w1', '--workspace-dir=/w2',
    '--2fa-port', '8443', '--no-policy-root-check', '--allow-no-cgroup', '--allow-empty-workspace-dirs',
  ], { ANGELIA_SECRETS_WORKSPACE_DIRS: '/w0' });
  assert.equal(full.policy, '/p.yaml');
  assert.equal(full.stateDir, '/s');
  assert.equal(full.agentSocket, '/a.sock');
  assert.equal(full.adminSocket, '/b.sock');
  assert.equal(full.stagingDir, '/st');
  assert.equal(full.agentGroup, 'g');
  assert.deepEqual(full.workspaceDirs, ['/w0', '/w1', '/w2']);
  assert.equal(full.port2fa, 8443);
  assert.equal(full.noPolicyRootCheck, true);
  assert.equal(full.allowNoCgroup, true);
  assert.equal(full.allowEmptyWorkspaceDirs, true);
  assert.equal(full.insecureNoChatAuth, false);
  assert.equal(parseBrokerArgs(['--2fa-port', '0'], {}).port2fa, 0);
  assert.equal(parseBrokerArgs(['--2fa-port', '65535'], {}).port2fa, 65535);

  for (const bad of ['123abc', '1e3', '-1', '65536', '', ' 80', '0x50', '8443.0', '99999999']) {
    assert.throws(() => parseBrokerArgs(['--2fa-port', bad], {}), /--2fa-port|invalid broker arguments/, bad);
  }
  assert.throws(() => parsePortValue('--2fa-port', '123abc'), /whole number 0-65535, got "123abc"/);
  // A value flag at the end, or followed by another flag, has no value.
  assert.throws(() => parseBrokerArgs(['--policy'], {}), /invalid broker arguments/);
  assert.throws(() => parseBrokerArgs(['--policy', '--state-dir', '/s'], {}), /invalid broker arguments/);
  assert.throws(() => parseBrokerArgs(['--2fa-port'], {}), /invalid broker arguments/);
  assert.throws(() => parseBrokerArgs(['--policy='], {}), /--policy needs a non-empty value/);
  assert.throws(() => parseBrokerArgs(['--bogus'], {}), /invalid broker arguments/);
  assert.throws(() => parseBrokerArgs(['stray'], {}), /invalid broker arguments/);
  // A boolean flag takes no value.
  assert.throws(() => parseBrokerArgs(['--allow-no-cgroup=yes'], {}), /invalid broker arguments/);
});

test('Mode A (local) chat check: the in-process broker asks this daemon over its own turn-origin listener (runs on macOS and Linux)', async (t) => {
  if (process.platform !== 'linux' && process.platform !== 'darwin') { t.skip('Linux or macOS only'); return; }
  const { BrokerCore } = await import('../src/broker/core.mjs');
  const { LocalAesVault } = await import('../src/broker/storage/local-aes.mjs');
  const { UnlockManager } = await import('../src/broker/storage/unlock.mjs');
  const { parseAndValidatePolicy } = await import('../src/broker/policy.mjs');
  const { answerOriginRequest } = await import('../src/plugin/origin-relay.mjs');
  const { mkdirSync } = await import('node:fs');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'simplify-local-')));
  const sock = join(dir, 'turn-origin.sock');
  const seen = [];
  // Stands in for the daemon's turn-origin server, in this same process (as in Mode A).
  const srv = createServer((req, res) => {
    seen.push({ url: req.url, auth: req.headers.authorization });
    const ok = req.headers.authorization === 'Bearer good-token';
    res.writeHead(ok ? 200 : 403, { 'content-type': 'application/json' });
    res.end(JSON.stringify(ok ? { running: true } : { error: 'bad token' }));
  });
  await new Promise((r) => srv.listen(sock, r));
  try {
    const wsDir = join(dir, 'ws');
    mkdirSync(wsDir, { mode: 0o700 });
    const policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  turn_origin_socket: ${sock}
profiles:
  ops:
    allow_secrets: [CRM_KEY]
    chats: ["whatsapp:10000000001"]
`);
    const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 }, workspaceDirs: [wsDir] });
    await vault.create('local-pw');
    const unlockManager = new UnlockManager({ vault, mode: 'sealed', workspaceDirs: [wsDir] });
    await unlockManager.initOrStart();
    // Same options as the plugin's local mode (src/plugin/index.mjs).
    const core = new BrokerCore({
      policy,
      vault,
      unlockManager,
      stagingRoot: join(dir, 'staging'),
      workspaceDirs: [wsDir],
      enforceRootOwnership: false,
      enforceRootSocketParent: false,
      requireChatAuth: false,
      allowInsecureDaemonRoutes: true,
      originAsk: (req) => answerOriginRequest(req, { socketPath: sock }),
      enforceDistinctRunnerUid: false,
      allowSameUidFallback: true,
    });
    const good = await core.handleAgentRequest('POST', '/list', { profile: 'ops', chatKey: 'whatsapp:10000000001', chatToken: 'good-token' });
    assert.equal(good.status, 200, JSON.stringify(good.json));
    const bad = await core.handleAgentRequest('POST', '/list', { profile: 'ops', chatKey: 'whatsapp:10000000001', chatToken: 'wrong-token' });
    assert.equal(bad.status, 403);
    assert.equal(seen.length >= 2, true);
    assert.equal(seen.some((r) => r.url === '/turn-origin?key=whatsapp%3A10000000001' && r.auth === 'Bearer good-token'), true);
    // macOS sends a token-free probe first, so the audit token names this process before any secret.
    for (const r of seen.filter((x) => x.url.includes('gate5-probe'))) assert.equal(r.auth, undefined);
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('root notice script on macOS: refused with the Linux-only reason first, with or without policy.runner; no reap, no poisoning', async () => {
  const { BrokerCore } = await import('../src/broker/core.mjs');
  const { LocalAesVault } = await import('../src/broker/storage/local-aes.mjs');
  const { UnlockManager } = await import('../src/broker/storage/unlock.mjs');
  const { parseAndValidatePolicy } = await import('../src/broker/policy.mjs');
  const { isRunnerUidPoisoned } = await import('../src/broker/runners/script-runner.mjs');
  const { createHash } = await import('node:crypto');
  const { mkdirSync, writeFileSync, existsSync } = await import('node:fs');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'simplify-notice-')));
  try {
    const wsDir = join(dir, 'ws');
    mkdirSync(wsDir, { mode: 0o700 });
    mkdirSync(join(dir, 'scripts'), { mode: 0o700 });
    const marker = join(dir, 'ran');
    const body = `#!/bin/sh\ntouch ${marker}\n`;
    const scriptPath = join(dir, 'scripts', 'notice.sh');
    writeFileSync(scriptPath, body, { mode: 0o700 });
    const sha = createHash('sha256').update(body).digest('hex');
    for (const runner of ['', 'runner:\n  uid: 65534\n  gid: 65534\n']) {
      const policy = parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/vault.enc
  unlock: sealed
transport:
  notice_script:
    path: ${scriptPath}
    sha256: "${sha}"
${runner}`);
      const vault = new LocalAesVault(join(dir, `vault-${runner ? 'r' : 'n'}.enc`), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 }, workspaceDirs: [wsDir] });
      await vault.create('notice-pw');
      const unlockManager = new UnlockManager({ vault, mode: 'sealed', workspaceDirs: [wsDir] });
      await unlockManager.initOrStart();
      const audited = [];
      const core = new BrokerCore({
        policy,
        vault,
        unlockManager,
        audit: { record: (e) => audited.push(e) },
        stagingRoot: join(dir, 'staging'),
        workspaceDirs: [wsDir],
        enforceRootOwnership: false,
        enforceRootSocketParent: false,
        requireChatAuth: false,
        platform: 'darwin',
        currentUid: 0,
      });
      core.emitNotice({ type: 'test', text: 'hello' });
      for (let i = 0; i < 50 && !audited.some((e) => e.op === 'notice-script'); i++) await new Promise((r) => setTimeout(r, 20));
      const rec = audited.find((e) => e.op === 'notice-script');
      assert.equal(rec?.verdict, 'error', JSON.stringify(audited));
      assert.match(rec.detail, /^notice_script refused: a separate runner user is Linux only; macOS runs Mode A/);
      assert.equal(existsSync(marker), false);
      assert.equal(isRunnerUidPoisoned(65534), false);
      await core.shutdown?.();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('socket client timeout is an overall deadline: a peer that drips bytes cannot hold a request open', async () => {
  const timers = [];
  await withSocketServer((req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.write('{"ok":true,"pad":"');
    timers.push(setInterval(() => res.write('x'), 100));
  }, async (sock) => {
    const t0 = Date.now();
    await assert.rejects(adminSocketRequest({ socketPath: sock, method: 'GET', path: '/drip', timeoutMs: 500 }), /admin socket request timed out/);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 2000, `took ${elapsed} ms`);
    await assert.rejects(new BrokerSocketClient({ socketPath: sock, timeoutMs: 500 }).request('GET', '/drip'), /secrets broker socket timed out/);
  }).finally(() => timers.forEach(clearInterval));
});
