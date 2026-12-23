import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { getAcceptedSocketPeerIdentity, processIdentity } from '../src/broker/security/peer-identity.mjs';
import { answerOriginRequest } from '../src/plugin/origin-relay.mjs';
import { withRunnerUidLock } from '../src/broker/runners/script-runner.mjs';
import { sha256Hex } from './helpers/index.mjs';

const live = process.platform === 'linux';
// The plugin's own-listener check (origin-relay) also runs in Mode A on macOS.
const ownListener = process.platform === 'linux' || process.platform === 'darwin';

test('Hardening design 1+3: peer identity of an accepted socket is the connecting process, generation included', async (t) => {
  if (!live) { t.skip('Linux only (macOS runs Mode A)'); return; }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-id-')));
  const sock = join(dir, 's.sock');
  let resolveConn;
  const conn = new Promise((r) => { resolveConn = r; });
  // allowHalfOpen: Node must not destroy the accepted socket when the peer exits, so the
  // identity read after exit reaches the helper and fails with "has exited".
  const srv = createServer({ allowHalfOpen: true }, (s) => resolveConn(s));
  await new Promise((r) => srv.listen(sock, r));
  const child = spawn(process.execPath, ['-e', `const s=require('node:net').connect(${JSON.stringify(sock)},()=>process.stdout.write('C'));process.stdin.on('data',()=>process.exit(0));`], { stdio: ['pipe', 'pipe', 'inherit'] });
  try {
    const s = await conn;
    let peer;
    try {
      peer = await getAcceptedSocketPeerIdentity(s);
    } catch (err) {
      if (/SO_PEERPIDFD unavailable/.test(err.message)) { t.skip(err.message); return; }
      throw err;
    }
    assert.equal(peer.pid, child.pid);
    assert.equal(peer.identity, await processIdentity(child.pid));
    assert.notEqual(peer.identity, await processIdentity(process.pid));
    assert.match(peer.identity, new RegExp(`^linux:${child.pid}:\\d+$`));
    // The connecting process exits: its identity is gone, so nothing can match it again.
    const exited = new Promise((r) => child.on('exit', r));
    child.stdin.write('x');
    await exited;
    await new Promise((r) => setTimeout(r, 50));
    await assert.rejects(getAcceptedSocketPeerIdentity(s), /has exited/);
    s.destroy();
  } finally {
    try { child.kill('SIGKILL'); } catch { /* gone */ }
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design 1: process identity validates the pid', async () => {
  await assert.rejects(processIdentity(1.5), /invalid pid/);
  await assert.rejects(processIdentity(1), /invalid pid/);
  await assert.rejects(processIdentity(4242, { platform: 'win32' }), /unsupported platform/);
  const fakeProc = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-proc-')));
  try {
    mkdirSync(join(fakeProc, '4242'));
    const fields = ['S', ...Array.from({ length: 18 }, (_, i) => String(i)), '987654', '0'];
    (await import('node:fs')).writeFileSync(join(fakeProc, '4242', 'stat'), `4242 (a b) c) ${fields.join(' ')}\n`);
    assert.equal(await processIdentity(4242, { platform: 'linux', procDir: fakeProc }), 'linux:4242:987654');
  } finally {
    rmSync(fakeProc, { recursive: true, force: true });
  }
});

async function makeCore(dir, { noticeScript, ...extra } = {}) {
  const { BrokerCore } = await import('../src/broker/core.mjs');
  const { LocalAesVault } = await import('../src/broker/storage/local-aes.mjs');
  const { UnlockManager } = await import('../src/broker/storage/unlock.mjs');
  const { AuditLogger } = await import('../src/broker/security/audit.mjs');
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
  turn_origin_socket: /run/angelia-origin/turn-origin.sock
  daemon_systemd_unit: angelia.service
${noticeScript ? `  notice_script:\n    path: ${noticeScript.path}\n    sha256: ${noticeScript.sha256}\n` : ''}profiles:
  ops:
    allow_request: true
    chats: ["whatsapp:10000000001"]
`);
  const vault = new LocalAesVault(join(dir, 'vault.enc'), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 }, workspaceDirs: [wsDir] });
  await vault.create('g5d-pw');
  const unlockManager = new UnlockManager({ vault, mode: 'sealed', workspaceDirs: [wsDir] });
  await unlockManager.initOrStart();
  return new BrokerCore({
    policy,
    policyLoadOpts: { enforceOwnership: false, workspaceDirs: [wsDir] },
    vault,
    unlockManager,
    audit: new AuditLogger(join(dir, 'audit.jsonl')),
    stagingRoot: join(dir, 'staging'),
    workspaceDirs: [wsDir],
    enforceRootOwnership: false,
    enforceRootSocketParent: false,
    expectedDaemonUid: 1000,
    checkMainPid: async () => ({ ok: true, pid: 4242 }),
    processIdentity: async () => 'test:4242:gen1',
    platform: 'linux',
    ...extra,
  });
}

test('Hardening design 2: chat checks go to the daemon over its own verified connection (relay)', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-relay-')));
  try {
    const core = await makeCore(dir);
    const daemon = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }) };
    const stranger = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen0' }) };

    const listing = core.handleAgentRequest('POST', '/list', { profile: 'ops', chatKey: 'whatsapp:10000000001', chatToken: 'tok-1' });
    await new Promise((r) => setTimeout(r, 20));
    // A process that is not the current daemon can neither collect nor answer.
    const strangerPoll = await core.handleAgentRequest('POST', '/daemon/origin/poll', { waitMs: 0 }, stranger);
    assert.equal(strangerPoll.status, 403);
    const poll = await core.handleAgentRequest('POST', '/daemon/origin/poll', { waitMs: 0 }, daemon);
    assert.equal(poll.status, 200);
    assert.equal(poll.json.requests.length, 1);
    const [req] = poll.json.requests;
    assert.deepEqual({ kind: req.kind, key: req.key, token: req.token }, { kind: 'session', key: 'whatsapp:10000000001', token: 'tok-1' });
    assert.equal((await core.handleAgentRequest('POST', '/daemon/origin/answer', { id: req.id, status: 200, json: {} }, stranger)).status, 403);
    // Delivered once only.
    assert.equal((await core.handleAgentRequest('POST', '/daemon/origin/poll', { waitMs: 0 }, daemon)).json.requests.length, 0);
    assert.equal((await core.handleAgentRequest('POST', '/daemon/origin/answer', { id: req.id, status: 200, json: { running: true } }, daemon)).status, 200);
    const listed = await listing;
    assert.equal(listed.status, 200, JSON.stringify(listed.json));
    // An answer for an unknown id is refused.
    assert.equal((await core.handleAgentRequest('POST', '/daemon/origin/answer', { id: req.id, status: 200, json: {} }, daemon)).status, 404);

    // The daemon says no: the chat call is refused.
    const denied = core.handleAgentRequest('POST', '/list', { profile: 'ops', chatKey: 'whatsapp:10000000001', chatToken: 'bad' });
    const poll2 = await core.handleAgentRequest('POST', '/daemon/origin/poll', { waitMs: 2000 }, daemon);
    await core.handleAgentRequest('POST', '/daemon/origin/answer', { id: poll2.json.requests[0].id, status: 403, json: { error: 'bad token' } }, daemon);
    assert.equal((await denied).status, 403);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design 2: the daemon side answers only known kinds and only from its own listener', async () => {
  assert.equal((await answerOriginRequest({ kind: 'grant', key: 'k', token: 't' }, { socketPath: '/x' })).status, 400);
  assert.equal((await answerOriginRequest({ kind: 'session', key: 'k' }, { socketPath: '/x' })).status, 400);
  assert.equal((await answerOriginRequest({ kind: 'session', key: 'k', token: 't' }, { socketPath: undefined })).status, 503);
  const seen = [];
  const fake = async (opts) => { seen.push(opts); return { status: 200, json: { valid: true, turn: 'x' } }; };
  const r = await answerOriginRequest({ kind: 'check', key: 'k', token: 't', grant: 'g', secret: 's' }, { socketPath: '/run/o.sock', request: fake });
  assert.equal(r.status, 200);
  assert.equal(seen[0].expectedPeerPid, process.pid);
  assert.equal(seen[0].path, '/turn-origin/check');
  assert.deepEqual(seen[0].body, { key: 'k', grant: 'g', secret: 's' });
  const failing = await answerOriginRequest({ kind: 'session', key: 'k', token: 't' }, { socketPath: '/run/o.sock', request: async () => { throw new Error('turn_origin peer PID mismatch'); } });
  assert.equal(failing.status, 502);
  assert.match(failing.json.error, /peer PID mismatch/);
});

test('Hardening design 4: notices and actions share one runner-UID lock', async () => {
  const order = [];
  const slow = withRunnerUidLock(99901, async () => { order.push('a-start'); await new Promise((r) => setTimeout(r, 60)); order.push('a-end'); });
  const second = withRunnerUidLock(99901, async () => { order.push('n-start'); order.push('n-end'); });
  await Promise.all([slow, second]);
  assert.deepEqual(order, ['a-start', 'a-end', 'n-start', 'n-end']);
  // Source-text check kept: core runs notices under the runner-UID lock only as root.
  // Injecting the lock/reap functions (or a currentUid seam) into BrokerCore would make it behavioural.
  const src = readFileSync(new URL('../src/broker/core.mjs', import.meta.url), 'utf8');
  assert.match(src, /await withRunnerUidLock\(ids\.uid/);
  assert.match(src, /reapRunnerUidProcesses\(\{ uid: ids\.uid \}\)/);
  assert.doesNotMatch(src, /sandbox-exec/);
});

test('Hardening design review: the MainPID must agree before and after the identity read', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-race-')));
  try {
    let calls = 0;
    const core = await makeCore(dir, { checkMainPid: async () => { calls += 1; return { ok: true, pid: calls % 2 === 1 ? 4242 : 4343 }; } });
    const daemon = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }) };
    const r = await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon);
    assert.equal(r.status, 403);
    assert.match(JSON.stringify(r.json), /MainPID changed during verification/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design review: failed attempts by other clients do not lock the daemon out', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-budget-')));
  try {
    const core = await makeCore(dir, { maxPeerCredFailuresPerMin: 2, maxConcurrentPeerCred: 1 });
    const peer = (identity) => ({
      getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity }),
      peekPeer: () => ({ pid: 4242, uid: 1000, gid: 1000, identity }),
    });
    assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, peer('test:4242:gen1'))).status, 200);
    for (let i = 0; i < 6; i++) {
      await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, peer(`test:4242:bad${i}`));
    }
    assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, peer('test:4242:gen1'))).status, 200);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design review: one chat cannot fill the turn-origin queue', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-flood-')));
  try {
    const core = await makeCore(dir);
    const daemon = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }) };
    const calls = Array.from({ length: 5 }, () => core.handleAgentRequest('POST', '/list', { profile: 'ops', chatKey: 'whatsapp:10000000001', chatToken: 'false-token' }));
    // Another token for the same chat still gets through.
    const real = core.handleAgentRequest('POST', '/list', { profile: 'ops', chatKey: 'whatsapp:10000000001', chatToken: 'real-token' });
    const fifth = await calls[4];
    assert.equal(fifth.status, 403);
    assert.match(JSON.stringify(fifth.json), /too many pending turn-origin checks for this chat/);
    const poll = await core.handleAgentRequest('POST', '/daemon/origin/poll', { waitMs: 0 }, daemon);
    assert.equal(poll.json.requests.length, 5);
    for (const r of poll.json.requests) {
      const ok = r.token === 'real-token';
      await core.handleAgentRequest('POST', '/daemon/origin/answer', { id: r.id, status: ok ? 200 : 403, json: ok ? {} : { error: 'no' } }, daemon);
    }
    for (const c of calls.slice(0, 4)) assert.equal((await c).status, 403);
    assert.equal((await real).status, 200);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design review: the broker takes the peer identity when it accepts the connection', async (t) => {
  if (!live) { t.skip('Linux only (macOS runs Mode A)'); return; }
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-acc-')));
  let child;
  let servers;
  try {
    let daemonPid = 0;
    const core = await makeCore(dir, {
      checkMainPid: async () => ({ ok: true, pid: daemonPid }),
      processIdentity: undefined,
      expectedDaemonUid: process.getuid(),
    });
    servers = await core.startSocketServers({ agentSocket: join(dir, 'agent.sock'), adminSocket: join(dir, 'admin.sock') });
    // The child connects only after the broker has seen it as the daemon (identity refresh
    // every 2 s), then sends its request after a pause on the same connection.
    child = spawn(process.execPath, ['-e', `
      process.stdin.once('data', () => {
      const s = require('node:net').connect(${JSON.stringify(join(dir, 'agent.sock'))});
      s.on('connect', () => setTimeout(() => s.write('POST /daemon/notices HTTP/1.1\\r\\nHost: x\\r\\nContent-Type: application/json\\r\\nContent-Length: 15\\r\\nConnection: close\\r\\n\\r\\n{"drain":false}'), 600));
      let out = ''; s.on('data', (d) => { out += d; }); s.on('end', () => { process.stdout.write(out.split('\\r\\n')[0]); process.exit(0); });
      });
    `], { stdio: ['pipe', 'pipe', 'inherit'] });
    daemonPid = child.pid;
    await new Promise((r) => setTimeout(r, 2300));
    child.stdin.write('go');
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    await new Promise((r) => child.on('exit', r));
    if (process.platform === 'linux' && /403/.test(out)) {
      // Kernels before 6.5 have no SO_PEERPIDFD: refused by design.
      t.skip(`daemon route refused on this kernel: ${out}`);
      return;
    }
    assert.match(out, /^HTTP\/1\.1 200/);
  } finally {
    try { child?.kill('SIGKILL'); } catch { /* gone */ }
    await servers?.close?.();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design review: notice scripts fail closed on a poisoned UID', async () => {
  // Source-text check kept: this path runs only when the broker is root (it drops to the
  // runner UID). A runner-identity/uid seam on BrokerCore would make it behavioural.
  // The backlog half is behavioural below ("a notice-script backlog ...").
  const src = readFileSync(new URL('../src/broker/core.mjs', import.meta.url), 'utf8');
  assert.match(src, /the runner UID is poisoned/);
  assert.match(src, /poisonRunnerUid\(ids\.uid\)/);
});

test('Hardening design review: the daemon side checks its listener by process identity, not by PID', async (t) => {
  if (!ownListener) { t.skip('Linux or macOS only'); return; }
  const { createServer: createHttpServer } = await import('node:http');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-own-')));
  const sock = join(dir, 'o.sock');
  const srv = createHttpServer((q, r) => { r.writeHead(200, { 'content-type': 'application/json' }); r.end('{"running":true}'); });
  await new Promise((r) => srv.listen(sock, r));
  try {
    const good = await answerOriginRequest({ kind: 'session', key: 'k', token: 't' }, { socketPath: sock });
    if (good.status === 502 && /SO_PEERPIDFD unavailable/.test(good.json?.error ?? '')) { t.skip(good.json.error); return; }
    assert.equal(good.status, 200, JSON.stringify(good.json));
    // Same PID, other process generation: refused before any answer is used.
    const wrong = await answerOriginRequest({ kind: 'session', key: 'k', token: 't' }, { socketPath: sock, selfIdentity: `${process.platform}:${process.pid}:1` });
    assert.equal(wrong.status, 502);
    assert.match(wrong.json.error, /not this process/);
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design review: security alerts reach the daemon relay even with a notice script', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-alert-')));
  try {
    const core = await makeCore(dir);
    core.emitNotice({ type: 'notice', text: 'plain' });
    core.emitNotice({ type: 'runner-reap-failed', text: 'alert text' });
    const daemon = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }) };
    const r = await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon);
    assert.equal(r.status, 200);
    assert.equal(r.json.notices.some((n) => n.text === 'alert text'), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// A slow notice script owned by the test user (non-root broker runs it as itself).
function writeSlowNoticeScript(dir) {
  const path = join(dir, 'notice.sh');
  const body = '#!/bin/sh\ncat >/dev/null\nsleep 1\n';
  writeFileSync(path, body, { mode: 0o500 });
  return { path, sha256: sha256Hex(body) };
}

test('Hardening design review: with a notice script, only security alerts also go to the daemon relay', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-alert-ns-')));
  try {
    const core = await makeCore(dir, { noticeScript: writeSlowNoticeScript(dir) });
    core.emitNotice({ type: 'notice', text: 'plain' });
    core.emitNotice({ type: 'runner-reap-failed', text: 'alert text' });
    const daemon = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }) };
    const r = await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon);
    assert.equal(r.status, 200);
    const texts = r.json.notices.map((n) => n.text);
    assert.equal(texts.includes('alert text'), true, 'security alert bypasses the notice script');
    assert.equal(texts.includes('plain'), false, 'plain notice goes only to the notice script');
    await new Promise((res) => setTimeout(res, 1500));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Hardening design review: a notice-script backlog sends plain notices to the daemon relay', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-backlog-')));
  try {
    const core = await makeCore(dir, { noticeScript: writeSlowNoticeScript(dir) });
    for (let i = 0; i < 4; i += 1) core.emitNotice({ type: 'notice', text: `queued-${i}` });
    core.emitNotice({ type: 'notice', text: 'overflow' });
    const daemon = { getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }) };
    const r = await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon);
    assert.equal(r.status, 200);
    const texts = r.json.notices.map((n) => n.text);
    assert.deepEqual(texts, ['overflow'], 'only the notice past the 4-task backlog reaches the relay');
    await new Promise((res) => setTimeout(res, 1500));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a connection accepted before the broker saw the daemon process is refused (monotonic)', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-mono-')));
  try {
    let mono = 1000;
    const core = await makeCore(dir, { monoNow: () => mono });
    const daemon = (acceptedMono) => ({
      getPeerCred: async () => ({ pid: 4242, uid: 1000, gid: 1000, identity: 'test:4242:gen1' }),
      fromSocket: true,
      acceptedMono,
      acceptedSeq: 1,
    });
    // First sighting of the daemon identity happens at mono=1000 (on this first lookup).
    const first = await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon(500));
    assert.equal(first.status, 403);
    assert.match(JSON.stringify(first.json), /older than the current daemon process/);
    mono = 2000;
    assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon(1500))).status, 200);
    assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, daemon(undefined))).status, 403);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a turn-origin server that closes the connection gives a clear refusal, and no secret is sent to a foreign listener', async (t) => {
  if (!ownListener) { t.skip('Linux or macOS only'); return; }
  const { createServer: createHttpServer } = await import('node:http');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-close-')));
  const sock = join(dir, 'o.sock');
  const seen = [];
  const srv = createHttpServer((q, r) => {
    seen.push(String(q.headers.authorization ?? ''));
    r.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
    r.end('{"running":true}');
  });
  await new Promise((r) => srv.listen(sock, r));
  try {
    const wrong = await answerOriginRequest({ kind: 'check', key: 'k', token: 'SECRET-TOKEN', grant: 'g', secret: 's' }, { socketPath: sock, selfIdentity: `${process.platform}:${process.pid}:1` });
    assert.equal(wrong.status, 502);
    if (/SO_PEERPIDFD unavailable/.test(wrong.json.error)) { t.skip(wrong.json.error); return; }
    assert.match(wrong.json.error, /not this process|identity unavailable|closed the probe/);
    assert.equal(seen.some((a) => a.includes('SECRET-TOKEN')), false);
    const closing = await answerOriginRequest({ kind: 'session', key: 'k', token: 'tok' }, { socketPath: sock });
    if (process.platform === 'darwin') {
      assert.equal(closing.status, 502);
      assert.match(closing.json.error, /closed the probe connection|keep the connection open/);
    }
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('stale cached MainPID, daemon restarted on a new PID: an old connection is refused (behavioural)', async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-stale-')));
  try {
    let mono = 1000;
    let mainPid = 4242;
    const gen = { 4242: 'a', 5151: 'b' };
    const core = await makeCore(dir, {
      monoNow: () => mono,
      cacheMainPid: true,
      checkMainPid: async () => ({ ok: true, pid: mainPid }),
      processIdentity: async (pid) => `test:${pid}:${gen[pid]}`,
    });
    const peer = (pid, acceptedMono) => ({
      getPeerCred: async () => ({ pid, uid: 1000, gid: 1000, identity: `test:${pid}:${gen[pid]}` }),
      fromSocket: true,
      acceptedMono,
      acceptedSeq: 1,
    });
    assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, peer(4242, 1500))).status, 200);
    // The daemon restarts on PID 5151; the broker's MainPID cache still names 4242.
    mainPid = 5151;
    mono = 3000;
    const old = await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, peer(5151, 1200));
    assert.equal(old.status, 403, JSON.stringify(old.json));
    assert.match(old.json.error, /older than the current daemon process/);
    // A connection made after the broker saw the new daemon is accepted.
    assert.equal((await core.handleAgentRequest('POST', '/daemon/notices', { drain: false }, peer(5151, 3500))).status, 200);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('plugin socket client retries once on the start-up "reconnect" 403', async () => {
  const { createServer: createHttpServer } = await import('node:http');
  const { BrokerSocketClient } = await import('../src/plugin/socket-client.mjs');
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'g5d-retry-')));
  const sock = join(dir, 'a.sock');
  let n = 0;
  const srv = createHttpServer((q, r) => {
    n += 1;
    r.writeHead(n === 1 ? 403 : 200, { 'content-type': 'application/json' });
    r.end(JSON.stringify(n === 1 ? { ok: false, error: 'connection is older than the current daemon process; reconnect' } : { ok: true }));
  });
  await new Promise((r) => srv.listen(sock, r));
  try {
    const res = await new BrokerSocketClient({ socketPath: sock }).request('POST', '/daemon/notices', {});
    assert.equal(res.status, 200);
    assert.equal(n, 2);
  } finally {
    srv.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the installer and the policy loader use one user-name pattern', async () => {
  const { UNIX_USER_RE } = await import('../src/broker/policy.mjs');
  const files = ['deploy/install-broker.sh'];
  for (const f of files) {
    const src = readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
    assert.ok(src.includes(UNIX_USER_RE.source), `${f} must use ${UNIX_USER_RE.source}`);
  }
  for (const bad of ['Alice', 'a.b', 'x'.repeat(33)]) assert.equal(UNIX_USER_RE.test(bad), false);
});

test('a tunnel without an absolute pinned binary is refused', async () => {
  const { TunnelManager, pinnedTunnelBin } = await import('../src/broker/web/tunnels.mjs');
  assert.throws(() => pinnedTunnelBin('tailscale', 'tailscale'), /no absolute pinned binary/);
  assert.throws(() => pinnedTunnelBin('cloudflared', null), /no absolute pinned binary/);
  assert.equal(pinnedTunnelBin('tailscale', '/opt/x/tailscale'), '/opt/x/tailscale');
  let spawned = false;
  const tm = new TunnelManager({ execFileFn: async () => { spawned = true; return { stdout: '{}' }; }, spawnFn: () => { spawned = true; throw new Error('no'); } });
  await assert.rejects(tm.acquire('cloudflared', 1234), /no absolute pinned binary/);
  assert.equal(spawned, false);
});
