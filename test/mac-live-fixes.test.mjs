import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { registerWithTestOverridesForTests, formatMissingSecretsLines } from '../src/plugin/index.mjs';
import { checkSecretsConfig, findScopedSecretsConfigIssues } from '../src/plugin/checks.mjs';
import { BrokerPollBackoff, DROP_LINK_MASK, DROP_LINK_WARNING, DropLinkRegistry } from '../src/plugin/drop-guard.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { encryptDropSubmission, normalizeLoginUrl, normalizeOtpInput } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { renderDropPageHtml } from '../src/broker/web/drop-page.mjs';
import { parseDropUrl } from './helpers/index.mjs';

const KDBX_FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };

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
        resolveReq({ status: res.statusCode, text, json });
      });
    });
    req.on('error', rejectReq);
    if (body !== undefined) req.end(body);
    else req.end();
  });
}


async function submitDrop(url, secret, extra = {}) {
  const p = parseDropUrl(url);
  return rawHttp({
    port: p.port,
    method: 'POST',
    path: `/d/${p.dropId}/submit`,
    headers: { host: p.host, 'content-type': 'application/json' },
    body: JSON.stringify(await encryptDropSubmission({ ...p, secret, ...extra })),
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, ms = 3_000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    if (fn()) return;
    await sleep(20);
  }
  assert.fail('condition not met in time');
}

test('secrets settings only in a profile or route block are a clear config error', async () => {
  const cfg = {
    plugins: { secrets: { enabled: true, config: { mode: 'broker' } } },
    profiles: {
      angelia: { plugins: { secrets: { mode: 'local', policy_path: '/x/policy.yaml', owners: ['whatsapp:1'] } } },
      same: { plugins: { secrets: { mode: 'broker' } } },
      on: { plugins: { secrets: true } },
    },
    routes: [{ platform: 'whatsapp', chat: 'g1', profile: 'same', plugins: { secrets: { local_dir: '/tmp/x' } } }],
  };
  const issues = findScopedSecretsConfigIssues(cfg);
  assert.equal(issues.length, 3);
  assert.match(issues[0], /profiles\.angelia\.plugins\.secrets sets secrets "mode" = "local", but the instance block has "broker"/);
  assert.match(issues[1], /"policy_path".*not set/);
  assert.match(issues[2], /route whatsapp:g1 plugins\.secrets sets secrets "local_dir"/);
  // Per-chat keys such as owners are fine in a profile block; a matching value is fine.
  assert.equal(issues.some((i) => /owners|profiles\.same|profiles\.on/.test(i)), false);

  // A profile value equal to the default (mode broker) is no error even without an instance mode.
  assert.deepEqual(findScopedSecretsConfigIssues({ plugins: { secrets: true }, profiles: { p: { plugins: { secrets: { mode: 'broker' } } } } }), []);

  const checkIssues = await checkSecretsConfig(cfg, '/nonexistent-state', { mode: 'broker', agent_socket: '/nonexistent/agent.sock' }, { skipSocketCheck: true });
  assert.ok(checkIssues.some((i) => /one per daemon and reads only plugins\.secrets\.config/.test(i)));

  // Plugin start: logs the error, shows it in the status provider, and tells the owner once.
  const logs = [];
  const sent = [];
  let start = null;
  let stop = null;
  let statusProvider = null;
  const pluginCfg = { mode: 'broker', agent_socket: '/nonexistent-dir-t6/agent.sock', approval_chat: 'whatsapp:owner1', owners: ['whatsapp:owner1'] };
  registerWithTestOverridesForTests({
    features: ['private-paths', 'cli-call'],
    stateDir: '/nonexistent-state',
    cfg: { ...cfg, plugins: { secrets: { enabled: true, config: pluginCfg } } },
    config: pluginCfg,
    log: (l) => logs.push(l),
    onStart: (fn) => { start = fn; },
    onStop: (fn) => { stop = fn; },
    registerChatCommand: () => {},
    registerApiRoute: () => {},
    registerConfigChecker: () => {},
    registerTurnHook: () => {},
    registerStatusProvider: (fn) => { statusProvider = fn; },
  }, { pollBackoff: { baseMs: 10, maxMs: 40 } });
  assert.equal(logs.filter((l) => l.startsWith('secrets config error:')).length, 3);
  assert.equal(statusProvider().configErrors.length, 3);
  await start({ send: async (chat, text) => { sent.push({ chat, text }); } });
  await sleep(20);
  await stop();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].chat, 'whatsapp:owner1');
  assert.match(sent[0].text, /Secrets plugin config error \(running with the instance block only, mode "broker"\)/);
});

test('broker poll backs off exponentially (cap 5 min) and logs once per state change', async () => {
  const b = new BrokerPollBackoff();
  assert.equal(b.nextDelayMs(), 3_000);
  const delays = [];
  const logs = [];
  for (let i = 0; i < 10; i++) {
    const r = b.record(false, 'ENOENT');
    delays.push(r.delayMs);
    if (r.logLine) logs.push(r.logLine);
  }
  assert.deepEqual(delays, [3_000, 6_000, 12_000, 24_000, 48_000, 96_000, 192_000, 300_000, 300_000, 300_000]);
  assert.equal(logs.length, 1);
  assert.match(logs[0], /unreachable \(ENOENT\)/);
  // A different error class is a state change; the same class with new text is not.
  assert.ok(b.record(false, 'connect EACCES /a', 'EACCES').logLine);
  assert.equal(b.record(false, 'connect EACCES /b', 'EACCES').logLine, null);
  // Log text is bounded and on one line.
  const noisy = new BrokerPollBackoff();
  const line = noisy.record(false, `bad\nline${'x'.repeat(5000)}`).logLine;
  assert.ok(!line.includes('\n'));
  assert.ok(line.length < 400);
  const up = b.record(true);
  assert.match(up.logLine, /reachable again after 12 failed poll/);
  assert.equal(up.delayMs, 3_000);
  assert.equal(b.record(true).logLine, null);

  // Plugin in broker mode with no socket: one log line, not one per poll.
  const logs2 = [];
  let start = null;
  let stop = null;
  const pluginCfg = { mode: 'broker', agent_socket: '/nonexistent-dir-t6b/agent.sock' };
  registerWithTestOverridesForTests({
    features: ['private-paths', 'cli-call'],
    stateDir: '/nonexistent-state',
    cfg: { plugins: { secrets: { enabled: true, config: pluginCfg } }, profiles: {} },
    config: pluginCfg,
    log: (l) => logs2.push(l),
    onStart: (fn) => { start = fn; },
    onStop: (fn) => { stop = fn; },
    registerChatCommand: () => {},
    registerApiRoute: () => {},
    registerConfigChecker: () => {},
    registerTurnHook: () => {},
    registerStatusProvider: () => {},
  }, { pollBackoff: { baseMs: 5, maxMs: 20 } });
  await start({ send: async () => {} });
  await sleep(300);
  await stop();
  const unreachable = logs2.filter((l) => /unreachable/.test(l));
  assert.equal(unreachable.length, 1, JSON.stringify(logs2));
  assert.equal(logs2.filter((l) => /notice poll failed/.test(l)).length, 0);
});

test('DropLinkRegistry: linear scan, bypass forms, masking, residual, expiry', () => {
  let now = 1_000;
  const reg = new DropLinkRegistry({ now: () => now });
  const pathId = 'a'.repeat(64);
  const k = 'K'.repeat(87);
  const t = `${'T'.repeat(20)}_-${'x'.repeat(21)}`;
  assert.equal(t.length, 43);
  const url = `https://mac.tail.ts.net:8443/d/${pathId}#k=${k}&t=${t}&m=set&l=X`;
  assert.equal(reg.track({ url, id: '0123456789abcdef', expiresAt: 5_000, target: 'X', ownerChat: { key: 'whatsapp:o' } }), true);
  assert.equal(reg.track({ url: 'https://x/no-drop', id: '0123456789abcdef', expiresAt: 5_000 }), false);
  const other = `http://127.0.0.1:9/d/${'b'.repeat(64)}`;
  const r = reg.scan(`look ${url} and ${url.split('#')[0]} and ${other}.`);
  assert.deepEqual(r.tracked.map((e) => e.id), ['0123456789abcdef']);
  assert.deepEqual(r.candidates, [pathId, 'b'.repeat(64)]);
  assert.equal(r.changed, true);
  assert.equal(r.residual, false);
  assert.doesNotMatch(r.masked, /\/d\/[0-9a-f]{64}|#k=|&t=/);
  assert.equal(r.masked, `look ${DROP_LINK_MASK} and ${DROP_LINK_MASK} and ${DROP_LINK_MASK}`);

  const bypasses = {
    upper: url.toUpperCase().replace('HTTPS', 'https'),
    percent: `https://h/x%2Fd%2F${pathId}`,
    bareId: `id ${pathId} ok`,
    fragmentOnly: `#k=${k}&t=${t}`,
    tokenOnly: `see t=${t} please`,
    zeroWidth: `https://h/d/${pathId.slice(0, 30)}\u200b${pathId.slice(30)}`,
    lineWrap: `https://h/d/${pathId.slice(0, 30)}\n${pathId.slice(30)}#k=${k}`,
    spaced: `https://h/d/${pathId.slice(0, 32)} ${pathId.slice(32)}`,
  };
  for (const [name, text] of Object.entries(bypasses)) {
    const res = reg.scan(text);
    assert.equal(res.tracked.length, 1, `${name}: not detected`);
    assert.equal(res.candidates[0], pathId, name);
    // Either cut out cleanly or flagged so the turn is cancelled.
    const compact = res.masked.normalize('NFKC').replace(/[\p{Cf}\s]+/gu, '');
    const clean = !/[0-9a-f]{64}/i.test(compact) && !compact.includes(t) && !compact.includes(k);
    assert.ok(clean || res.residual, `${name}: leaked ${res.masked}`);
  }
  assert.equal(reg.scan(bypasses.zeroWidth).residual, true);
  assert.equal(reg.scan(bypasses.bareId).masked, `id ${DROP_LINK_MASK} ok`);
  assert.equal(reg.scan('no links here').changed, false);
  // Other links' t=/k= values stay; a bare sha256 is not sent to the broker.
  const signed = `https://cdn.test/f?x=1&t=${'e'.repeat(60)} and k=${'B'.repeat(90)}`;
  assert.equal(reg.scan(signed).changed, false);
  assert.deepEqual(reg.scan(`digest ${'c'.repeat(64)}`).candidates, []);
  // An untracked drop path split by an invisible character cannot be cut out: residual.
  const untrackedSplit = reg.scan(`https://h/d/${'d'.repeat(30)}\u200b${'d'.repeat(34)}#k=x`);
  assert.equal(untrackedSplit.residual, true);
  assert.equal(untrackedSplit.sawPath, true);
  assert.equal(reg.scan('no links here').candidates.length, 0);

  // Linear time on hostile input (the old `\S*` pattern took ~30 s on 200 KB).
  for (const big of ['a'.repeat(200_000), '/d/'.repeat(70_000), `/d${'/'.repeat(200_000)}`, `/d/${'a'.repeat(63)}g`.repeat(3_000), `&t=${'x'.repeat(39)}`.repeat(5_000)]) {
    const t0 = Date.now();
    reg.scan(big);
    assert.ok(Date.now() - t0 < 1_500, `slow scan on ${big.slice(0, 10)}...`);
  }

  now = 6_000;
  assert.equal(reg.scan(url).tracked.length, 0);
  assert.equal(reg.size, 0);
});

test('local mode: leak guard cancels and masks, /secret status names missing secrets, login form refused on local-aes', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t6-'));
  let stop = null;
  try {
    const scriptsDir = join(dir, 'scripts');
    mkdirSync(scriptsDir, { recursive: true, mode: 0o700 });
    const echoScript = '#!/bin/sh\necho ok\n';
    const echoScriptPath = join(scriptsDir, 'echo.sh');
    writeFileSync(echoScriptPath, echoScript, { mode: 0o700 });
    const echoHash = createHash('sha256').update(echoScript).digest('hex');
    const policyPath = join(dir, 'policy.yaml');
    writeFileSync(policyPath, `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: local-aes
  path: ${join(dir, 'vault.enc')}
  unlock: sealed
transport:
  drop_default: localhost
actions:
  echo-test:
    script: ${echoScriptPath}
    sha256: ${echoHash}
    secrets: [TEST_KEY, OTHER_KEY]
    inject: fd
    allow_args: []
    approval: auto
profiles:
  ops:
    allow_secrets: [TEST_KEY]
    allow_actions: [echo-test]
`);
    const replies = [];
    const sent = [];
    const logs = [];
    const commands = [];
    const hooks = [];
    const events = [];
    let start = null;
    const cfg = {
      defaults: { private_paths: [join(dir, '/**')], handoff: 'whatsapp:owner1' },
      turn_origin: { owners: ['whatsapp:owner1'] },
      routes: [{ platform: 'whatsapp', chat: 'ops-chat', profile: 'ops' }],
      profiles: { ops: { backend: 'claude-code', sandbox: true } },
    };
    const pluginCfg = { mode: 'local', policy_path: policyPath, local_dir: join(dir, 'state'), approval_chat: 'whatsapp:owner1' };
    registerWithTestOverridesForTests({
      features: ['private-paths', 'cli-call'],
      stateDir: join(dir, 'angelia-state'),
      cfg,
      config: pluginCfg,
      log: (l) => logs.push(l),
      onStart: (fn) => { start = fn; },
      onStop: (fn) => { stop = fn; },
      registerChatCommand: (c) => commands.push(c),
      registerApiRoute: () => {},
      registerConfigChecker: () => {},
      registerStatusProvider: () => {},
      registerTurnHook: (h) => hooks.push(h),
      onEvent: (fn) => events.push(fn),
    });
    await start({ send: async (chat, text) => { sent.push({ chat, text }); } });
    assert.equal(hooks.length, 1);
    const secret = commands.find((c) => c.name === 'secret');
    const dm = (args) => ({
      key: 'whatsapp:owner1',
      inbound: { platform: 'whatsapp', sender: 'owner1', chat: 'owner1', isGroup: false },
      args,
      config: pluginCfg,
      reply: async (text) => { replies.push(text); },
    });

    // Locked: status says so and names nothing.
    await secret.run(dm('status'));
    assert.match(replies.at(-1), /Pinned-action secrets: not checked while the vault is locked/);

    await new LocalAesVault(join(dir, 'vault.enc'), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 } }).create('sealed-pass-t6');
    // Unlock through the drop (its reply carries the warning line too).
    await secret.run(dm('unlock via:localhost'));
    const unlockLines = replies.at(-1).split('\n');
    assert.equal(unlockLines[2], DROP_LINK_WARNING);
    assert.equal((await submitDrop(unlockLines[1], 'sealed-pass-t6')).status, 200);

    // names of missing secrets for pinned actions, never values.
    await secret.run(dm('status'));
    assert.match(replies.at(-1), /unlocked/);
    assert.match(replies.at(-1), /^echo-test needs TEST_KEY: missing$/m);
    assert.match(replies.at(-1), /^echo-test needs OTHER_KEY: missing$/m);

    await secret.run(dm('set TEST_KEY'));
    const setLines = replies.at(-1).split('\n');
    assert.match(setLines[0], /One-time drop to set "TEST_KEY"/);
    assert.equal(setLines[2], DROP_LINK_WARNING);
    assert.equal((await submitDrop(setLines[1], 'test-key-value-t6')).status, 200);
    // The owner replies to the used drop message: a note, not a security alarm.
    await hooks[0].beforeTurn({ key: 'whatsapp:owner1', profileName: 'ops', text: `> ${setLines[1]}\nthanks`, config: pluginCfg });
    await waitFor(() => sent.some((m) => m.text.startsWith('Note: a used secrets drop link')));
    assert.match(sent.find((m) => m.text.startsWith('Note: a used')).text, /for "TEST_KEY": already used/);
    assert.equal(sent.some((m) => /SECURITY/.test(m.text)), false);
    await secret.run(dm('status'));
    assert.doesNotMatch(replies.at(-1), /TEST_KEY: missing/);
    assert.match(replies.at(-1), /echo-test needs OTHER_KEY: missing/);
    assert.doesNotMatch(replies.join('\n'), /test-key-value-t6/);

    // the owner pastes a live link into a group chat.
    await secret.run(dm('set OTHER_KEY'));
    const leakedUrl = replies.at(-1).split('\n')[1];
    const leakText = `[whatsapp group ops-chat · Alice]\ncan you open this? ${leakedUrl} thanks`;
    const res = await hooks[0].beforeTurn({ key: 'whatsapp:ops-chat', profileName: 'ops', text: leakText, config: pluginCfg });
    assert.ok(res?.prompt);
    assert.doesNotMatch(res.prompt, /\/d\/[0-9a-f]{64}/);
    assert.doesNotMatch(res.prompt, /#k=/);
    assert.match(res.prompt, /^\[whatsapp group ops-chat · Alice\]\ncan you open this\? \[secret drop link removed\] thanks$/);
    // The cancel runs after the hook returned (never awaited by the turn).
    await waitFor(() => sent.some((m) => /SECURITY: a one-time secrets drop link/.test(m.text)));
    const notice = sent.find((m) => /SECURITY: a one-time secrets drop link/.test(m.text));
    assert.ok(notice, JSON.stringify(sent));
    assert.equal(notice.chat, 'whatsapp:owner1');
    assert.match(notice.text, /for "OTHER_KEY"/);
    assert.match(notice.text, /appeared in a message in chat whatsapp:ops-chat/);
    assert.match(notice.text, /cancelled, the link no longer works/);
    assert.doesNotMatch(notice.text, /\/d\/[0-9a-f]{64}|#k=/);
    // The leaked link is dead.
    const late = await submitDrop(leakedUrl, 'should-not-store').catch((err) => ({ status: 0, err }));
    assert.notEqual(late.status, 200);
    await secret.run(dm('status'));
    assert.match(replies.at(-1), /echo-test needs OTHER_KEY: missing/);
    // A second sighting masks again but does not cancel or notify twice.
    const sentBefore = sent.length;
    const res2 = await hooks[0].beforeTurn({ key: 'whatsapp:ops-chat', profileName: 'ops', text: leakText, config: pluginCfg });
    assert.ok(res2?.prompt);
    await sleep(100);
    assert.equal(sent.length, sentBefore);

    // A message typed into a running turn (midturn) gets no beforeTurn: the chat event cancels it.
    await secret.run(dm('set MID_KEY'));
    const midUrl = replies.at(-1).split('\n')[1];
    assert.equal(events.length, 1);
    events[0]({ key: 'whatsapp:ops-chat', at: new Date().toISOString(), type: 'turn', turn: 't2', text: `here ${midUrl}`, sender: 'x', surface: 'chat', queued: 0, into: 't1' });
    await waitFor(() => sent.some((m) => /for "MID_KEY": cancelled/.test(m.text)));
    assert.notEqual((await submitDrop(midUrl, 'nope').catch(() => ({ status: 0 }))).status, 200);
    // A split link that cannot be cut out cleanly cancels the turn (and the drop).
    await secret.run(dm('set RES_KEY'));
    const resUrl = replies.at(-1).split('\n')[1];
    const pid = new URL(resUrl).pathname.slice(3);
    const split = await hooks[0].beforeTurn({ key: 'whatsapp:ops-chat', profileName: 'ops', text: `x https://h/d/${pid.slice(0, 32)} ${pid.slice(32)}`, config: pluginCfg });
    assert.match(split?.cancel ?? '', /could not be cut out/);
    await waitFor(() => sent.some((m) => /for "RES_KEY": cancelled/.test(m.text)));
    // A plain turn event (not midturn) is left to beforeTurn.
    events[0]({ key: 'k', at: '', type: 'turn', turn: 't3', text: 'hi', sender: 'x', surface: 'chat', queued: 0 });
    // Plain text passes untouched.
    assert.equal(await hooks[0].beforeTurn({ key: 'whatsapp:ops-chat', profileName: 'ops', text: 'hello', config: pluginCfg }), undefined);
    assert.doesNotMatch(logs.join('\n'), /\/d\/[0-9a-f]{64}|#k=/);

    // login form on local-aes is refused clearly; bad extra word is a usage error.
    await secret.run(dm('set SITE_LOGIN login'));
    assert.match(replies.at(-1), /Set drop failed: login drops need the kdbx vault backend; local-aes stores only Password and Notes/);
    await secret.run(dm('set SITE_LOGIN banana'));
    assert.match(replies.at(-1), /^Usage: \/secret set <name> \[login\]/);
  } finally {
    await stop?.();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('/owner/action-secrets: owner only, names only, null while locked', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t6s-'));
  try {
    const vault = new LocalAesVault(join(dir, 'v.enc'), { kdf: { memory: 8192, passes: 1, parallelism: 1, tagLength: 32 } });
    await vault.create('pw-t6s');
    const script = '#!/bin/sh\necho hi\n';
    writeFileSync(join(dir, 'a.sh'), script, { mode: 0o700 });
    const policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
vault: { backend: local-aes, path: ${join(dir, 'v.enc')}, unlock: sealed }
actions:
  a1:
    script: ${join(dir, 'a.sh')}
    sha256: ${createHash('sha256').update(script).digest('hex')}
    secrets: [S1, S2#Notes]
    inject: fd
    approval: auto
`, { forbidGit: false, enforceOwnership: false });
    const broker = new BrokerCore({
      policy,
      vault,
      unlockManager: new UnlockManager({ vault, mode: 'sealed' }),
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    try {
      const denied = await broker.handleAgentRequest('POST', '/owner/action-secrets', { ownerId: 'whatsapp:intruder' });
      assert.equal(denied.status, 403);
      await vault.set('S1', Buffer.from('s1-value-xyz'));
      const ok = await broker.handleAgentRequest('POST', '/owner/action-secrets', { ownerId: 'whatsapp:owner1' });
      assert.equal(ok.status, 200);
      assert.deepEqual(ok.json.missing, [{ action: 'a1', secret: 'S2#Notes' }]);
      assert.doesNotMatch(JSON.stringify(ok.json), /s1-value-xyz/);
      assert.deepEqual(formatMissingSecretsLines(ok), ['a1 needs S2#Notes: missing']);
      vault.lock();
      const locked = await broker.handleAgentRequest('POST', '/owner/action-secrets', { ownerId: 'whatsapp:owner1' });
      assert.equal(locked.json.unlocked, false);
      assert.equal(locked.json.missing, null);
      assert.equal(locked.json.actionCount, undefined);
      // Rate limit: 30 a minute (2 used above).
      let last = null;
      for (let i = 0; i < 29; i++) last = await broker.handleAgentRequest('POST', '/owner/action-secrets', { ownerId: 'whatsapp:owner1' });
      assert.equal(last.status, 429);
      assert.deepEqual(formatMissingSecretsLines({ status: 404, json: { ok: false } }), ['Pinned-action secrets: not checked (this broker is older and has no /owner/action-secrets; upgrade it).']);
      assert.match(formatMissingSecretsLines({ status: 403, json: { ok: false, error: 'not an owner' } })[0], /not checked \(not an owner\)/);

      // cancel-leaked: cancels a drop the plugin never saw (admin CLI), owner only, bounded input.
      await vault.open('pw-t6s');
      const adm = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'set', target: 'ADM_K', transport: 'localhost' });
      assert.equal(adm.status, 200, JSON.stringify(adm.json));
      const admPath = new URL(adm.json.url).pathname.slice(3);
      assert.equal((await broker.handleAgentRequest('POST', '/owner/drop/cancel-leaked', { ownerId: 'whatsapp:intruder', pathIds: [admPath] })).status, 403);
      // No ownerId: the daemon-peer proof alone is enough (cancel is fail-safe).
      assert.equal((await broker.handleAgentRequest('POST', '/owner/drop/cancel-leaked', { pathIds: ['e'.repeat(64)] })).status, 200);
      assert.equal((await broker.handleAgentRequest('POST', '/owner/drop/cancel-leaked', { ownerId: 'whatsapp:owner1', pathIds: Array(17).fill(admPath) })).status, 400);
      assert.equal((await broker.handleAgentRequest('POST', '/owner/drop/cancel-leaked', { ownerId: 'whatsapp:owner1', pathIds: ['XYZ'] })).status, 400);
      const leak = await broker.handleAgentRequest('POST', '/owner/drop/cancel-leaked', { ownerId: 'whatsapp:owner1', pathIds: [admPath, 'f'.repeat(64)] });
      assert.equal(leak.status, 200);
      assert.deepEqual(leak.json.results.map((r) => [r.status, r.target ?? null]), [['cancelled', 'ADM_K'], ['not-active', null]]);
      assert.doesNotMatch(JSON.stringify(leak.json), /https?:|#k=/);
      const again = await broker.handleAgentRequest('POST', '/owner/drop/cancel-leaked', { ownerId: 'whatsapp:owner1', pathIds: [admPath] });
      assert.equal(again.json.results[0].status, 'not-active');
      assert.equal(again.json.results[0].reason, 'cancelled');
      assert.equal(again.json.results[0].target, 'ADM_K');
    } finally {
      await broker.shutdown();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('login drop on kdbx writes UserName, URL, Password and otp; zero values in audit', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t6k-'));
  try {
    const policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: kdbx
  path: ${join(dir, 'v.kdbx')}
  unlock: sealed
`, { forbidGit: false, enforceOwnership: false });
    const vault = createVaultFromPolicy(policy, { kdf: KDBX_FAST_KDF });
    await vault.create(Buffer.from('kdbx-pass-t6', 'utf8'));
    const auditPath = join(dir, 'audit.jsonl');
    const broker = new BrokerCore({
      policy,
      vault,
      unlockManager: new UnlockManager({ vault, mode: 'sealed' }),
      audit: new AuditLogger(auditPath),
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    try {
      const create = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'SITE_LOGIN', form: 'login', transport: 'localhost',
      });
      assert.equal(create.status, 200, JSON.stringify(create.json));
      assert.equal(create.json.form, 'login');
      assert.equal(parseDropUrl(create.json.url).form, 'login');
      const seed = 'JBSWY3DPEHPK3PXPJBSWY3DP';
      const sub = await submitDrop(create.json.url, 'hunter2-t6-pass', {
        notes: 'old note',
        login: { userName: 'alice@example.test', url: 'https://example.test/login', otp: seed.toLowerCase() },
      });
      assert.equal(sub.status, 200, sub.text);
      const info = vault.getEntryInfo('SITE_LOGIN');
      assert.equal(info.userName, 'alice@example.test');
      assert.equal(info.url, 'https://example.test/login');
      assert.equal(info.hasOtp, true);
      assert.equal(info.notes, 'old note');
      assert.equal(vault.getSecretFieldBuffer('SITE_LOGIN', 'Password').toString('utf8'), 'hunter2-t6-pass');
      const otp = vault.getSecretFieldBuffer('SITE_LOGIN', 'otp').toString('utf8');
      assert.match(otp, /^otpauth:\/\/totp\/Angelia:SITE_LOGIN\?secret=JBSWY3DPEHPK3PXPJBSWY3DP&issuer=Angelia$/);
      const auditText = readFileSync(auditPath, 'utf8');
      assert.match(auditText, /form=login fields=Password,UserName,URL,otp/);
      for (const v of ['hunter2-t6-pass', 'alice@example.test', 'example.test/login', seed, seed.toLowerCase()]) {
        assert.equal(auditText.includes(v), false, `audit leaked ${v}`);
      }

      // otpauth URI kept as typed; a bad seed is refused without echoing it.
      const c2 = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'SITE2', form: 'login', transport: 'localhost',
      });
      // Typing errors after a valid proof: 422, no failed-proof count, the drop is not burned.
      for (let i = 0; i < 6; i++) {
        const bad = await submitDrop(c2.json.url, 'pw2', { login: { otp: 'not!a!seed' } });
        assert.equal(bad.status, i === 0 ? 422 : bad.status);
        assert.ok(bad.status === 422 || bad.status === 429, `attempt ${i}: ${bad.status}`);
        assert.equal(bad.text.includes('not!a!seed'), false);
        if (bad.status === 429) await sleep(Number(bad.json?.retryAfterSeconds ?? 1) * 1000);
      }
      const badUrl = await submitDrop(c2.json.url, 'pw2', { login: { url: 'cmd://calc.exe' } });
      assert.ok(badUrl.status === 422 || badUrl.status === 429);
      assert.equal(vault.has('SITE2'), false);
      // Removing f=login from the link breaks decryption (form is bound into the AAD).
      const tampered = await submitDrop(c2.json.url, 'pw2', { form: null });
      assert.equal(tampered.status, 403);
      await sleep(1_100);
      const good = await submitDrop(c2.json.url, 'pw2', { login: { userName: 'u2' } });
      assert.equal(good.status, 200, good.text);
      assert.equal(vault.getEntryInfo('SITE2').userName, 'u2');

      // A login overwrite writes the whole login: fields left empty are removed.
      const c4 = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'set', target: 'SITE_LOGIN', form: 'login', transport: 'localhost' });
      assert.equal(c4.status, 200, JSON.stringify(c4.json));
      assert.equal((await submitDrop(c4.json.url, 'new-pass-t6', { login: { userName: 'alice2' } })).status, 200);
      const after = vault.getEntryInfo('SITE_LOGIN');
      assert.equal(after.userName, 'alice2');
      assert.equal(after.url, undefined);
      assert.equal(after.hasOtp, false);
      assert.equal(after.notes, undefined);
      assert.equal(vault.getSecretFieldBuffer('SITE_LOGIN', 'Password').toString('utf8'), 'new-pass-t6');

      // Login fields on a plain set drop are refused.
      const c3 = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'PLAIN', transport: 'localhost',
      });
      assert.equal(parseDropUrl(c3.json.url).form, null);
      const smuggled = await submitDrop(c3.json.url, 'pw3', { login: { userName: 'x' } });
      assert.notEqual(smuggled.status, 200);
      assert.equal(vault.has('PLAIN'), false);

      // form only on set drops, and only "login".
      const badForm = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'X1', form: 'card', transport: 'localhost',
      });
      assert.equal(badForm.status, 400);
      const overCloudflare = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'X1', form: 'login', transport: 'cloudflared',
      });
      assert.equal(overCloudflare.status, 403);
      assert.match(overCloudflare.json.error, /login form is not allowed over cloudflared.*via:tailscale/);
      const unlockForm = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'unlock', form: 'login', transport: 'localhost',
      });
      assert.equal(unlockForm.status, 400);
      await broker.handleAgentRequest('POST', '/owner/drop/cancel', { ownerId: 'whatsapp:owner1', all: true });
    } finally {
      await broker.shutdown();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('otp normalization and drop page login fields', () => {
  assert.equal(normalizeOtpInput('  ', 'N'), null);
  assert.equal(
    normalizeOtpInput('otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site', 'N'),
    'otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site',
  );
  assert.match(normalizeOtpInput('jbsw y3dp ehpk 3pxp', 'N'), /secret=JBSWY3DPEHPK3PXP&/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=not-base32!', 'N'), /base32 seed/);
  assert.throws(() => normalizeOtpInput('otpauth://evil/x?secret=JBSWY3DPEHPK3PXP', 'N'), /totp/);
  assert.throws(() => normalizeOtpInput('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1', 'N'), /TOTP only/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=AAAAAAAAAAAAAAAA', 'N'), /exactly one secret/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=JBSWY3DP', 'N'), /at least 16/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4', 'N'), /digits/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=5', 'N'), /period/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5', 'N'), /algorithm/);
  assert.throws(() => normalizeOtpInput('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&image=http://e', 'N'), /not supported/);
  // Stored form is rebuilt from the checked parts (clean upper-case seed, no spaces).
  assert.equal(
    normalizeOtpInput('otpauth://totp/Acme:me%40x.test?secret=jbsw%20y3dpehpk3pxp&issuer=Acme&digits=8&period=60&algorithm=sha256', 'N'),
    'otpauth://totp/Acme:me%40x.test?secret=JBSWY3DPEHPK3PXP&issuer=Acme&digits=8&period=60&algorithm=SHA256',
  );
  assert.equal(normalizeLoginUrl(' https://a.test/x '), 'https://a.test/x');
  assert.equal(normalizeLoginUrl('HTTPS://A.test'), 'https://a.test/');
  for (const bad of ['https:example.com', 'https://user:pw@a.test/', 'cmd://calc.exe', 'javascript:alert(1)', 'file:///etc/passwd', 'example.com', 'https://a.test/\u202Ex']) {
    assert.throws(() => normalizeLoginUrl(bad), (err) => err.postAuthValidation === true && !err.message.includes(bad));
  }
  assert.throws(() => normalizeOtpInput('SHORT', 'N'), (err) => !err.message.includes('SHORT'));
  const html = renderDropPageHtml('c'.repeat(64), 'nonce1');
  for (const id of ['username-input', 'url-input', 'otp-input', 'login-top', 'login-otp']) {
    assert.match(html, new RegExp(`id="${id}"`));
  }
  assert.match(html, /const isLogin = isSet && dropForm === 'login';/);
  assert.match(html, /id="otp-input"[^>]*type="password"[^>]*autocomplete="new-password"/);
  assert.match(html, /id="username-input"[^>]*data-1p-ignore/);
});
