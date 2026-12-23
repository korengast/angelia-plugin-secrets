// The setup on a Mac, in a throwaway home with stand-ins for Angelia, the Keychain, Chrome and Tailscale.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { BrokerCore } from '../src/broker/core.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { loadPolicy } from '../src/broker/policy.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { createKeychain, runSecurity } from '../src/shared/keychain.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { serializePolicyDoc } from '../src/broker/policy-edit.mjs';
import { runSetup } from '../src/setup/index.mjs';
import { swipeProblem } from '../src/plugin/checks.mjs';
import { loadAngelia } from '../src/setup/table-tool.mjs';
import { fakeTailscale, opens, PHONE } from './helpers/fake-tailscale.mjs';
import { makeTempDir, parseDropUrl } from './helpers/index.mjs';
import { TABLE, bad, fakeSecurity, makeAngelia, ok, recorded, scripted, snapshot } from './helpers/setup-home.mjs';

const PASS = 'Fake Master "Pass" \\ é 77';
const KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const SKIP = ['.angelia/status.json'];

async function mac(t, { table, tailscale = fakeTailscale(), on = () => null, loaded = true } = {}) {
  const home = makeTempDir(t, 'aps-mac-');
  const a = await makeAngelia(home, { table });
  writeFileSync(join(a.bin, 'tailscale'), '#!/bin/sh\nexit 9\n', { mode: 0o755 });
  mkdirSync(join(home, 'Chrome.app'));
  const security = fakeSecurity(home);
  const sent = [];
  const rec = recorded(async (name, args, opts) => {
    const special = await on(name, args, opts);
    if (special) return special;
    if (name === 'tailscale') return tailscale.answer(args);
    if (name === 'xcode-select') return ok('/Library/Developer');
    if (name !== 'angelia') return null;
    if (args[0] === 'send') { sent.push(args); return ok(); }
    if (args[0] === 'restart') {
      const on1 = existsSync(join(a.state, 'plugins/secrets'));
      a.setStatus(process.pid, on1 ? [{ id: 'secrets', ...(loaded ? { state: 'loaded', detail: { reachable: true, unlocked: existsSync(join(home, 'keychain.json')), secretCommand: 'accepted' } } : { state: 'failed', error: 'no good' }) }] : undefined);
      return ok();
    }
    return null;
  });
  const go = async (answers, args = [], more = {}) => {
    const s = scripted(answers);
    const code = await runSetup(args, {
      platform: 'darwin', env: a.env, home, uid: process.getuid(), run: rec.run, input: s.input, out: s.out, kdf: KDF, waitMs: 2000,
      security, xcodeSelect: '/usr/bin/xcode-select', chromeApps: [join(home, 'Chrome.app')], signal: new AbortController().signal, ...more,
    });
    return { code, ...s, text: s.said.join('\n') };
  };
  return { home, ...a, ...rec, go, tailscale, sent, policy: join(a.state, 'secrets/policy.yaml') };
}

const answers = (m, { last = [['Go?', 'y'], ['Restart Angelia now?', 'y']], auto = 'y' } = {}) => [
  ['Send this address', 'y'], ['I wait until', opens(m.tailscale, PHONE)],
  ['Where are your passwords?', '1'], ['Master password: ', PASS], ['The same again', PASS],
  ['Open the vault by itself', auto], ...last,
];

test('Mac: a new vault, all in one run; the second run changes nothing', async (t) => {
  const m = await mac(t);
  const r = await m.go(answers(m));
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(r.left, []);

  const p = loadPolicy(m.policy, { enforceOwnership: false, workspaceDirs: [join(m.state, 'workspace')] });
  assert.deepEqual(p.owners, ['whatsapp:15550100001']);
  assert.equal(p.approval_levels.default.text, 'every');
  assert.equal(p.approval_levels.money.text, 'every');
  assert.deepEqual(p.profiles.assistant.allow_actions, ['chrome-login', 'chrome-totp']);
  assert.deepEqual(p.profiles.assistant.chats, ['whatsapp:15550100001@s.whatsapp.net']);
  assert.deepEqual(Object.keys(p.profiles), ['assistant']);
  assert.equal(p.actions['chrome-login'].tab_arg, 1);
  assert.equal(p.vault.read_only, false);
  assert.equal(p.vault.keychain_readable_by_same_user, true);
  assert.equal(p.transport.drop_default, 'tailscale');
  assert.equal(statSync(m.policy).mode & 0o777, 0o600);
  assert.equal(statSync(join(m.state, 'secrets')).mode & 0o777, 0o700);

  const v = new KdbxVault(p.vault.path, {});
  await v.open(PASS);
  assert.deepEqual(v.list(), []);
  v.lock();

  const table = readFileSync(m.tablePath, 'utf8');
  for (const line of ['# my table', '# keep this comment', '# the main one']) assert.ok(table.includes(line), line);
  assert.match(table, /private_paths:/);
  assert.match(table, /mode: local/);
  assert.match(await m.angelia('accept', '--check'), /nothing new/);
  assert.equal(m.sent[0][1], 'whatsapp:15550100001@s.whatsapp.net');

  // What the owner is told: the price of the automatic unlock, and no chat id.
  const auto = r.asked.find((q) => q.includes('by itself'));
  assert.match(auto, /every program of your Mac user can read the password[^]*includes the shell commands of your agents/);
  assert.match(auto, /\[y\/N\] $/, 'the owner has to choose it');
  assert.ok(!/15550100001|120363/.test(r.text + r.asked.join()), 'an id in the output');
  // The password is in no argument and in no output.
  const hex = Buffer.from(PASS).toString('hex');
  const seen = JSON.stringify([m.calls, r.said, r.asked]);
  assert.ok(!seen.includes(hex) && !seen.includes(JSON.stringify(PASS).slice(1, -1)));
  for (const [path, what] of Object.entries(snapshot(join(m.state, 'secrets')))) if (what !== 'dir') assert.ok(!readFileSync(join(m.state, 'secrets', path)).includes(PASS), path);

  // The agents' command is a working copy outside of the closed folders.
  const cli = await m.run(join(m.home, '.local/bin/angelia-secrets'), ['--help']);
  assert.equal(cli.code, 0, cli.err);
  assert.match(cli.out, /angelia-secrets login/);

  // The owner relaxes the default later. A second run keeps that and touches no file.
  const doc = parseYamlLite(readFileSync(m.policy, 'utf8'));
  doc.approval_levels.default = 'window:8h';
  writeFileSync(m.policy, serializePolicyDoc(doc));
  const before = snapshot(m.home);
  const again = await m.go([]);
  assert.equal(again.code, 0, again.text);
  assert.match(again.text, /Already set up, nothing changed/);
  assert.deepEqual(snapshot(m.home), before);
});

test('Mac: the plugin is on for the approval chat, and the last lines say how to say yes', async (t) => {
  const m = await mac(t);
  const r = await m.go(answers(m));
  assert.equal(r.code, 0, r.text);
  const { loadConfigText, CORE_FEATURES = [] } = await loadAngelia(m.root);
  const cfg = loadConfigText(readFileSync(m.tablePath, 'utf8'), m.tablePath);
  assert.equal(cfg.plugins.secrets.enabled, true, 'at the top of the table, so for each chat');
  assert.equal(swipeProblem(cfg, cfg.plugins.secrets.config.approval_chat, true), null);
  const real = await import(pathToFileURL(join(m.root, 'dist/plugin/config.js')).href).catch(() => null);
  if (real) {
    const route = cfg.routes.find((x) => `${x.platform}:${x.chat}` === cfg.plugins.secrets.config.approval_chat);
    assert.ok(real.effectivePluginConfig(cfg, route.profile, 'secrets', route), 'by the rule of Angelia itself');
  }
  if (CORE_FEATURES.includes('reply-handler')) assert.match(r.text, /swipe the message about the login and answer "yes" or "no"/);
  else assert.match(r.text, /To say yes: send the line "\/secret approve \.\.\."[^]*needs an Angelia newer than 0\.4\.48/);
});

test('Mac: the plan says which agents can open the folder, and Enter does not store the password', async (t) => {
  const boxed = 'sandbox: true\n    permission_mode: acceptEdits\n';
  const table = TABLE.replace('  club:\n', `  boxed:\n    cwd: ~/.angelia/workspace/profiles/shop\n    ${boxed}  other:\n    cwd: ~/.angelia/workspace/profiles/shop\n    ${boxed}  club:\n`)
    .replace('profile: assistant }', 'profile: assistant }\n  - { platform: whatsapp, chat: "120363000000000002@g.us", profile: other, backend: grok }');
  const m = await mac(t, { table });
  const r = await m.go([['Which profiles may ask', '1'], ...answers(m, { auto: '' })]);
  assert.equal(r.code, 0, r.text);
  assert.ok(!/no agent can open/i.test(r.text));
  assert.match(r.text, /An agent with a shell and no sandbox can: it could read it, and change the rules/);
  assert.match(r.text, /agents can do that: assistant, other, club\. Turning the plugin off for a profile does not stop this/);
  const none = await (await mac(t)).go([], ['--check']);
  assert.match(none.text, /agents can do that: all \d+ of your profiles\./);
  assert.equal(loadPolicy(m.policy, { enforceOwnership: false }).vault.keychain_service, undefined);
  assert.ok(!existsSync(join(m.home, 'keychain.json')));
});

test('Mac: secrets turned off for the owner\'s chat: the setup says where and changes nothing', async (t) => {
  for (const [from, to, where] of [
    ['  assistant:   # the main one\n', '  assistant:   # the main one\n    plugins: { secrets: false }\n', 'the profile "assistant"'],
    ['profile: assistant }', 'profile: assistant, plugins: { secrets: false } }', 'its route'],
  ]) {
    const m = await mac(t, { table: TABLE.replace(from, to) });
    const before = snapshot(m.home);
    const r = await m.go([]);
    assert.notEqual(r.code, 0);
    assert.ok(r.text.includes(`("secrets: false" at ${where})`), r.text);
    assert.deepEqual(snapshot(m.home), before);
  }
});

test('Mac: a newer copy of the plugin renews only the code, and --undo goes back step by step', async (t) => {
  const m = await mac(t);
  const start = snapshot(m.home, SKIP);
  assert.equal((await m.go(answers(m))).code, 0);
  const doc = parseYamlLite(readFileSync(m.policy, 'utf8'));
  // As if an older version had been installed: its files and its login script with the older pin.
  writeFileSync(join(m.state, 'plugins/secrets/index.mjs'), '// old\n');
  const script = doc.actions['chrome-login'].script;
  const old = `${readFileSync(script, 'utf8')}# old\n`;
  writeFileSync(script, old);
  const { createHash } = await import('node:crypto');
  for (const a of Object.values(doc.actions)) a.sha256 = createHash('sha256').update(old).digest('hex');
  doc.approval_levels.default = 'window:8h';
  writeFileSync(m.policy, serializePolicyDoc(doc));
  await m.angelia('accept');
  const older = snapshot(m.home, SKIP);

  m.setStatus(1);
  const up = await m.go([['Go?', ''], ['Restart Angelia now?', '']]);
  assert.equal(up.code, 0, up.text);
  assert.match(up.text, /renews: the plugin, the login script\./);
  assert.equal(up.said.filter((l) => /every program of your Mac user can read its password[^]*shell commands of your agents[^]*\/secret auto-unlock off/.test(l)).length, 1);
  const p = loadPolicy(m.policy, { enforceOwnership: false });
  assert.equal(p.approval_levels.default.text, 'window:8h');
  assert.equal(p.vault.keychain_service, 'angelia-secrets', 'a vault that opens by itself still does');
  assert.equal(p.actions['chrome-login'].sha256, createHash('sha256').update(readFileSync(script)).digest('hex'));
  assert.ok(!readFileSync(script, 'utf8').endsWith('# old\n'));

  const u1 = await m.go([['Take the setup of', 'y']], ['--undo']);
  assert.equal(u1.code, 0, u1.text);
  assert.deepEqual(snapshot(m.home, SKIP), older);

  // The first run: the owner changed the policy since, so it stays and is named. The rest goes.
  const u2 = await m.go([['Take the setup of', 'y']], ['--undo']);
  assert.equal(u2.code, 0, u2.text);
  assert.match(u2.text, /policy\.yaml was changed after the setup, so it stays/);
  assert.equal(readFileSync(m.tablePath, 'utf8'), TABLE);
  assert.ok(!existsSync(join(m.home, 'keychain.json')));
  rmSync(join(m.state, 'secrets'), { recursive: true });
  await m.angelia('compile', 'assistant', 'club', '--write'); // the real one names each folder that is there
  assert.deepEqual(snapshot(m.home, SKIP), start);
});

test('Mac: a failure at each step, or Ctrl-C, leaves every file as it was', async (t) => {
  const cases = {
    keychain: (name, args) => name === 'security' && args[0] === '-i',
    'plugin install': (name, args) => name === 'angelia' && args[0] === 'plugin',
    'accept --expect': (name, args) => name === 'angelia' && args[1] === '--expect',
    'compile --write': (name, args) => name === 'angelia' && args.includes('--write'),
    restart: (name, args) => name === 'angelia' && args[0] === 'restart',
  };
  for (const [what, hit] of Object.entries(cases)) {
    let once = true;
    const m = await mac(t, { on: (name, args) => (once && hit(name, args) ? (once = false, bad(`${what} broke`)) : null) });
    const before = snapshot(m.home, SKIP);
    const r = await m.go(answers(m));
    assert.equal(r.code, 1, what);
    assert.match(r.said.at(-1), /^Nothing is set up: /, what);
    assert.equal(once, false, what);
    assert.deepEqual(snapshot(m.home, SKIP), before, `${what}\n${r.text}`);
  }

  // The plugin does not load after the restart.
  const m = await mac(t, { loaded: false });
  const before = snapshot(m.home, SKIP);
  const r = await m.go(answers(m));
  assert.match(r.said.at(-1), /did not load the plugin: no good/);
  assert.deepEqual(snapshot(m.home, SKIP), before);
  assert.equal(m.calls.filter((c) => c.args[0] === 'restart').length, 2, 'the old state gets its restart too');

  // Ctrl-C while a step runs, and a "no" at Go.
  const stop = new AbortController();
  const c = await mac(t, { on: (name, args) => { if (name === 'angelia' && args[0] === 'plugin') stop.abort(new Error('you stopped it')); return null; } });
  const was = snapshot(c.home, SKIP);
  const x = await c.go(answers(c), [], { signal: stop.signal });
  assert.equal(x.said.at(-1), 'Nothing is set up: you stopped it');
  assert.deepEqual(snapshot(c.home, SKIP), was);
  const n = await mac(t);
  const first = snapshot(n.home);
  assert.equal((await n.go(answers(n, { last: [['Go?', 'n']] }))).code, 1);
  assert.deepEqual(snapshot(n.home), first);
});

test('Mac: an old vault format is named, and nothing changes', async (t) => {
  const m = await mac(t);
  assert.equal((await m.go(answers(m))).code, 0);
  writeFileSync(m.policy, `version: 1\nvault:\n  backend: local-aes\n  path: ${m.state}/secrets/vault.enc\n  unlock: sealed\n`);
  const was = snapshot(m.home);
  const r = await m.go([]);
  assert.equal(r.code, 0, r.text);
  assert.match(r.text, /NOTE: your policy keeps its old vault \(backend: local-aes\)/);
  assert.ok(!r.text.includes('web-login'), 'that action is for a server');
  assert.deepEqual(snapshot(m.home), was);
});

test('Mac: after a power cut the next run puts things back first', async (t) => {
  const m = await mac(t);
  const before = snapshot(m.home, SKIP);
  assert.equal((await m.go(answers(m))).code, 0);
  const dir = join(m.state, 'secrets/backup', readdirSync(join(m.state, 'secrets/backup'))[0]);
  const j = JSON.parse(readFileSync(join(dir, 'journal.json'), 'utf8'));
  writeFileSync(join(dir, 'journal.json'), JSON.stringify({ ...j, state: 'running', pid: 2 ** 22 + 1 }));
  const r = await m.go([['Put everything back', 'y'], ...answers(m, { last: [['Go?', 'n']] })]);
  assert.match(r.text, /An earlier run of the setup stopped half way/);
  assert.deepEqual(snapshot(m.home, SKIP), before);
});

test('Mac: a vault with logins stays on --undo, with its password', async (t) => {
  const m = await mac(t);
  assert.equal((await m.go(answers(m))).code, 0);
  const path = join(m.state, 'secrets/vault/vault.kdbx');
  const v = new KdbxVault(path, {});
  await v.open(PASS);
  await v.set('Example', 'pw');
  v.lock();
  const r = await m.go([['Take the setup of', 'y']], ['--undo']);
  assert.equal(r.code, 0, r.text);
  assert.match(r.text, /The vault has logins in it, so it stays/);
  assert.match(r.text, /stays in your Keychain/);
  assert.ok(existsSync(path) && existsSync(join(m.home, 'keychain.json')));
  assert.equal(readFileSync(m.tablePath, 'utf8'), TABLE);
  // And a new setup uses it again.
  const again = await m.go([['Send this', 'n'], ['I wait', opens(m.tailscale, PHONE)], ['Master password of this vault', PASS], ['by itself', 'n'], ['Go?', ''], ['Restart', 'n']]);
  assert.equal(again.code, 0, again.text);
  assert.match(again.text, /send \/restart in your chat/);
  assert.equal(loadPolicy(m.policy, { enforceOwnership: false }).vault.keychain_service, undefined, '"no" to the automatic unlock works');
});

/** What /secret auto-unlock does in the chat, on the files that the setup made. */
async function autoUnlock(m, word) {
  const policyLoadOpts = { enforceOwnership: false };
  const policy = loadPolicy(m.policy, policyLoadOpts);
  const vault = new KdbxVault(policy.vault.path, {});
  const b = new BrokerCore({
    policy, policyPath: m.policy, policyLoadOpts, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(m.home, 'staging'),
    enforceRootOwnership: false, requireChatAuth: false, allowInsecureDaemonRoutes: true,
    keychain: createKeychain({ run: (args, opts) => runSecurity(args, { ...opts, bin: join(m.home, 'tools/security'), timeoutMs: 20_000 }) }),
  });
  const ownerId = 'whatsapp:15550100001';
  try {
    if (word === 'off') return assert.equal((await b.handleAgentRequest('POST', '/owner/auto-unlock', { ownerId, op: 'off' })).status, 200);
    const u = parseDropUrl((await b.handleAgentRequest('POST', '/owner/drop/create', { ownerId, kind: 'auto-unlock', transport: 'localhost' })).json.url);
    const r = await fetch(`${u.baseUrl}/d/${u.dropId}/submit`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(await encryptDropSubmission({ ...u, secret: PASS })) });
    assert.equal(r.status, 200, await r.text());
  } finally {
    await b.shutdown();
  }
}

test('Mac: --undo and an update after /secret auto-unlock was turned off or on in the chat', async (t) => {
  const stored = (m) => Object.keys(existsSync(join(m.home, 'keychain.json')) ? JSON.parse(readFileSync(join(m.home, 'keychain.json'), 'utf8')) : {});
  // [the answer in the setup, then in the chat, an update after it, a login in the vault]
  for (const [auto, words, update, used] of /** @type {[string, string[], boolean, boolean][]} */ ([
    ['y', ['off'], true, true], ['y', ['off', 'on'], false, false], ['n', ['on'], true, false], ['n', ['on'], false, true],
  ])) {
    const what = `setup ${auto}, then ${words.join(', ')}, used ${used}`;
    const isOn = words.at(-1) === 'on';
    const m = await mac(t);
    assert.equal((await m.go(answers(m, { auto }))).code, 0, what);
    for (const w of words) await autoUnlock(m, w);
    assert.equal(stored(m).length, isOn ? 1 : 0, what);

    if (update) { // keeps what the owner chose
      m.setStatus(1);
      writeFileSync(join(m.state, 'plugins/secrets/index.mjs'), '// old\n');
      await m.angelia('accept');
      const up = await m.go([['Go?', ''], ['Restart Angelia now?', '']]);
      assert.equal(up.code, 0, up.text);
      assert.equal(up.text.includes('and the vault is open'), isOn, up.text);
      assert.equal(up.text.includes('/secret auto-unlock off'), isOn, up.text);
      assert.equal(Boolean(loadPolicy(m.policy, { enforceOwnership: false }).vault.keychain_service), isOn, what);
      const u1 = await m.go([['Take the setup of', 'y']], ['--undo']);
      assert.equal(u1.code, 0, u1.text);
      assert.equal(stored(m).length, isOn ? 1 : 0, `${what}: the undo of an update leaves it`);
    }
    if (used) {
      const v = new KdbxVault(join(m.state, 'secrets/vault/vault.kdbx'), {});
      await v.open(PASS);
      await v.set('Example', 'pw');
      v.lock();
    }
    const u2 = await m.go([['Take the setup of', 'y']], ['--undo']);
    assert.equal(u2.code, 0, u2.text);
    assert.equal(readFileSync(m.tablePath, 'utf8'), TABLE);
    assert.equal(stored(m).length, isOn && used ? 1 : 0, what);
    assert.equal(/stays in your Keychain/.test(u2.text), isOn && used, `${what}\n${u2.text}`);
  }
});

test('Mac: an existing KeePass file is opened read-only, where it is, and never changed', async (t) => {
  const m = await mac(t);
  const dir = join(m.home, 'My Passwords');
  mkdirSync(dir, { mode: 0o700 });
  const path = join(dir, 'mine.kdbx');
  const v = new KdbxVault(path, { kdf: KDF });
  await v.create(PASS);
  await v.set('Example', 'pw');
  v.lock();
  for (const n of readdirSync(dir)) if (n !== 'mine.kdbx') rmSync(join(dir, n));
  const was = snapshot(dir);
  const base = [['Send this', 'n'], ['I wait', opens(m.tailscale, PHONE)], ['Where are your passwords?', '2'], ['Drag the KeePass file', `${dir.replaceAll(' ', '\\ ')}/mine.kdbx `]];

  chmodSync(path, 0o644);
  assert.match((await m.go(base)).said.at(-1), /chmod 600 '/);
  chmodSync(path, 0o600);
  writeFileSync(join(dir, 'letter.txt'), 'x');
  assert.match((await m.go(base)).said.at(-1), /holds other files too\. Move the KeePass file to a folder of its own/);
  rmSync(join(dir, 'letter.txt'));
  const wrong = await m.go([...base, ['Master password of this vault', 'no'], ['Master password of this vault', 'no'], ['Master password of this vault', 'no']]);
  assert.match(wrong.said.at(-1), /the password does not open this vault/);

  const r = await m.go([...base, ['Master password of this vault', PASS], ['by itself', 'y'], ['Go?', ''], ['Restart', '']]);
  assert.equal(r.code, 0, r.text);
  const p = loadPolicy(m.policy, { enforceOwnership: false });
  assert.equal(p.vault.read_only, true);
  assert.equal(p.vault.path, path);
  assert.ok(readFileSync(m.tablePath, 'utf8').includes(dir), 'the folder is closed to agents');
  assert.deepEqual(snapshot(dir), was);
  assert.equal((await m.go([['Take the setup of', 'y']], ['--undo'])).code, 0);
  assert.deepEqual(snapshot(dir), was);
  assert.equal(readFileSync(m.tablePath, 'utf8'), TABLE);
});

test('Mac: several chats and profiles, a @lid chat, and Tailscale skipped', async (t) => {
  const table = TABLE.replace('profile: assistant }', 'profile: assistant }\n  - { platform: whatsapp, chat: "11111111111111@lid", profile: shop }\n  - { platform: whatsapp, chat: "120363000000000002@g.us", profile: shop }')
    .replace('  club:', '  shop:\n    cwd: ~/.angelia/workspace/profiles/shop\n  club:');
  const m = await mac(t, { table });
  const r = await m.go([
    ['Which chat is yours?', '2'], ['Send this', 'n'], ['type: skip', 'skip'], ['Which profiles may ask', '1,2'],
    ['Where are your passwords?', ''], ['Master password: ', PASS], ['The same again', PASS], ['by itself', 'n'], ['Go?', ''], ['Restart', ''],
  ]);
  assert.equal(r.code, 0, r.text);
  const p = loadPolicy(m.policy, { enforceOwnership: false });
  assert.deepEqual(p.owners, ['whatsapp:11111111111111', 'whatsapp:15550100001']);
  assert.deepEqual(p.profiles.shop.chats, ['whatsapp:11111111111111@lid', 'whatsapp:120363000000000002@g.us']);
  assert.equal(p.transport.drop_default, 'localhost');
  assert.match(r.text, /opens only in a browser on this Mac/);
  assert.match(r.text, /"club" cannot log in: other people can talk to it/);
  assert.equal(m.tailscale.serve.Web?.['box.tail0000.ts.net:8443'], undefined);
});

test('Mac: what is not ready is said in one line, and nothing changes', async (t) => {
  const m = await mac(t);
  const before = snapshot(m.home);
  const no = async (re, args, more) => {
    const r = await m.go([], args, more);
    assert.equal(r.code, 1);
    assert.match(r.said.at(-1), re);
    assert.deepEqual(snapshot(m.home), before);
  };
  await no(/run the setup as yourself, without sudo/, [], { uid: 0 });
  await no(/not in an agent/, [], { env: { ...m.env, ANGELIA_SESSION_KEY: 'x' } });
  await no(/Google Chrome is not installed/, [], { chromeApps: [] });
  await no(/Angelia is not installed/, [], { env: { ...m.env, PATH: '/nowhere' } });
  await no(/needs Node 24\.7\.0/, [], { node: { version: '22.23.4', path: '/x' } });
  const check = await m.go([], ['--check']);
  assert.equal(check.code, 0, check.text);
  assert.match(check.text, /Nothing was changed/);
  assert.deepEqual(snapshot(m.home), before);
  writeFileSync(m.tablePath, `${TABLE}language: he\n`.replace('language: he', 'telegram: {}'));
  const r = await m.go([]);
  assert.match(r.said.at(-1), /changes that you did not accept yet/);
});
