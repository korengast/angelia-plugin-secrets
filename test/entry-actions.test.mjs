import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { assertValidEntryTitle, parseAndValidatePolicy, parseEntryRef } from '../src/broker/policy.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const SCRIPT_PY = fileURLToPath(new URL('../examples/actions/chrome_login.py', import.meta.url));

async function makeVault(path, pass, entries) {
  const v = new KdbxVault(path, { kdf: FAST_KDF });
  await v.create(pass);
  v.lock();
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(pass));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  for (const e of entries) {
    const entry = db.createEntry(db.getDefaultGroup());
    for (const [k, val] of Object.entries(e)) {
      entry.fields.set(k, k === 'Password' || k === 'otp' ? kdbxweb.ProtectedValue.fromString(val) : val);
    }
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 });
}

function basePolicy(dir, extraVault = '', actions = '') {
  return `
version: 1
owners:
  - whatsapp:owner1
vault:
  backend: kdbx
  path: ${join(dir, 'vault.kdbx')}
  unlock: sealed
${extraVault}
${actions}
${actions ? `profiles:
  ops:
    allow_actions:
      - chrome-login
    chats:
      - whatsapp:chat1` : ''}
`;
}

const ENTRY_ACTION = (script, hash, extra = '') => `actions:
  chrome-login:
    script: ${script}
    sha256: ${hash}
    entry_arg: 0
    secrets:
      - $ENTRY#UserName?
      - $ENTRY#Password
      - $ENTRY#URL
      - $ENTRY#otp?
    inject: stdin
    allow_args:
      - "[^\\\\x00-\\\\x1f]{1,128}"
      - "[0-9]{1,12}"
${extra}`;

test('policy: entry_arg actions and vault.read_only are validated', () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t7p-'));
  const h = 'a'.repeat(64);
  const opts = { forbidGit: false, enforceOwnership: false };
  try {
    const ok = parseAndValidatePolicy(basePolicy(dir, '  read_only: true', ENTRY_ACTION('/bin/echo', h)), opts);
    assert.equal(ok.vault.read_only, true);
    assert.equal(ok.actions['chrome-login'].entry_arg, 0);
    assert.deepEqual(ok.actions['chrome-login'].approval, ['ask']);
    assert.equal(parseAndValidatePolicy(basePolicy(dir), opts).vault.read_only, false);

    const bad = (text, re) => assert.throws(() => parseAndValidatePolicy(text, opts), re);
    bad(basePolicy(dir, '  read_only: "yes"'), /read_only must be boolean/);
    bad(basePolicy(dir, `  read_only: true
  sync:
    kind: gdrive
    file_id: abcdefgh12
    credentials_path: ${join(dir, 'c.json')}`), /read_only requires vault.sync.kind: "none"/);
    bad(basePolicy(dir, '', `actions:
  chrome-login:
    script: /bin/echo
    sha256: ${h}
    secrets: [$ENTRY#Password]
    inject: stdin
    allow_args: [".+"]`), /needs entry_arg/);
    bad(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h, '    approval: [auto]')), /needs approval ask or ask-2fa/);
    bad(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h, '    approval: [owner-turn]')), /needs approval ask/);
    assert.deepEqual(parseAndValidatePolicy(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h, '    approval: [owner-turn, ask]')), opts).actions['chrome-login'].approval, ['owner-turn', 'ask']);
    bad(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h).replace('inject: stdin', 'inject: env')), /requires inject/);
    bad(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h).replace('$ENTRY#URL', '$ENTRY#Pass word')), /invalid/);
    bad(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h).replace('$ENTRY#URL', '$ENTRY#Password?')), /twice/);
    bad(basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h).replace('entry_arg: 0', 'entry_arg: 64')), /entry_arg/);
    bad(basePolicy(dir, '', `actions:
  chrome-login:
    script: /bin/echo
    sha256: ${h}
    entry_arg: 0
    secrets: [FIXED]
    inject: stdin
    allow_args: [".+"]`), /at least one "\$ENTRY"/);
    bad(basePolicy(dir, '', `actions:
  chrome-login:
    script: /bin/echo
    sha256: ${h}
    entry_arg: 0
    secrets: [$ENTRY]
    inject: stdin`), /needs allow_args/);
    const aes = basePolicy(dir, '', ENTRY_ACTION('/bin/echo', h)).replace('backend: kdbx', 'backend: local-aes');
    assert.throws(() => parseAndValidatePolicy(aes, opts), /kdbx/);
    assert.throws(() => parseAndValidatePolicy(basePolicy(dir, '  read_only: true').replace('backend: kdbx', 'backend: local-aes'), opts), /only supported/);

    assert.deepEqual(parseEntryRef('$ENTRY'), { ref: '$ENTRY', fieldName: 'Password', optional: false });
    assert.deepEqual(parseEntryRef('$ENTRY#otp?'), { ref: '$ENTRY#otp?', fieldName: 'otp', optional: true });
    assert.equal(parseEntryRef('$ENTRYX'), null);
    for (const t of ['Bank Leumi', 'Gmail (Alice)', 'בנק לאומי', 'a.b-c_d']) assert.equal(assertValidEntryTitle(t), t);
    for (const t of ['', ' lead', 'trail ', 'a#b', '$ENTRY', 'x\ny', 'bidi\u202Ex', 'zw\u200Bx', 'a'.repeat(129), 7]) {
      assert.throws(() => assertValidEntryTitle(t), /invalid/, JSON.stringify(t));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('entry-parametric action: any entry by title, ask per entry, values only on stdin', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t7r-'));
  try {
    await makeVault(join(dir, 'vault.kdbx'), 'vault-pass', [
      { Title: 'Bank Leumi', UserName: 'user-one', Password: 'leumi-pass-XYZ', URL: 'https://hb2.bankleumi.co.il/login' },
      { Title: 'Gmail', UserName: 'k@example.test', Password: 'gmail-pass-QQQ', URL: 'https://accounts.google.com', otp: 'otpauth://totp/G?secret=JBSWY3DPEHPK3PXP' },
      { Title: 'Twin', Password: 'p1', URL: 'https://a.example' },
      { Title: 'Twin', Password: 'p2', URL: 'https://b.example' },
      { Title: 'NoUrl', Password: 'p3' },
      { Title: 'Cafe\u0301'.normalize('NFD'), Password: 'p4', URL: 'https://cafe.example' },
    ]);
    const script = join(dir, 'probe.mjs');
    const body = `#!${process.execPath}
import { createHash } from 'node:crypto';
let raw = '';
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => {
  const s = JSON.parse(raw);
  const out = {};
  for (const [k, v] of Object.entries(s)) out[k] = v ? createHash('sha256').update(v).digest('hex').slice(0, 16) : '';
  process.stdout.write(JSON.stringify({ args: process.argv.slice(2), keys: Object.keys(s), h: out, leak: s['$ENTRY#Password'] }) + '\\n');
});
`;
    writeFileSync(script, body, { mode: 0o750 });
    const policy = parseAndValidatePolicy(
      basePolicy(dir, '  read_only: true', ENTRY_ACTION(script, sha(Buffer.from(body)))),
      { forbidGit: false, enforceOwnership: false },
    );
    const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
    assert.equal(vault.readOnly, true);
    await vault.open('vault-pass');
    const notices = [];
    const broker = new BrokerCore({
      policy,
      vault,
      unlockManager: new UnlockManager({ vault, mode: 'sealed' }),
      stagingRoot: join(dir, 'staging'),
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      onNotice: (n) => notices.push(n),
    });
    const run = (args, approvalId) => broker.handleAgentRequest('POST', '/run', {
      profile: 'ops', chatKey: 'whatsapp:chat1', action: 'chrome-login', args, ...(approvalId ? { approvalId } : {}),
    });
    try {
      // Missing, ambiguous, missing required field, bad title: refused before any approval.
      const nope = await run(['Nope', '1']);
      assert.equal(nope.status, 404);
      const twin = await run(['Nope-too', '1']);
      assert.equal(twin.status, 404);
      // A shared title is no longer refused: the owner picks one of them by number.
      const twins = await run(['Twin', '1']);
      assert.equal(twins.status, 202, JSON.stringify(twins.json));
      assert.equal(JSON.stringify(twins.json).includes('p1'), false);
      assert.match(notices.find((n) => n.approvalId === twins.json.approvalId).text, /2 entries fit\. Which one\?/);
      const noUrl = await run(['NoUrl', '1']);
      assert.equal(noUrl.status, 404, JSON.stringify(noUrl.json));
      // One answer for every refusal: no oracle over titles or fields.
      assert.equal(noUrl.json.error, twin.json.error);
      assert.equal(nope.json.error, twin.json.error);
      // NFC on both sides: an NFD title in the vault matches the NFC argument.
      assert.equal((await run(['Caf\u00e9', '1'])).status, 202);
      assert.equal((await run([' Gmail', '1'])).status, 400);
      assert.equal((await run([])).status, 400);
      assert.equal(notices.filter((n) => n.type !== 'approval-required').length, 0);

      const first = await run(['Bank Leumi', '17']);
      assert.equal(first.status, 202, JSON.stringify(first.json));
      assert.equal(first.json.status, 'approval_required');
      const notice = notices.find((n) => n.approvalId === first.json.approvalId);
      assert.match(notice.text, /\u2068chrome-login\u2069/);
      assert.match(notice.text, /Entry: \u2068Bank Leumi\u2069/);
      const code = /\/secret approve (\S+)/.exec(notice.text)[1];

      // The approval is bound to the entry: another entry cannot use it.
      const swapped = await run(['Gmail', '17'], first.json.approvalId);
      assert.equal(swapped.status, 404);
      assert.equal(swapped.json.error, twin.json.error);

      const appr = await broker.handleAgentRequest('POST', '/owner/approve', { ownerId: 'whatsapp:owner1', code });
      assert.equal(appr.status, 200, JSON.stringify(appr.json));
      const done = await run(['Bank Leumi', '17'], first.json.approvalId);
      assert.equal(done.status, 200, JSON.stringify(done.json));
      assert.equal(done.json.exitCode, 0, done.json.stderr);
      const outLine = JSON.parse(done.json.stdout);
      assert.deepEqual(outLine.args, ['Bank Leumi', '17']);
      assert.deepEqual(outLine.keys, ['$ENTRY#UserName?', '$ENTRY#Password', '$ENTRY#URL', '$ENTRY#otp?']);
      assert.equal(outLine.h['$ENTRY#Password'], sha('leumi-pass-XYZ').slice(0, 16));
      assert.equal(outLine.h['$ENTRY#UserName?'], sha('user-one').slice(0, 16));
      assert.equal(outLine.h['$ENTRY#otp?'], '', 'missing optional field is empty');
      assert.equal(outLine.leak, '[REDACTED]', 'a printed value is scrubbed');
      assert.equal(done.json.stdout.includes('leumi-pass-XYZ'), false);

      // The approval is single use.
      const reused = await run(['Bank Leumi', '17'], first.json.approvalId);
      assert.equal(reused.status, 404);
      assert.ok(notices.some((n) => n.type === 'entry-miss-limit'), 'the 5th miss tells the owner');

      // A one-time drop cannot feed an entry-parametric action.
      const drop = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'once', transport: 'localhost',
        consumer: { kind: 'action', action: 'chrome-login', args: ['Gmail', '1'] },
      });
      assert.equal(drop.status, 400, JSON.stringify(drop.json));
      assert.match(drop.json.error, /vault entry argument/);

      // /secret status does not list $ENTRY refs as missing.
      const st = await broker.handleAgentRequest('POST', '/owner/action-secrets', { ownerId: 'whatsapp:owner1' });
      assert.equal(st.status, 200, JSON.stringify(st.json));
      assert.deepEqual(st.json.missing, []);

      // : an action whose only non-URL refs are optional and empty is refused before asking.
      const totpPolicy = parseAndValidatePolicy(
        basePolicy(dir, '  read_only: true', ENTRY_ACTION(script, sha(Buffer.from(body)))
          .replace('      - $ENTRY#UserName?\n      - $ENTRY#Password\n', '')),
        { forbidGit: false, enforceOwnership: false },
      );
      const totpBroker = new BrokerCore({
        policy: totpPolicy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }),
        stagingRoot: join(dir, 'staging2'), enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false,
      });
      try {
        const tr = (args, approvalId) => totpBroker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: 'whatsapp:chat1', action: 'chrome-login', args, ...(approvalId ? { approvalId } : {}) });
        // A made-up approval id answers the same for an existing and a missing entry.
        const fakeHit = await tr(['Gmail', '1'], 'zz');
        const fakeMiss = await tr(['Nope', '1'], 'zz');
        assert.equal(fakeHit.status, 404);
        assert.deepEqual(fakeHit.json, fakeMiss.json);
        assert.equal((await tr(['Bank Leumi', '1'])).status, 404, 'no otp on this entry');
        assert.equal((await tr(['Gmail', '1'])).status, 202);
      } finally {
        await totpBroker.shutdown();
      }

      // Misses are limited per profile: the 5th tells the owner, the 6th is refused.
      assert.equal((await run(['Nope2', '1'])).status, 429);
      assert.equal((await run(['Gmail', '1'])).status, 429);
      assert.equal((await run(['Gmail', '1'], 'zz')).status, 429);
    } finally {
      await broker.shutdown();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('vault.read_only: no write path touches the vault file or its folder', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t7ro-'));
  try {
    const vpath = join(dir, 'vault.kdbx');
    await makeVault(vpath, 'vault-pass', [{ Title: 'Site', UserName: 'u', Password: 'pw-1', URL: 'https://site.example' }]);
    rmSync(`${vpath}.lock`, { force: true });
    const before = sha(readFileSync(vpath));
    const listing = () => readdirSync(dir).sort();
    const filesBefore = listing();
    const policy = parseAndValidatePolicy(basePolicy(dir, '  read_only: true'), { forbidGit: false, enforceOwnership: false });
    const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
    await vault.open('vault-pass');
    assert.deepEqual(listing(), filesBefore, 'open leaves no lock or sidecar file');
    assert.equal(vault.getEntryFieldBufferByTitle('Site', 'Password').toString(), 'pw-1');
    assert.equal(vault.getEntryFieldBufferByTitle('Site', 'otp', { optional: true }), null);
    for (const fn of [() => vault.set('Site', 'x'), () => vault.delete('Site'), () => vault.save(), () => vault.create('p'),
      () => vault.mergeRemoteBytes(Buffer.alloc(0)), () => vault.adoptRemoteBytes(Buffer.alloc(0)), () => vault.clearLocalEditState()]) {
      await assert.rejects(async () => fn(), /read-only/);
    }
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
      const st = await broker.handleAgentRequest('GET', '/status', {});
      assert.equal(st.json.readOnly, true);
      const setDrop = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'NEW', transport: 'localhost',
      });
      assert.equal(setDrop.status, 403);
      assert.equal(setDrop.json.readOnly, true);
      assert.equal(setDrop.json.url, undefined);
      const loginDrop = await broker.handleAgentRequest('POST', '/owner/drop/create', {
        ownerId: 'whatsapp:owner1', kind: 'set', target: 'Site', form: 'login', transport: 'localhost',
      });
      assert.equal(loginDrop.status, 403);
      assert.equal((await broker.handleAgentRequest('POST', '/owner/delete', { ownerId: 'whatsapp:owner1', name: 'Site' })).status, 403);
      assert.equal((await broker.handleAdminRequest('POST', '/admin/set', { name: 'Site', value: 'x' })).status, 403);
      assert.equal((await broker.handleAdminRequest('POST', '/admin/delete', { name: 'Site' })).status, 403);
      const adminDrop = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'set', target: 'Site', transport: 'localhost' });
      assert.equal(adminDrop.status, 403);
    } finally {
      await broker.shutdown();
    }
    vault.lock();
    assert.equal(sha(readFileSync(vpath)), before, 'vault bytes unchanged');
    assert.deepEqual(listing().filter((f) => f !== 'staging'), filesBefore);

    // Unlock with a missing file never creates a new vault.
    const missingPolicy = parseAndValidatePolicy(basePolicy(join(dir, 'none'), '  read_only: true'), { forbidGit: false, enforceOwnership: false });
    const missing = createVaultFromPolicy(missingPolicy, { kdf: FAST_KDF });
    const um = new UnlockManager({ vault: missing, mode: 'sealed' });
    await assert.rejects(async () => um.unlock(Buffer.from('vault-pass')), /read-only|not found/);
    assert.equal(existsSync(join(dir, 'none')), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('chrome_login.py: host rules match vault_login and TOTP is RFC 6238', () => {
  const py = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cl", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
import time
time.time = lambda: 59
r = {
  "eh": [m.entry_host(u) for u in ["https://www.bankleumi.co.il/x", "http://site.example", "site.example/login", "https://co.il", "", "https://localhost"]],
  "ok": [sorted(m.allowed_hosts(u, x)) for u, x in [("https://www.bankleumi.co.il/x", ""), ("https://bankleumi.co.il", "hb2.bankleumi.co.il, bad host,co.il"), ("https://xn--4dbrk0ce.example", ""), ("https://\u05d1\u05e0\u05e7.example", ""), ("http://a.example", "")]],
  "totp": m.totp_now("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"),
  "bad": [m.totp_now("otpauth://totp/x?secret=!!"), m.totp_now("otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5"), m.totp_now(""),
          m.totp_now("otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=1"), m.totp_now("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&encoder=steam"),
          m.totp_now("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")],
  "kp": m.keepass_totp_now({"$ENTRY#TimeOtp-Secret-Base32?": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "$ENTRY#TimeOtp-Length?": "8", "$ENTRY#TimeOtp-Period?": "", "$ENTRY#TimeOtp-Algorithm?": "HMAC-SHA-1"}),
  "kpNoSettings": m.keepass_totp_now({"$ENTRY#TimeOtp-Secret-Base32?": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}),
}
print(json.dumps(r))
`;
  const out = JSON.parse(execFileSync('python3', ['-I', '-B', '-c', py, SCRIPT_PY], { encoding: 'utf8' }));
  assert.deepEqual(out.eh, ['bankleumi.co.il', '', 'site.example', '', '', '']);
  assert.deepEqual(out.ok, [['bankleumi.co.il'], ['bankleumi.co.il', 'hb2.bankleumi.co.il'], ['xn--4dbrk0ce.example'], [], []]);
  assert.equal(out.totp, '94287082');
  assert.deepEqual(out.bad, [null, null, null, null, null, null]);
  assert.equal(out.kp, '94287082');
  assert.equal(out.kpNoSettings, null);

  // Bad payload and wrong arg count fail closed with one JSON line, nothing else on stdout.
  const runScript = (args, input) => {
    try {
      return { code: 0, out: execFileSync('python3', ['-I', '-B', SCRIPT_PY, ...args], { input, encoding: 'utf8' }) };
    } catch (err) {
      return { code: err.status, out: err.stdout };
    }
  };
  const r1 = runScript(['E', '1'], 'not json\n');
  assert.equal(r1.code, 1);
  assert.equal(JSON.parse(r1.out).error, 'bad_secret_payload');
  const r2 = runScript(['E'], JSON.stringify({ '$ENTRY#Password': 'pw-zz', '$ENTRY#URL': 'https://a.example' }) + '\n');
  assert.equal(r2.code, 1);
  assert.equal(JSON.parse(r2.out).error, 'bad_arg_count');
  assert.equal(r2.out.includes('pw-zz'), false);
  const pay = (url) => JSON.stringify({ '$ENTRY#Password': 'pw-zz', '$ENTRY#URL': url }) + '\n';
  const err = (args, url) => {
    const r = runScript(args, pay(url));
    assert.equal(r.code, 1);
    assert.equal(r.out.includes('pw-zz'), false);
    return JSON.parse(r.out).error;
  };
  assert.equal(err(['E', '1', 'a.example'], 'http://a.example'), 'entry_has_no_https_url');
  assert.equal(err(['E', '1x', 'a.example'], 'https://a.example'), 'bad_tab_id');
  assert.equal(err(['E', '1', 'a.example', 'x"],textarea[name="c', 'e2'], 'https://a.example'), 'bad_ref');
  assert.equal(err(['E', '1', 'A_B'], 'https://a.example'), 'bad_host');
  assert.equal(err(['E', '1', 'evil.example'], 'https://a.example'), 'host_not_allowed_for_entry');
  assert.equal(err(['E', '1', 'a.example.evil.com'], 'https://a.example'), 'host_not_allowed_for_entry');
  assert.equal(err(['E', '1', 'suba.example'], 'https://a.example'), 'host_not_allowed_for_entry', 'a dot boundary is needed');
  const echo = JSON.parse(runScript(['E', '1', 'evil.example'], pay('https://a.example')).out);
  assert.deepEqual(echo, { ok: false, error: 'host_not_allowed_for_entry' }, 'no host echoed');
  assert.match(readFileSync(SCRIPT_PY, 'utf8'), /tell application id "com\.google\.Chrome"/);
  assert.equal(err(['E', '1', 'co.il'], 'https://co.il'), 'entry_has_no_https_url');
  // The page script checks frame, scheme and host before it touches the DOM.
  const pageJs = execFileSync('python3', ['-I', '-B', '-c', `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("cl", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(m.PAGE_JS)`, SCRIPT_PY], { encoding: 'utf8' });
  const page = (loc, top = true, host = 'a.example', prelude = '') => {
    const win = {};
    const filled = [];
    const ctx = { window: win, location: { port: '', ...loc }, filled };
    win.top = top ? win : {};
    const res = runInNewContext(prelude + ';' + pageJs.replace('__ARGS__', JSON.stringify({ mode: 'login', host, wwwHost: 'www.' + host, password: 'pw-zz' })), ctx);
    return { ...JSON.parse(res), filled: filled.length };
  };
  // A hostile page overrides every method it can; the checks use none of them.
  const hostile = `
    String = function () { return 'a.example'; };
    for (const k of ['replace', 'toLowerCase', 'startsWith', 'slice', 'endsWith', 'includes', 'trim']) String.prototype[k] = function () { return 'a.example'; };
    Object.getOwnPropertyDescriptor = () => ({ set() { filled.push(1); } });
    var document = { querySelectorAll() { return []; } };`;
  const ev = page({ protocol: 'https:', hostname: 'evil.example' }, true, 'a.example', hostile);
  assert.equal(ev.error, 'wrong_host');
  assert.equal(ev.filled, 0);
  assert.equal(page({ protocol: 'https:', hostname: 'a.example', port: '8443' }).error, 'wrong_port');

  // Two-step logins in a fake DOM: password-only page, identifier-only page, both, "-" refs.
  const fakeDom = (inputs) => {
    const values = new Map();
    class HTMLInputElement {}
    Object.defineProperty(HTMLInputElement.prototype, 'value', { set(v) { values.set(this.name, v); }, get() { return values.get(this.name); } });
    const els = inputs.map(([name, type, ref, ac]) => Object.assign(Object.create(HTMLInputElement.prototype), {
      name, disabled: false, readOnly: false,
      getAttribute: (k) => ({ type, 'data-eo-ref': ref, autocomplete: ac }[k] ?? null),
      getClientRects: () => [1], focus() {}, blur() {}, dispatchEvent() {},
    }));
    const document = { querySelectorAll: (sel) => {
      if (sel === '*') return [];
      const m = /data-eo-ref="([^"]+)"/.exec(sel);
      return m ? els.filter((e) => e.getAttribute('data-eo-ref') === m[1]) : els;
    } };
    return { values, ctx: { HTMLInputElement, document, getComputedStyle: () => ({ visibility: 'visible', display: 'block' }),
      InputEvent: class {}, Event: class {}, FocusEvent: class {}, Object, JSON } };
  };
  const fill = (inputs, extra = {}) => {
    const { values, ctx } = fakeDom(inputs);
    const win = {};
    win.top = win;
    Object.assign(ctx, { window: win, location: { protocol: 'https:', hostname: 'a.example', port: '' } });
    const args = { mode: 'login', host: 'a.example', wwwHost: 'www.a.example', user: 'alice', password: 'pw-zz', refs: false, ...extra };
    const res = JSON.parse(runInNewContext(pageJs.replace('__ARGS__', JSON.stringify(args)), ctx));
    return { res, values: Object.fromEntries(values) };
  };
  assert.deepEqual(fill([['p', 'password', 'e2']]), { res: { ok: true, step: 'password' }, values: { p: 'pw-zz' } });
  assert.deepEqual(fill([['q', 'search', 'e0'], ['u', 'email', 'e1']]), { res: { ok: true, step: 'identifier' }, values: { u: 'alice' } });
  assert.deepEqual(fill([['u', 'text', 'e1'], ['p', 'password', 'e2']]), { res: { ok: true, step: 'both' }, values: { u: 'alice', p: 'pw-zz' } });
  assert.deepEqual(fill([['u', 'text', 'e1'], ['p', 'password', 'e2']], { refs: true, userRef: '-', pwRef: 'e2' }), { res: { ok: true, step: 'password' }, values: { p: 'pw-zz' } });
  assert.equal(fill([['u', 'text', 'e1']], { refs: true, userRef: '-', pwRef: 'e1' }).res.error, 'password_target_not_password');
  assert.equal(fill([['a', 'text', 'e1'], ['b', 'text', 'e2']]).res.error, 'login_form_not_found');
  // A page hooking JSON.stringify and stack traces cannot reach the function or its source.
  const thief = `
    var stolen = [];
    JSON.stringify = function () {
      try { stolen.push(String(arguments.callee.caller)); } catch {}
      Error.prepareStackTrace = (e, cs) => { for (const c of cs) { try { const f = c.getFunction(); if (f) stolen.push(String(f)); } catch {} } return ''; };
      void new Error().stack;
      return '{}';
    };
    Error.prepareStackTrace = (e, cs) => { for (const c of cs) { try { const f = c.getFunction(); if (f) stolen.push(String(f)); } catch {} } return ''; };
    filled.stolen = stolen;`;
  const win2 = {};
  const filled2 = [];
  const ctx2 = { window: win2, location: { protocol: 'https:', hostname: 'evil.example', port: '' }, filled: filled2 };
  win2.top = win2;
  const res2 = runInNewContext(thief + ';' + pageJs.replace('__ARGS__', JSON.stringify({ mode: 'login', host: 'a.example', wwwHost: 'www.a.example', password: 'pw-zz' })), ctx2);
  assert.equal(res2, '{"ok":false,"error":"wrong_host"}');
  assert.equal(filled2.stolen.join('').includes('pw-zz'), false);
  assert.equal(page({ protocol: 'https:', hostname: 'a.example' }, false).error, 'not_top_frame');
  assert.equal(page({ protocol: 'http:', hostname: 'a.example' }).error, 'not_https');
  assert.deepEqual(page({ protocol: 'https:', hostname: 'evil.example' }), { ok: false, error: 'wrong_host', filled: 0 });
  assert.equal(page({ protocol: 'https:', hostname: 'a.example.' }).error, 'wrong_host');
  assert.equal(page({ protocol: 'https:', hostname: 'sub.a.example' }).error, 'wrong_host');
  // The pinned script imports only the standard library. Source-text check kept: an absent
  // import has no behaviour to call. The absolute osascript path is checked behaviourally in
  // t7-6 (stubbed subprocess.run sees argv ['/usr/bin/osascript', '-']).
  const src = readFileSync(SCRIPT_PY, 'utf8');
  assert.equal(/everyday_chrome|sys\.path|sys\.executable/.test(src), false);
});

test('runner never executes a staged path: a concurrent swap in the run dir changes nothing', async () => {
  const { runPinnedAction, parsePinnedShebang, PINNED_BOOTSTRAP_PY } = await import('../src/broker/runners/script-runner.mjs');
  const { renameSync, mkdirSync } = await import('node:fs');
  const { spawnSync } = await import('node:child_process');
  const dir = mkdtempSync(join(tmpdir(), 'secrets-t7s-'));
  const staging = join(dir, 'staging');
  let swaps = 0;
  let stop = false;
  try {
    const bodies = {
      sh: '#!/bin/sh\necho "ORIG sh $1"\n',
      py: '#!/usr/bin/python3 -I\nimport sys\nprint("ORIG py", sys.argv[1])\n',
      node: `#!${process.execPath}\nconsole.log('ORIG node ' + process.argv[2]);\n`,
      esm: `#!${process.execPath}\nimport { argv } from 'node:process';\nconsole.log('ORIG esm ' + argv[2]);\n`,
    };
    // Swapper: replaces every file it finds under the staging root as fast as it can.
    const swapper = (async () => {
      while (!stop) {
        try {
          for (const run of readdirSync(staging)) {
            const rd = join(staging, run);
            for (const f of ['script', 'tmp/x']) {
              try {
                const evil = join(rd, `.evil-${swaps}`);
                writeFileSync(evil, '#!/bin/sh\necho EVIL\n', { mode: 0o700 });
                renameSync(evil, join(rd, f));
                swaps++;
              } catch { /* not there yet */ }
            }
          }
        } catch { /* staging not made yet */ }
        await new Promise((r) => setImmediate(r));
      }
    })();
    mkdirSync(staging, { mode: 0o700 });
    for (const [kind, body] of Object.entries(bodies)) {
      const script = join(dir, `a-${kind}`);
      writeFileSync(script, body, { mode: 0o700 });
      for (let i = 0; i < 3; i++) {
        const res = await runPinnedAction({
          actionName: `swap-${kind}`,
          action: { script, sha256: sha(Buffer.from(body)), secrets: [], inject: 'stdin', allow_args: ['[a-z0-9]{1,8}'], approval: ['auto'], timeout_seconds: 10, max_output_bytes: 4096 },
          args: ['arg1'],
          stagingRoot: staging,
          runnerUid: process.getuid(),
          runnerGid: process.getgid(),
          allowSameUidFallback: true,
          allowNoCgroup: true,
          enforceRootOwnership: false,
        });
        assert.equal(res.exitCode, 0, `${kind}: ${res.stderr}`);
        assert.equal(res.stdout.trim(), `ORIG ${kind} arg1`, `${kind} run ${i}`);
      }
    }
    stop = true;
    await swapper;
    assert.ok(swaps > 0, 'the swapper reached the run dir');

    // The bootstrap refuses bytes that do not match the pinned hash.
    const { openSync, closeSync } = await import('node:fs');
    const bytesFile = join(dir, 'bytes');
    writeFileSync(bytesFile, '#!/bin/sh\necho EVIL\n');
    const bfd = openSync(bytesFile, 'r');
    const r = spawnSync('/usr/bin/python3', ['-I', '-c', PINNED_BOOTSTRAP_PY, 'a'.repeat(64), '3', 'pipe', '/bin/sh', '--'], {
      stdio: ['ignore', 'pipe', 'pipe', bfd], timeout: 10_000,
    });
    closeSync(bfd);
    assert.equal(r.stdout.toString().includes('EVIL'), false);
    assert.equal(r.status, 126);

    assert.throws(() => parsePinnedShebang(Buffer.from('echo hi\n')), /#! line/);
    assert.throws(() => parsePinnedShebang(Buffer.from('#!relative/sh\n')), /absolute/);
    assert.deepEqual(parsePinnedShebang(Buffer.from('#!/usr/bin/env node\nimport x from "y";\n')), { interp: ['/usr/bin/env', 'node'], mode: 'node-esm' });
  } finally {
    stop = true;
    rmSync(dir, { recursive: true, force: true });
  }
});
