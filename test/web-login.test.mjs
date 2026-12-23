// The Linux website login from the agent's command to the login service: the broker action, the page and host
// checks, approvals, one-time codes, sessions and the CLI. The service is a fake here (ci/login-browser-system.mjs
// has the real one). Fake vault and passwords only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { LOGIN_ACTION, SELECTOR_FIELDS } from '../src/broker/login-action.mjs';
import { LoginPageStore, pageForMessage } from '../src/broker/login-pages.mjs';
import { applyPolicyEdit, assertPinsKept, summarizePolicy } from '../src/broker/policy-edit.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager, initVaultWithUnattendedRecovery } from '../src/broker/storage/unlock.mjs';
import { BROKER_CODES, loginCodes, parseLoginAddress, runWebLogin } from '../src/broker/web-login.mjs';
import { LOGIN_ERRORS } from '../src/cli/login-errors.mjs';
import { pageAddress, runSecretsCli } from '../src/cli/secrets-cli.mjs';
import { ERROR_CODES, parseLoginRequest } from '../src/login-browser/request.mjs';
import { editVault } from './helpers/edit-vault.mjs';
import { makeTempDir } from './helpers/index.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const PASS = 'Fake-Master-Pass-14';
const OWNER = 'whatsapp:10000000001';
const CHAT = OWNER;
const LOGIN = 'https://site.example/login';
const SEED = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // RFC 6238: "12345678901234567890"
const SID = (n) => String(n).padStart(32, '0');

const ENTRIES = [
  { Title: 'Site', UserName: 'someone', Password: 'FAKEPW-site', URL: 'https://site.example', otp: `otpauth://totp/x?secret=${SEED}` },
  { Title: 'Picky', UserName: 'p', Password: 'FAKEPW-picky', URL: 'https://picky.example', AngeliaHosts: 'login.other.example', AngeliaUserSelector: '#who', AngeliaSuccessSelector: ' .home ' },
  { Title: 'Bank', UserName: 'b', Password: 'FAKEPW-bank', URL: 'https://bank.example', tags: ['bank'] },
  { Title: 'Twin', UserName: 'one', Password: 'FAKEPW-1', URL: 'https://twin.example' },
  { Title: 'Twin', UserName: 'two', Password: 'FAKEPW-2', URL: 'https://twin.example' },
  { Title: 'Empty', UserName: 'e', URL: 'https://empty.example' },
  { Title: 'Slow', UserName: 's', Password: 'FAKEPW-slow', URL: 'https://slow.example', otp: `otpauth://totp/x?secret=${SEED}&period=300` },
];

async function makeVault(path) {
  const v = new KdbxVault(path, { kdf: FAST_KDF });
  await v.create(PASS);
  v.lock();
  await editVault(path, PASS, ENTRIES);
}

const policyText = (path, { levels = 'default: every', action = 'builtin: login-browser\n    approval: [ask]', backend = 'kdbx' } = {}) => `version: 1
owners: ["${OWNER}"]
vault:
  backend: ${backend}
  path: ${path}
  unlock: sealed
actions:
  web-login:
    ${action}
profiles:
  ops:
    allow_actions: [web-login]
    chats: ["${CHAT}"]
  other:
    allow_actions: [web-login]
    chats: ["whatsapp:chat2"]
  none:
    chats: ["whatsapp:chat3"]
approval_levels:
  ${levels}
`;

async function setup(t, opts = {}) {
  const dir = makeTempDir(t);
  await makeVault(join(dir, 'v.kdbx'));
  const policy = parseAndValidatePolicy(policyText(join(dir, 'v.kdbx'), opts));
  const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
  await vault.open(PASS);
  const h = { sent: [], notices: [], audit: [], vault, n: 0, skip: 0, dir };
  h.later = () => { h.skip += 3_600_000; }; // past the limit for approval requests
  h.answer = () => ({ ok: true, confirmed: false, steps: ['user', 'password'], browser: 'open', session: SID(++h.n), expires_in_ms: 1_800_000 });
  h.socket = join(dir, 'login.sock');
  writeFileSync(h.socket, '');
  h.broker = new BrokerCore({
    policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'), platform: 'linux',
    approvalEngine: new ApprovalEngine({ now: () => Date.now() + h.skip }), loginPages: new LoginPageStore(join(dir, 'login-pages.json')),
    loginSocket: h.socket,
    loginRequest: async (r) => { h.sent.push(r); parseLoginRequest(structuredClone(r.body)); return { status: 200, json: await h.answer(r) }; },
    audit: { record: (e) => h.audit.push(e), getArchiveStatus: () => ({ archiveCount: 0 }), tail: () => h.audit },
    enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, allowSameUidFallback: true,
    allowNoCgroup: true, onNotice: (n) => h.notices.push(n), ...opts.broker,
  });
  t.after(() => h.broker.shutdown());
  h.req = (path, body) => h.broker.handleAgentRequest('POST', path, { profile: 'ops', chatKey: CHAT, ...body });
  h.run = (args = ['Site', LOGIN], extra = {}) => h.req('/run', { action: 'web-login', args, ...extra });
  h.notice = (r) => h.notices.find((n) => n.approvalId === r.json.approvalId).text;
  h.yes = async (r, extra = {}) => {
    assert.equal(r.status, 202, `should ask: ${JSON.stringify(r.json)}`);
    return h.req('/owner/approve', { ownerId: OWNER, code: /\/secret approve (\S+)/.exec(h.notice(r))[1], ...extra });
  };
  h.asked = async (args, extra = {}, answer = {}) => {
    const r = await h.run(args, extra);
    await h.yes(r, answer);
    return h.run(args, { ...extra, approvalId: r.json.approvalId, waitMs: 10_000 });
  };
  /** The CLI, wired to this broker as the plugin does it. The owner says yes at once, unless `quiet`. */
  h.cli = async (argv, { profile = {}, quiet = false, session = async () => assert.fail('no session request'), ...deps } = {}) => {
    const out = [];
    const err = [];
    const paths = [];
    const call = async (path, data) => {
      paths.push(path);
      const route = path.replace('/plugins/secrets', '');
      const r = await h.req(route, { ...profile, ...data, ...(route === '/run' ? { pollApproval: true } : {}) });
      if (r.json.status === 'approval_required' && !quiet) await h.yes(r);
      return r.status < 300 ? { ok: true, json: r.json } : { ok: false, error: r.json.error };
    };
    const code = await runSecretsCli(argv, { call, session, platform: 'linux', out: (s) => out.push(s), err: (s) => err.push(s), ...deps });
    return { code, out: out.join('\n'), err: err.join('\n'), paths };
  };
  return h;
}

test('one yes gives a signed-in browser; the values go to the service only', async (t) => {
  const h = await setup(t);
  const asked = await h.run();
  const text = h.notice(asked);
  assert.match(text, /^🔐 \u2068ops\u2069 wants to log in to \u2068site\.example\u2069\nEntry: \u2068Site\u2069\n/);
  assert.match(text, /⚠️ New page: \u2068`site\.example\/login`\u2069\n/);
  assert.match(text, /in a browser on the server that stays signed in for up to 30 minutes/);
  assert.equal(h.sent.length, 0, 'nothing before the yes');
  await h.yes(asked);
  const done = await h.run(undefined, { approvalId: asked.json.approvalId, waitMs: 10_000 });
  assert.deepEqual(done, { status: 200, json: { ok: true, session: SID(1), confirmed: false, expiresInMs: 1_800_000 } });
  assert.equal(h.sent.length, 1);
  const { socketPath, method, path, body } = h.sent[0];
  assert.deepEqual([socketPath, method, path], [h.socket, 'POST', '/login']);
  assert.deepEqual({ ...body, values: { ...body.values, codes: body.values.codes.length } }, {
    entry: 'Site', login_url: LOGIN, selectors: {}, values: { user: 'someone', password: 'FAKEPW-site', codes: 5 },
  });
  const seen = JSON.stringify([done, h.audit, h.notices]);
  for (const secret of ['FAKEPW', SEED, ...body.values.codes.map((c) => c.code)]) assert.ok(!seen.includes(secret), 'no value in an answer, a message or the audit');
  assert.ok(!JSON.stringify(body).includes(SEED), 'the TOTP seed stays in the broker');
  assert.ok(h.audit.some((a) => a.op === 'action-run' && a.verdict === 'ok' && /not confirmed/.test(a.detail)));
});

test('the page: a new one asks at each level, an approved one follows the level, another one asks again', async (t) => {
  const h = await setup(t, { levels: 'default: none' });
  assert.equal((await h.asked()).json.ok, true);
  assert.equal((await h.run()).status, 200, 'approved page, level none');
  for (const url of ['https://site.example/comments/new', `${LOGIN}?p=2`, `${LOGIN}#/settings`, 'https://www.site.example/login']) {
    assert.equal((await h.run(['Site', url])).status, 202, url);
  }
  h.later();
  const pages = await h.req('/owner/pages', { ownerId: OWNER, op: 'list' });
  assert.deepEqual(pages.json.pages.map((p) => [p.title, p.action, p.text]), [['Site', 'web-login', 'site.example/login']]);
  assert.equal((await h.req('/owner/pages', { ownerId: OWNER, op: 'forget', id: 'all' })).status, 200);
  assert.equal((await h.run()).status, 202, 'a page that the owner forgot asks again');
  // A subdomain fits, says so, and has no free pass.
  const sub = await h.run(['Site', 'https://accounts.site.example/login']);
  assert.match(h.notice(sub), /New page: \u2068`accounts\.site\.example\/login`/);
  assert.match(h.audit.findLast((a) => a.request).request, /host fits as: subdomain/);
  // A random "state" is the same page, and the service gets the address of now.
  const at = (s) => `${LOGIN}?state=${s}`;
  assert.equal((await h.asked(['Site', at('a1B2c3D4e5F6g7H8i9')])).json.ok, true);
  assert.equal((await h.run(['Site', at('z9Y8x7W6v5U4t3S2r1')])).status, 200);
  assert.equal(h.sent.at(-1).body.login_url, at('z9Y8x7W6v5U4t3S2r1'));
  assert.doesNotMatch(JSON.stringify([h.notices, h.audit]), /a1B2c3D4e5F6g7H8i9/);
});

test('levels: a window, money entries, twins', async (t) => {
  const h = await setup(t, { levels: 'default: window:8h' });
  assert.equal((await h.asked()).json.ok, true);
  assert.equal((await h.run()).status, 200, 'inside the window');
  assert.equal((await h.run(undefined, { profile: 'other', chatKey: 'whatsapp:chat2' })).status, 202, 'a window is per profile');
  const bank = ['Bank', 'https://bank.example/login'];
  assert.equal((await h.asked(bank)).json.ok, true);
  assert.equal((await h.run(bank)).status, 202, 'a money entry asks each time');
  h.later();
  // Two entries with one title: the owner picks, or the agent names the user.
  const twin = ['Twin', 'https://twin.example/login'];
  assert.equal((await h.asked(twin, {}, { choice: 2 })).json.ok, true);
  assert.equal(h.sent.at(-1).body.values.password, 'FAKEPW-2');
  assert.equal((await h.asked(['Twin/one', twin[1]])).json.ok, true);
  assert.equal(h.sent.at(-1).body.values.password, 'FAKEPW-1');
  assert.equal((await h.run(['auto', LOGIN])).status, 200, 'auto finds the one entry, inside its window');
});

test('what is refused before the owner is asked', async (t) => {
  const h = await setup(t);
  for (const [args, status, re] of [
    [['Site', 'https://evil.example/login'], 404, /not found or not usable/],
    [['Site', 'https://site.example.evil.example/'], 404, /not found or not usable/],
    [['No such entry', LOGIN], 404, /not found or not usable/],
    [['Empty', 'https://empty.example/'], 404, /not found or not usable/],
    [['Site', 'http://site.example/login'], 400, /not https/],
    [['Site', 'https://site.example:8443/login'], 400, /standard https port/],
    [['Site', 'https://x@site.example/login'], 400, /user name/],
    [['Site', 'https://site.example'], 400, /in the form that a browser shows/],
    [['Site', 'https://SITE.example/login'], 400, /in the form that a browser shows/],
    [['Site', '42'], 400, /not a URL/],
    [['Site', ''], 400, /is empty/],
    [['Site', `${LOGIN}?q=${'a b'.repeat(900)}`], 400, /too long \(over 2048/],
    [['Site', `${LOGIN}?${'a=1&'.repeat(30)}b=2`], 400, /too many parameters .*over 30/],
    [['Site', `${LOGIN}?a=\u202eb`], 400, /unexpected characters/],
    [['Site', `${LOGIN}?a=1\nPage host: "good.example"`], 400, /unexpected characters/],
  ]) {
    const r = await h.run(args);
    assert.equal(r.status, status, `${args}: ${JSON.stringify(r.json)}`);
    assert.match(r.json.error, re);
  }
  assert.equal((await h.run(undefined, { profile: 'none', chatKey: 'whatsapp:chat3' })).status, 403);
  assert.equal(h.notices.filter((n) => n.approvalId).length, 0);
  assert.equal(h.sent.length, 0);
});

test('no login service: said before the owner is asked', async (t) => {
  for (const loginSocket of [null, '/no/such/login.sock']) {
    const h = await setup(t, { broker: { loginSocket } });
    const r = await h.run();
    assert.deepEqual([r.status, h.notices.length], [503, 0]);
    assert.match(r.json.error, /install-broker\.sh --login-browser --enable/);
  }
});

test('selectors come from the entry; its own hosts fit', async (t) => {
  const h = await setup(t);
  assert.equal((await h.asked(['Picky', 'https://login.other.example/in'])).json.ok, true);
  assert.deepEqual(h.sent[0].body.selectors, { user: '#who', success: '.home' });
  assert.equal(h.sent[0].body.values.codes, undefined);
  assert.equal((await h.run(['Picky', 'https://sub.login.other.example/in'])).status, 404, 'an AngeliaHosts host is exact');
});

test('one login at a time; a failed login gives its code and does not stop the next', async (t) => {
  const h = await setup(t, { levels: 'default: none' });
  await h.asked();
  let now = 0;
  let most = 0;
  const good = h.answer;
  h.answer = async () => { most = Math.max(most, ++now); await new Promise((r) => setTimeout(r, 30)); now--; return h.sent.length === 2 ? { ok: false, error: 'login_rejected' } : good(); };
  h.sent.length = 0;
  const all = await Promise.all([h.run(), h.run(), h.run(undefined, { profile: 'other', chatKey: 'whatsapp:chat2' })]);
  assert.equal(most, 1);
  assert.deepEqual(all.map((r) => r.json.error ?? 'ok').sort(), ['login_rejected', 'ok', 'ok']);
  assert.ok(h.audit.some((a) => a.op === 'action-run' && a.verdict === 'failed' && a.detail.endsWith(' login_rejected')));
});

test('answers of the service: only known codes and a well-formed session go on', async () => {
  const secrets = (over = {}) => new Map(Object.entries({ Password: 'FAKEPW-x', ...over }).map(([k, v]) => [k === 'Password' ? '$ENTRY#Password' : `$ENTRY#${k}?`, Buffer.from(v)]));
  const ask = (json, over) => runWebLogin({ secrets: secrets(over), title: 'x', pageUrl: LOGIN, socketPath: '/s', request: async () => { if (json instanceof Error) throw json; return { status: 200, json }; } });
  const okay = { ok: true, session: SID(1), confirmed: true, steps: ['password', 'x'], expires_in_ms: 5 };
  assert.deepEqual(await ask(okay), { ok: true, session: SID(1), confirmed: true, expiresInMs: 5, codesUsedUntil: 0 });
  for (const [json, error, over] of [
    [{ ok: false, error: 'extra_step' }, 'extra_step'],
    [{ ok: false, error: 'the page said FAKEPW-x' }, 'login_service_failed'],
    [{ ...okay, session: '../x' }, 'login_service_failed'],
    [{ ...okay, session: undefined, browser: 'closed' }, 'login_service_failed'],
    [Object.assign(new Error('FAKEPW-x'), { code: 'ENOENT' }), 'no_login_service'],
    [new Error('timed out FAKEPW-x'), 'login_service_failed'],
    [{ ok: false, error: 'code_needed' }, 'code_needed'],
    [{ ok: false, error: 'code_needed' }, 'totp_unreadable', { otp: 'otpauth://hotp/x?secret=AAAA' }],
  ]) assert.deepEqual(await ask(json, over), { ok: false, error, codesUsedUntil: 0 });
});

test('one-time codes: RFC 6238 values, the time of one login, unknown forms refused', () => {
  const codes = (fields, now) => loginCodes((n) => fields[n] ?? '', now);
  const uri = (q) => ({ otp: `otpauth://totp/x?${q}` });
  assert.equal(codes(uri(`secret=${SEED}&digits=8`), 59_000)[0].code, '94287082');
  assert.equal(codes(uri(`secret=${SEED}&digits=8`), 1_111_111_109_000)[0].code, '07081804');
  const SEED32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA';
  assert.equal(codes({ 'TimeOtp-Secret-Base32': SEED32, 'TimeOtp-Length': '8', 'TimeOtp-Algorithm': 'HMAC-SHA-256' }, 59_000)[0].code, '46119246');
  const list = codes(uri(`secret=${SEED}`), 59_000);
  assert.deepEqual([list[0].not_before, list[0].not_after], [30_000, 60_000]);
  assert.ok(list.at(-1).not_after >= 59_000 + 120_000, 'enough for the whole login');
  assert.ok(codes(uri(`secret=${SEED}&period=15`), 0).length <= 10);
  assert.deepEqual(codes({}, 0), []);
  for (const bad of [{ otp: `otpauth://hotp/x?secret=${SEED}` }, { otp: SEED }, uri(`secret=${SEED}&encoder=steam`), uri(`secret=${SEED}&secret=${SEED}`), uri(`secret=${SEED}&digits=5`),
    uri(`secret=${SEED}&period=1`), uri(`secret=${SEED}&algorithm=md5`), uri(`secret=${SEED}&algorithm=constructor`), uri('secret=1'), uri('secret=')]) assert.throws(() => codes(bad, 0), JSON.stringify(bad));
});

test('policy: a builtin takes the approval only, and an edit from the chat keeps it', () => {
  const parse = (o) => parseAndValidatePolicy(policyText('/var/x/v.kdbx', o));
  const p = parse();
  assert.equal(p.actions['web-login'].sha256, LOGIN_ACTION.sha256);
  for (const [o, re] of [
    [{ action: 'builtin: other' }, /must be "login-browser"/],
    [{ action: 'builtin: login-browser\n    script: /x' }, /unknown key "script"/],
    [{ action: 'builtin: login-browser\n    secrets: []' }, /unknown key "secrets"/],
    [{ action: 'builtin: login-browser\n    approval: auto' }, /needs approval ask or ask-2fa/],
    [{ backend: 'local-aes' }, /kdbx/],
  ]) assert.throws(() => parse(o), re);
  assert.deepEqual(parse({ action: 'builtin: login-browser' }).actions['web-login'].approval, ['ask']);
  const edited = applyPolicyEdit(policyText('/var/x/v.kdbx'), { op: 'set', kind: 'action', name: 'web-login', level: 'window:1h' });
  const next = parseAndValidatePolicy(edited.text);
  assert.doesNotThrow(() => assertPinsKept(p, next, null));
  assert.match(summarizePolicy(next), /Action web-login \(website login on this server\): own approval ask, effective window:1h.*asks on each new page/);
});

test('the CLI: login, sessions, close', async (t) => {
  const h = await setup(t);
  const r = await h.cli(['login', 'Site', 'site.example/login']);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.err, 'waiting for approval in your DM (the owner answers there)');
  const address = `ws+unix:/run/angelia-secrets/login-session.sock:/session/${SID(1)}`;
  assert.deepEqual(r.out.split('\n'), [
    'ok: the login was typed and sent, and the login box is gone. Look at the page now: it must show the account.',
    `session: ${address}`,
    'ends: in 30 minutes, or with: angelia-secrets close all',
    'Python Playwright (one client at a time):',
    `  browser = p.chromium.connect_over_cdp("${address}")`,
    '  page = browser.contexts[0].pages[0]',
  ]);
  const good = h.answer;
  h.answer = () => ({ ...good(), confirmed: true });
  assert.match((await h.cli(['login', 'Site', LOGIN])).out, /^ok: signed in\n/);

  const asks = [];
  const open = new Set([SID(2)]);
  const session = async (method, path) => {
    asks.push(`${method} ${path}`);
    const id = path.split('/')[2];
    if (!open.has(id)) return { ok: false, error: 'session_expired' };
    if (method === 'POST') open.delete(id);
    return method === 'POST' ? { ok: true } : { ok: true, connected: true, expires_in_ms: 60_000 * 12 };
  };
  const list = await h.cli(['sessions'], { session });
  assert.deepEqual([list.code, list.out], [0, `${SID(2)}  site.example  ends in 12 minutes, in use`], 'one has ended');
  const other = await h.cli(['sessions'], { session, profile: { profile: 'other', chatKey: 'whatsapp:chat2' } });
  assert.deepEqual([other.code, other.out], [0, 'no open session'], 'another profile does not learn the id');
  assert.equal((await h.cli(['close'], { session, readStdin: async () => `ws+unix:/x:/session/${SID(2)}\n` })).out, `closed ${SID(2)}`);
  assert.equal(asks.at(-1), `POST /session/${SID(2)}/close`);
  assert.equal((await h.cli(['close'], { session, readStdin: async () => SID(2) })).out, 'this session is not open (any more)');
  assert.equal((await h.cli(['close', 'all'], { session })).out, 'no open session');
  for (const [args, text] of [[['close', SID(2)], ''], [['close', 'x'], ''], [['close'], 'x'], [['close'], '']]) assert.equal((await h.cli(args, { readStdin: async () => text })).code, 2, 'an id is never an argument');
  const gone = await h.cli(['sessions'], { session: async () => { throw Object.assign(new Error('x'), { code: 'ENOENT' }); } });
  assert.equal(gone.code, 1);
  assert.match(gone.err, /does not run on this server/);
});

test('the CLI: errors in plain words, for each code', async (t) => {
  for (const code of [...ERROR_CODES, ...BROKER_CODES]) assert.ok(LOGIN_ERRORS[code]?.endsWith('.') || LOGIN_ERRORS[code].endsWith('--enable'), code);
  assert.deepEqual(Object.keys(LOGIN_ERRORS).filter((c) => ![...ERROR_CODES, ...BROKER_CODES].includes(c)), []);
  for (const field of Object.keys(SELECTOR_FIELDS)) assert.ok(Object.values(LOGIN_ERRORS).some((x) => x.includes(field)), field);
  const h = await setup(t);
  h.answer = () => ({ ok: false, error: 'login_form_not_found' });
  const r = await h.cli(['login', 'Site', LOGIN]);
  assert.equal(r.code, 1);
  assert.match(r.err, /error: login_form_not_found\. No login box was found\..*AngeliaUserSelector/);
  assert.match((await h.cli(['login', 'Site', 'https://evil.example/'])).err, /not found or not usable/);
  assert.match((await h.cli(['match', LOGIN])).err || 'none', /none/);
  assert.equal((await h.cli(['match', 'nothing.example'])).out, 'no vault entry fits nothing.example');
  for (const [argv, re] of [
    [['totp', 'Site', LOGIN], /types the one-time code by itself/],
    [['login', 'Site', '42'], /give the address of the login page/],
    [['login', 'Site', 'nonsense'], /give the address of the login page/],
    [['login', 'Site', LOGIN, '-', '-'], /no field ref/],
    [['login', 'Site', LOGIN, '--host', 'site.example'], /no --host/],
  ]) {
    const x = await h.cli(argv);
    assert.deepEqual([x.code, x.paths], [2, []], argv.join(' '));
    assert.match(x.err, re);
  }
  assert.match((await h.cli(['login', 'Site', 'http://site.example/'])).err, /https/);
  // On a Mac the address is opened in Chrome (test/cli-open-page.test.mjs), never sent to the login browser.
  const mac = await h.cli(['login', 'Site', LOGIN], { platform: 'darwin', openTab: async () => { throw new Error('Chrome is closed'); } });
  assert.deepEqual([mac.code, mac.paths], [1, []]);
  assert.match(mac.err, /Chrome is closed/);
});

test('the CLI waits for a login that starts late, and gives up in the end', async () => {
  let now = 0;
  const steps = [
    { status: 'approval_required', approvalId: 'a' }, { status: 'approval_pending', approvalId: 'a', wait: 340_000 },
    { status: 'running', approvalId: 'a', wait: 100_000 }, { ok: true, session: SID(7), confirmed: true, expiresInMs: 1_800_000 },
  ];
  const go = async (list) => {
    const err = [];
    let i = 0;
    const code = await runSecretsCli(['login', 'Site', LOGIN], {
      platform: 'linux', now: () => now, out: () => {}, err: (s) => err.push(s),
      call: async () => { const s = list[Math.min(i++, list.length - 1)]; now += s.wait ?? 0; return { ok: true, json: s }; },
    });
    return [code, err.at(-1)];
  };
  assert.equal((await go(steps))[0], 0);
  assert.match((await go([{ status: 'approval_pending', approvalId: 'a', wait: 20_000 }]))[1], /no answer from the owner in time/);
  assert.match((await go([{ status: 'running', approvalId: 'a', wait: 20_000 }]))[1], /did not end in time/);
});

test('page addresses: what a person types becomes what a browser shows', () => {
  for (const [typed, want] of [
    [LOGIN, LOGIN], ['site.example', 'https://site.example/'], ['HTTPS://Site.example', 'https://site.example/'], ['site.example/#/login', 'https://site.example/#/login'],
    ['b\u00fccher.example/x', 'https://xn--bcher-kva.example/x'], ['http://site.example/', null], ['42', null], ['e12', null], ['-', null], ['file:///etc/x.y', null], ['a b.example', null], ['x@site.example', null],
  ]) {
    assert.equal(pageAddress(typed), want, typed);
    if (want) assert.equal(parseLoginAddress(want).ok, true, want);
  }
});

test('the values travel over a real socket, and an answer that never comes ends', async (t) => {
  const dir = makeTempDir(t);
  const socketPath = join(dir, 's');
  let got = '';
  const server = createServer((q, r) => { q.on('data', (d) => { got += d; }).on('end', () => r.end(JSON.stringify({ ok: true, session: SID(3), confirmed: true, steps: [], expires_in_ms: 1 }))); });
  await new Promise((r) => server.listen(socketPath, r));
  chmodSync(socketPath, 0o600);
  const secrets = new Map([['$ENTRY#Password', Buffer.from('FAKEPW-\u00e9"')], ['$ENTRY#UserName?', Buffer.from('u')]]);
  assert.equal((await runWebLogin({ secrets, title: 'x', pageUrl: LOGIN, socketPath })).session, SID(3));
  assert.deepEqual(parseLoginRequest(JSON.parse(got)).values, { user: 'u', password: 'FAKEPW-\u00e9"', codes: [] });
  await new Promise((r) => server.close(r));
  assert.deepEqual(await runWebLogin({ secrets, title: 'x', pageUrl: LOGIN, socketPath }), { ok: false, error: 'no_login_service', codesUsedUntil: 0 });
});

test('the example policy makes its own vault, and takes an edit that a password app made meanwhile', async (t) => {
  const dir = makeTempDir(t);
  const policy = parseAndValidatePolicy(readFileSync(new URL('../deploy/linux/policy.example.yaml', import.meta.url), 'utf8').replaceAll('/var/lib/angelia-secrets', dir));
  const start = async () => {
    const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
    // The broker's default for the key file (bin/angelia-secrets-broker.mjs).
    await initVaultWithUnattendedRecovery({ policy, stateDir: dir, unlockManager: new UnlockManager({ vault, mode: policy.vault.unlock, keyfilePath: join(dir, 'vault.key') }) });
    return vault;
  };
  (await start()).lock();
  await editVault(join(dir, 'vault.kdbx'), readFileSync(join(dir, 'vault.key'), 'utf8').trim(), [ENTRIES[1]]);
  const vault = await start();
  assert.equal(vault.getEntryFieldBufferByTitle('Picky', 'AngeliaUserSelector').toString(), '#who');
  vault.lock();
});

/** The service answers when the test lets it. */
function held(h) {
  const good = h.answer;
  const open = [];
  h.answer = () => new Promise((r) => open.push(() => r(good())));
  h.release = async () => { while (!open.length) await new Promise((r) => setTimeout(r, 2)); open.shift()(); };
}

test('one login runs and one waits per profile; the third is told so, and the places come free', async (t) => {
  const h = await setup(t, { levels: 'default: none' });
  await h.asked();
  const third = await h.run(['Site', `${LOGIN}?p=3`]); // asks, before the queue is full
  held(h);
  const first = h.run();
  const second = h.run();
  const r = await h.run();
  assert.equal(r.status, 429);
  assert.match(r.json.error, /one that waits/);
  assert.equal((await h.run(['Site', `${LOGIN}?p=4`])).status, 429, 'the owner is not asked for nothing');
  const other = h.run(undefined, { profile: 'other', chatKey: 'whatsapp:chat2' });
  await h.release();
  await h.release();
  await h.release();
  assert.deepEqual([(await first).status, (await second).status, (await other).status], [200, 200, 200], 'each profile has its own places');
  await h.yes(third);
  const last = h.run(['Site', `${LOGIN}?p=3`], { approvalId: third.json.approvalId, waitMs: 5000 });
  await h.release();
  assert.equal((await last).json.ok, true, 'the places are free again');
});

test('what changes while a login waits counts: a new password is used; a lock or a new policy ends it', async (t) => {
  const policyPath = join(makeTempDir(t), 'policy.yaml');
  const start = async () => {
    const h = await setup(t, { levels: 'default: none', broker: { policyPath, policyLoadOpts: { enforceOwnership: false } } });
    await h.asked();
    await h.asked(['Picky', 'https://picky.example/in']);
    h.sent.length = 0;
    held(h);
    const first = h.run();
    while (!h.sent.length) await new Promise((r) => setTimeout(r, 2));
    return { h, first, second: h.run(['Picky', 'https://picky.example/in']) };
  };
  const a = await start();
  await a.h.vault.set('Picky', Buffer.from('FAKEPW-new'));
  await a.h.release();
  await a.h.release();
  assert.equal((await a.second).json.ok, true);
  assert.equal(a.h.sent[1].body.values.password, 'FAKEPW-new');

  const b = await start();
  b.h.vault.lock();
  await b.h.release();
  assert.match((await b.second).json.error, /locked/i);
  assert.equal(b.h.sent.length, 1);

  const c = await start();
  writeFileSync(policyPath, policyText(join(c.h.dir, 'v.kdbx')), { mode: 0o600 });
  assert.deepEqual((await c.h.broker.handleAdminRequest('POST', '/admin/reload-policy')).json, { ok: true, actionsCount: 1 });
  await c.h.release();
  assert.match((await c.second).json.error, /policy changed/);
  assert.equal(c.h.sent.length, 1);
});

test('a second login with the same entry gets no code that the first one may have used', async (t) => {
  const h = await setup(t, { levels: 'default: none' });
  await h.asked();
  assert.equal((await h.run()).status, 200);
  const [one, two] = h.sent.map((s) => s.body.values.codes);
  const used = one.filter((c) => c.not_before <= Date.now()).map((c) => c.code);
  assert.ok(used.length > 0);
  assert.ok(two.length > 0 && two.every((c) => c.not_before >= one[0].not_after), 'the service waits for the next period');
  assert.deepEqual(loginCodes((n) => (n === 'otp' ? `otpauth://totp/x?secret=${SEED}&period=300` : ''), 10_000, 300_000).map((c) => c.not_before), [300_000], 'a long period too');
});

test('admin field: sets and removes a login field, and only those', async (t) => {
  const h = await setup(t);
  const admin = (body) => h.broker.handleAdminRequest('POST', '/admin/field', body, { uid: 0 });
  const set = await admin({ name: 'Site', field: 'AngeliaSuccessSelector', value: ' #in ' });
  assert.deepEqual(set, { status: 200, json: { ok: true, name: 'Site', field: 'AngeliaSuccessSelector', removed: false } });
  assert.equal((await h.asked()).json.ok, true);
  assert.deepEqual(h.sent.at(-1).body.selectors, { success: '#in' });
  assert.equal(h.sent.at(-1).body.values.password, 'FAKEPW-site', 'nothing else changed');
  assert.equal((await admin({ name: 'Site', field: 'AngeliaSuccessSelector', value: '' })).json.removed, true);
  h.later();
  assert.equal((await h.asked(['Site', `${LOGIN}?p=2`])).json.ok, true);
  assert.deepEqual(h.sent.at(-1).body.selectors, {});
  h.vault.lock();
  await h.vault.open(PASS);
  assert.equal(h.vault.getEntryFieldBufferByTitle('Site', 'Password').toString(), 'FAKEPW-site', 'saved');
  for (const [body, re] of [
    [{ name: 'Site', field: 'Password', value: 'x' }, /must be one of/], [{ name: ['Site'], field: 'AngeliaHosts', value: 'x' }, /must be text/], [{ name: 'Site', field: ['AngeliaHosts'], value: 'x' }, /must be text/], [{ field: 'AngeliaHosts', value: 'x' }, /must be text/], [{ name: 'Site', field: 'constructor', value: 'x' }, /must be one of/], [{ name: 'Site', field: 'URL', value: 'x' }, /must be one of/],
    [{ name: 'Site', field: 'AngeliaHosts', value: 'a\nb' }, /one line/], [{ name: 'Nope', field: 'AngeliaHosts', value: 'x.example' }, /no vault entry/], [{ name: 'Twin', field: 'AngeliaHosts', value: 'x.example' }, /ambiguous/],
  ]) {
    const r = await admin(body);
    assert.equal(r.status, 400, JSON.stringify(body));
    assert.match(r.json.error, re);
  }
  assert.ok(h.audit.some((a) => a.op === 'admin-field' && a.detail === 'set AngeliaSuccessSelector'));
});

test('policy: "actions:" with nothing under it is no action', () => {
  const text = policyText('/var/x/v.kdbx').replace(/  web-login:\n.*\n.*\n/, '').replaceAll('allow_actions: [web-login]', 'allow_actions: []');
  assert.match(text, /^actions:\nprofiles:/m);
  assert.deepEqual(Object.keys(parseAndValidatePolicy(text).actions), []);
  assert.throws(() => parseAndValidatePolicy(text.replace('actions:\n', 'actions: 5\n')), /actions/);
});

test('a single sign-on address: full host and path, parameters counted, the site it sends to named', async (t) => {
  const h = await setup(t);
  const id = '4765445b-32c6-49b0-83e6-1d93765276ca';
  const long = 'fZJNa8MwDIb/Ssg9H0u6D9oGuhVGYRulKTvsMhxHaQ2OnVnyPv79nKSDbmy9'.repeat(8);
  const back = 'https%3A%2F%2Fapp.site.example%2Fcallback%3Fnext%3D%252Fhome';
  for (const [name, path] of Object.entries({
    entra: `/common/oauth2/v2.0/authorize?client_id=${id}&response_type=code&redirect_uri=${back}&scope=openid%20profile%20offline_access&state=a1B2c3D4e5F6g7H8i9&nonce=z9Y8x7W6v5U4t3S2r1&code_challenge=Zk3x9Qm2Lp7Rt5Vw1Yb8Nc4Hd6Jf0Gs&code_challenge_method=S256`,
    okta: `/oauth2/default/v1/authorize?client_id=0oa1b2c3d4E5F6g7H8i9&scope=openid&response_mode=form_post&redirect_uri=${back}`,
    cognito: `/login?client_id=7h1k2j3l4m5n6o7p8q9r0s1t2u&response_type=code&redirect_uri=${back}`,
    google: `/v3/signin/identifier?client_id=123456789012-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.apps.site.example&continue=${back}&flowName=GeneralOAuthFlow&dsh=S-1234567890%3A1700000000000000&a=&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9&j=10`,
    github: `/login?client_id=Iv1.a1b2c3d4e5f6a7b8&return_to=%2Flogin%2Foauth%2Fauthorize%3Fclient_id%3DIv1.a1b2c3d4e5f6a7b8%26state%3Da1B2c3D4e5F6g7H8i9`,
    saml: `/saml2/idp/SSOService.php?SAMLRequest=${encodeURIComponent(long)}&RelayState=x%60y#/part`,
  })) {
    const page = parseLoginAddress(`https://site.example${path}`);
    assert.equal(page.ok, true, `${name}: ${page.error}`);
    const shown = pageForMessage(page, { isNew: true, full: true });
    const u = new URL(page.url);
    assert.equal(shown.address, `site.example${u.pathname}`, name);
    assert.equal(shown.hidden, u.search.slice(1).split('&').length, name);
    assert.deepEqual(shown.hosts, name === 'github' || name === 'saml' ? [] : ['app.site.example'], name);
    assert.equal(shown.fragment, u.hash.slice(1), name);
  }
  // The same address with a new request value is a new page, so it asks again. A new "state" is not.
  const at = (q) => ['Site', `${LOGIN}?${q}`];
  h.later();
  const saml = (n) => `SAMLRequest=${encodeURIComponent(long)}${n}&state=a1B2c3D4e5F6g7H8i${n}`;
  const first = await h.run(at(saml(1)));
  assert.match(h.notice(first), /2 parameters not shown/);
  await h.yes(first);
  const second = await h.run(at(saml(2)));
  assert.match(h.notice(second), /New page/);
});

test('the next one-time code starts too late for a login: said at once, and nothing goes to the site', async () => {
  const secrets = new Map([['$ENTRY#Password', Buffer.from('FAKEPW-x')], ['$ENTRY#otp?', Buffer.from(`otpauth://totp/x?secret=${SEED}&period=300`)]]);
  const go = async (now) => {
    let sent = 0;
    const r = await runWebLogin({ secrets, title: 'x', pageUrl: LOGIN, socketPath: '/s', now: () => now, codesUsedUntil: 300_000, request: async () => { sent++; return { status: 200, json: { ok: false, error: 'busy' } }; } });
    return [r.error, sent];
  };
  assert.deepEqual(await go(100_000), ['code_later', 0]);
  assert.deepEqual(await go(250_000), ['busy', 1]);
});

test('a code that starts too late: the owner is not asked', async (t) => {
  let at = Math.floor(Date.now() / 300_000) * 300_000;
  const h = await setup(t, { broker: { now: () => at } });
  const args = ['Slow', 'https://slow.example/login'];
  assert.equal((await h.asked(args)).json.ok, true);
  h.later();
  const asked = h.notices.length;
  assert.deepEqual(await h.run(args), { status: 200, json: { ok: false, error: 'code_later' } });
  assert.match((await h.cli(['login', ...args])).err, /^error: code_later\. The one-time code/);
  assert.equal(h.notices.length, asked, 'no question');
  at += 250_000;
  assert.equal((await h.run(args)).status, 202, 'soon enough: asks again');
});

test('close reads one line, and does not wait for a stdin that stays open', async (t) => {
  const id = 'x'.repeat(5);
  const child = spawn(process.execPath, [new URL('../bin/angelia-secrets.mjs', import.meta.url).pathname, 'close'], { stdio: ['pipe', 'ignore', 'pipe'], env: { PATH: process.env.PATH } });
  t.after(() => child.kill('SIGKILL'));
  child.stdin.write(`${id}\n`);
  const code = await Promise.race([new Promise((r) => { child.on('close', r); }), new Promise((r) => { setTimeout(() => r('still waits'), 4000).unref(); })]);
  assert.equal(code, 2);
});
