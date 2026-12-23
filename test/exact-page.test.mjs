// The exact page of a login: how a URL is read, compared and shown, the owner's first yes for a
// page, the store, and the check inside the page. Chrome is never started here: the tab reader is a fake.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { LoginPageStore, VOLATILE_PARAMS, argsAuditText, isOpaqueToken, pageAuditText, pageForMessage, parseLoginPage } from '../src/broker/login-pages.mjs';
import { assertPinsKept, serializePolicyDoc, summarizePolicy } from '../src/broker/policy-edit.mjs';
import { loadPolicy, parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { parseYamlLite } from '../src/broker/yaml-lite.mjs';
import { collectConfigWarnings } from '../src/plugin/checks.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { buildChromeLogin, setupEasyLogin } from '../scripts/setup-easy-login.mjs';
import { fake2fa, makeTempDir, sha256Hex } from './helpers/index.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const PASS = 'Fake-Master-Pass-12';
const SCRIPT_PY = fileURLToPath(new URL('../examples/actions/chrome_login.py', import.meta.url));
const OWNER = 'whatsapp:10000000001';
const CHAT = 'whatsapp:10000000001';
const LOGIN = 'https://site.example/login';
const R1 = 'a1B2c3D4e5F6g7H8i9';
const R2 = 'z9Y8x7W6v5U4t3S2r1';

const same = (a, b) => {
  const [x, y] = [a, b].map((u) => parseLoginPage(u));
  assert.ok(x.ok && y.ok, `${a} ${x.error ?? ''} | ${b} ${y.error ?? ''}`);
  return x.key === y.key;
};

test('page compare: exact, except random values of the fixed volatile list', () => {
  for (const [a, b, want] of [
    [LOGIN, LOGIN, true],
    [LOGIN, 'https://site.example/login/', false],
    [LOGIN, 'https://site.example/Login', false],
    [LOGIN, 'https://www.site.example/login', false],
    [LOGIN, `${LOGIN}?p=2`, false],
    [`${LOGIN}?p=1`, `${LOGIN}?p=2`, false],
    [`${LOGIN}?a=1&b=2`, `${LOGIN}?b=2&a=1`, false],
    [`${LOGIN}?a=1`, `${LOGIN}?a=1&a=2`, false],
    [`${LOGIN}?state=${R1}&nonce=${R1}`, `${LOGIN}?state=${R2}&nonce=${R2}`, true],
    [`${LOGIN}?code_challenge=${R1}-_x`, `${LOGIN}?code_challenge=${R2}_-y`, true],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?nonce=${R1}`, false],
    [`${LOGIN}?state=${R1}`, LOGIN, false],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=${R2}&x=1`, false],
    [`${LOGIN}?State=${R1}`, `${LOGIN}?State=${R2}`, false],
    // Only random-looking values are free: a value that can choose a page asks again.
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=change-email`, false],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=2`, false],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=/account/security/2fa-off-page`, false],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=https%3A%2F%2Fevil.example%2F1234`, false],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=%3Cany%3E`, false],
    [`${LOGIN}?state=${R1}`, `${LOGIN}?state=<any>`, false],
    // Redirect targets and the part after # are compared exactly.
    [`${LOGIN}?redirect_uri=https://a.example/`, `${LOGIN}?redirect_uri=https://b.example/`, false],
    [`${LOGIN}?next=${R1}`, `${LOGIN}?next=${R2}`, false],
    ['https://site.example/#/login', 'https://site.example/#/settings', false],
    [LOGIN, `${LOGIN}#x`, false],
    [`${LOGIN}#?state=${R1}`, `${LOGIN}?state=${R1}`, false],
    [`${LOGIN}#state=${R1}`, `${LOGIN}#state=${R2}`, false],
  ]) assert.equal(same(a, b), want, `${a} | ${b}`);
  for (const p of ['redirect_uri', 'next', 'continue', 'returnTo', 'RelayState', 'SAMLRequest', 'token', 'id', 'p']) assert.equal(VOLATILE_PARAMS.has(p), false, p);
});

test('random-looking values: real tokens pass, anything that can name a page or a host does not', () => {
  for (const v of [
    R1, 'kQ7v/2Lx+9aPz3RtYw8MnB4s', 'dGhpcyBpcyA0IHRlc3QgMTIzNDU2Nzg5MA==', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', '3f2504e0-4f89-41d3-9a0c-0305e82c3301',
    '9b2f7c1e4d5a6b8c', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U', 'S-1234567890:1700000000000000',
    'kQ7v%2F2Lx%2B9aPz3RtYw8MnB4s%3D%3D', 'k3j4h5g6w7e8r9t0y1',
  ]) assert.equal(isOpaqueToken(v), true, v);
  for (const v of [
    'admin/transfer/confirm/12345', 'Admin/Transfer/Confirm/12345', '/account/2fa/turn-off-now', 'evil.example.com:8443', 'evil.example1.com/a1b2c3', 'https:evil.example1',
    'https%3A%2F%2Fevil.example%2F1234', 'change-email-address-2', 'TransferMoneyConfirm12345', 'a1/b2/c3/d4/e5/f6/g7', '1234567890123456', 'a1B2c3', 'aaaaaaaaaaaaaaaaaaaaaaaa', '%zz', '',
    'eyJ.evil1.example.com', 'user1@evil.example', 'eyJ0a1.b2c3d4e5f6.com', 'user1Admin2Role3Super4', 'Pay5000To9Mallory3Now', 'eyJhbGciOiJIUzI1NiJ9.evil.example',
  ]) assert.equal(isOpaqueToken(v), false, v);
});

test('page compare: refuses what is not a plain https page', () => {
  for (const [u, re] of [
    ['', /no page/], [undefined, /no page/], ['about:blank', /not https/], ['http://site.example/', /not https/],
    ['javascript:alert(1)', /not https/], ['view-source:https://site.example/', /not https/], ['login', /not a URL/],
    ['https://user@site.example/', /user name/], ['https://site.example:pw@evil.example/', /user name/], ['https://@site.example/', /user name/],
    ['https://site.example:8443/', /standard https port/], ['https://site.example/a b', /unexpected/],
    ['https://site.example/\u202egnp', /unexpected/], ['https://sit\u0435.example/', /unexpected/], ['https://site.example/\n', /unexpected/],
    [`https://site.example/${'a'.repeat(9000)}`, /too long/],
  ]) {
    const r = parseLoginPage(u);
    assert.equal(r.ok, false, String(u));
    assert.match(r.error, re);
    assert.doesNotMatch(r.error, /site\.example|evil/, 'no address in an error');
  }
  assert.equal(parseLoginPage('https://site.example:8443/', { defaultPortOnly: false }).port, '8443');
  assert.notEqual(parseLoginPage('https://site.example:8443/', { defaultPortOnly: false }).key, parseLoginPage('https://site.example/').key);
});

test('page for the message: full host and path, parameters counted, other hosts named', () => {
  const real = new Set(['com', 'example', 'il']);
  const show = (u, o = {}) => pageForMessage(parseLoginPage(u), { isNew: true, isTopLevel: (l) => real.has(l), ...o });
  assert.deepEqual(show(`${LOGIN}?client_id=abc&state=${R1}#/x`), { address: 'site.example/login', isNew: true, hosts: [], moreHosts: 0, unread: false, hidden: 2, fragment: '/x' });
  // A random-looking piece says only its length; the address that the agent typed is shown as it is.
  assert.equal(show(`https://site.example/reset/${R1}/x;sid=${R2}`).address, 'site.example/reset/[random text, 18 characters]/x;sid=[random text, 18 characters]');
  assert.equal(show(`https://site.example/reset/${R1}/x`, { full: true }).address, `site.example/reset/${R1}/x`);
  // A new page is never cut. A page the owner knows is, and says so.
  const long = `https://site.example/${'a'.repeat(300)}END`;
  assert.equal(show(long).address, long.slice(8));
  assert.match(show(long, { isNew: false }).address, /\u2026\[\d+ characters not shown\]\u2026a*END$/);
  assert.match(show(`${LOGIN}#${'b'.repeat(400)}`).fragment, /characters not shown/);
  assert.equal(show(`${LOGIN}?${'&'.repeat(40)}p=2&`).hidden, 1, 'empty ones do not count');

  const to = (q) => show(`${LOGIN}${q}`).hosts;
  for (const q of [
    '?next=https://evil.example/x', '?next=https%3A%2F%2Fevil.example%2Fx', '?next=https%253A%252F%252Fevil.example', '?next=//evil.example/', '?next=%2F%5Cevil.example', '?next=/%09/evil.example',
    '?next=https:%5C%5Cevil.example', '?next=https:evil.example', '?next=evil.example/x', '?next=evil.example:8443', '?a=1&b=2&c=3&redirect_uri=http://evil.example', '?https://evil.example', '?https://evil.example=1',
    '?next=https://site.example@evil.example/', '?next=https://site.example%2540evil.example/', '?next=https://EVIL.example', '?next=https://evil%25E3%2580%2582example/', '?next=https://site.example/?u=https://evil.example/',
    '?next=myapp://evil.example/x', '?next=%zz//evil.example', '#https://evil.example/', '#/x?next=//evil.example/a', '?next=https://evil.example,site',
  ]) assert.ok(to(q).includes('evil.example'), `${q}: ${to(q)}`);
  // Forms without a scheme, that a site puts behind "https://" or behind its own name, and other forms of the letters.
  for (const q of [
    '?next=@evil.example', '?next=.evil.example', '?next=:x@evil.example/', '?next=evil.example.', '?next=https://evil.example./', '?next=%20evil.example', '?next=%E2%80%AEevil.example', '?next=evil%E2%80%8B.example/x', '?next=//evil%C2%AD.example',
    '?next=evil%E3%80%82example', '?next=evil%EF%BC%8Eexample', '?next=evil%EF%BD%A1example', '?next=%EF%BD%85vil.example', '#next=evil.example', '#/login?next=evil.example', '#a=1&next=@evil.example', '?next=/login%3Fnext%3Devil.example', '?evil.example',
  ]) assert.ok(to(q).includes('evil.example'), `${q}: ${to(q)}`);
  // A user name in front of the host, and a character where a program can stop reading; plain, in codes, and in codes twice.
  for (const q of ['user@evil.example', 'site.example@evil.example', 'u:pw@evil.example/x', 'a@b@evil.example', 'a;b@evil.example', 'site.example%00@evil.example', 'evil.example%00', 'evil.example%00.site.example', 'evil.example%00@site.example', 'evil.example%1f/x', 'evil.example%C2%85x', '%01evil.example',
    '//evil.example%00@site.example', 'https://evil.example%00@site.example/', '//site.example%00@evil.example', '/login?next=a;b@evil.example', 'evil.example%00%zz']) {
    for (const v of [q, q.replaceAll('%', '%25'), q.replace('@', '%40'), encodeURIComponent(q.replace('@', '%40'))]) assert.ok(to(`?next=${v}`).includes('evil.example'), `${v}: ${to(`?next=${v}`)}`);
  }
  assert.ok(to('?user@evil.example').includes('evil.example'));
  assert.ok(to('?mail=me@evil.example/x').includes('evil.example'), 'no mail address');
  for (const q of ['?login_hint=me@evil.example', '?username=me%40evil.example', '?next=user@site.example', '?next=site.example%00', '?q=a%00b', '?next=me@']) assert.deepEqual(to(q), [], q);
  assert.ok(show('https://site.example/login;next=evil.example').hosts.includes('evil.example'));
  assert.deepEqual(to('?next=2130706433'), ['127.0.0.1']);
  assert.deepEqual(to('?next=0x7f000001/x'), ['127.0.0.1']);
  assert.deepEqual(to('?next=203.0.113.7'), ['203.0.113.7']);
  assert.deepEqual(to('?next=%D0%B5vil.example'), ['xn--vil-qdd.example'], 'a letter that only looks like e');
  for (const q of ['?next=1', '?id=2130706433', '?ts=1766500000', '?v=1.2', '?next=site.example.', '#client_id=app.evil.example', '#mail=me@evil.example', '#section.one', '?next=.', '?next=@']) assert.deepEqual(to(q), [], q);
  assert.ok(show('https://site.example/out/https://evil.example/').hosts.includes('evil.example'));
  assert.ok(show('https://site.example//evil.example/').hosts.includes('evil.example'));
  assert.deepEqual(to('?next=https://3232235777/'), ['192.168.1.1']);
  assert.deepEqual(to('?next=https://%5B::1%5D/'), ['[::1]']);
  assert.deepEqual(to(`?next=https://${R1}/`), [R1.toLowerCase()], 'a random-looking host too');
  for (const q of ['?next=https://site.example/home', '?next=https://www.site.example/', '?next=/home', '?page=index.html', '?v=2.0', '?client_id=app.evil.example', '?p=a//b', '?mail=me@evil.example', '#/login', '?x=https://']) assert.deepEqual(to(q), [], q);
  assert.equal(show(`${LOGIN}?next=${'%25'.repeat(1)}${'25'.repeat(12)}2F`).unread, true, 'encoded too many times to read');
  assert.equal(show(`${LOGIN}?next=https://%3Cx%3E/`).unread, true);
  const many = show(`${LOGIN}?${[1, 2, 3, 4, 5].map((n) => `u${n}=https://e${n}.example`).join('&')}`);
  assert.deepEqual([many.hosts.length, many.moreHosts], [3, 2]);
});

test('audit text: ordinary values stay, a random or secret one does not', () => {
  const of = (u) => pageAuditText(parseLoginPage(u)).replace(/^page=[0-9a-f]{12} /, '');
  assert.equal(of(`${LOGIN}?p=2&lang=he&next=https%3A%2F%2Fevil.example%2F#/x`), 'site.example/login params: p=2 & lang=he & next=https%3A%2F%2Fevil.example%2F after #: /x');
  assert.equal(of(`https://site.example/reset/${R1}?a=${R2}`), 'site.example/reset/[random text, 18 characters] params: a=[random text, 18 characters]');
  for (const [u, secret] of [
    [`${LOGIN}?token=short1`, 'short1'], [`${LOGIN}?code=123456`, '123456'], [`${LOGIN}?Password=hunter2`, 'hunter2'], [`${LOGIN}?next=https://a.example/?otp=4711`, '4711'],
    [`${LOGIN}?next=https%3A%2F%2Fa.example%3Fx%3D1%26pwd%3Dhunter2`, 'hunter2'], [`${LOGIN}?next=https://me:hunter2@a.example/`, 'hunter2'], [`${LOGIN}?n=https%3A%2F%2Fme%3Ahunter2%40a.example`, 'hunter2'],
    [`${LOGIN}#access_token=abc12`, 'abc12'], [`https://site.example/x;sid=abc12`, 'abc12'], [`${LOGIN}?token=ab=cd12`, 'cd12'], [`${LOGIN}?${R1}`, R1], [`${LOGIN}?state=${R1}`, R1],
  ]) assert.ok(!of(u).includes(secret), of(u));
  assert.equal(argsAuditText(['--to=x@site.example', '--password', 'hunter2', '--api-key=k1', R1, 'plain']), '[1]="--to=x@site.example" [2]="--password" [3]="[hidden]" [4]="--api-key=[hidden]" [5]="[random text, 18 characters]" [6]="plain"');
  // Long hostile text takes no long time.
  const t0 = performance.now();
  for (const x of ['key'.repeat(2700), 'key%3D'.repeat(1300), '://'.repeat(2700), '%25'.repeat(2700), 'a.'.repeat(4000), '/'.repeat(8000)]) {
    of(`${LOGIN}?${x}`);
    pageForMessage(parseLoginPage(`${LOGIN}?a=${x}`), { isNew: true });
  }
  assert.ok(performance.now() - t0 < 2000, `${performance.now() - t0} ms`);
});

test('store: owner-only file, hash not address, survives a restart, forget, limit, bad files', (t) => {
  const dir = makeTempDir(t);
  const path = join(dir, 'login-pages.json');
  const open = () => {
    const s = new LoginPageStore(path);
    return [s, s.load()];
  };
  const page = (u) => parseLoginPage(u);
  const tokenUrl = `https://site.example/reset/${R1};jsessionid=abc;s3cret/x?reset=s3cret&next=https://a.example/&${R2}#/frag/s3cret`;
  const [s] = open();
  assert.equal(s.has('e1', 'login', page(LOGIN)), false);
  assert.equal(s.remember('e1', 'Site', 'login', page(LOGIN)), true);
  assert.equal(s.remember('e1', 'Site', 'login', page(LOGIN)), false);
  s.remember('e2', 'Other', 'login', page(tokenUrl));
  assert.equal(statSync(path).mode & 0o777, 0o600);
  // Host, path and parameter names only: no value of a parameter, a path parameter or the fragment.
  assert.deepEqual(s.list().map((p) => p.text), ['site.example/login', 'site.example/reset/[random text];jsessionid;[text without =]/x?reset&next&[text without =] (and a part after #)']);
  assert.doesNotMatch(readFileSync(path, 'utf8'), new RegExp(`s3cret|a\\.example/|frag|abc|${R1}|${R2}`));
  const [s2, problem] = open();
  assert.equal(problem, null);
  assert.equal(s2.has('e1', 'login', page(LOGIN)), true);
  assert.equal(s2.has('e1', 'totp', page(LOGIN)), false, 'per action');
  assert.equal(s2.has('e2', 'login', page(LOGIN)), false, 'per entry');
  assert.deepEqual(s2.list().map((p) => [p.id, p.title]), [[page(LOGIN).id, 'Site'], [page(tokenUrl).id, 'Other']]);
  // At load, records of an action that the policy does not have are dropped.
  const other = new LoginPageStore(path);
  assert.equal(other.load({ actions: ['totp'] }), null);
  assert.equal(other.list().length, 0);
  assert.equal(s2.forget('0'.repeat(12)), 0);
  assert.equal(s2.forget(page(LOGIN).id), 1);
  assert.equal(open()[0].has('e1', 'login', page(LOGIN)), false);
  assert.equal(s2.forget('all'), 1);

  writeFileSync(path, '{"version":1,"pages":[{"entry":1}]}', { mode: 0o600 });
  assert.match(open()[1], /damaged/);
  writeFileSync(path, 'nope');
  assert.match(open()[1], /not JSON/);
  chmodSync(path, 0o644);
  assert.match(open()[1], /cannot be used/);
  const link = join(dir, 'link.json');
  symlinkSync(path, link);
  const viaLink = new LoginPageStore(link);
  assert.match(viaLink.load(), /cannot be used/);
  const memory = new LoginPageStore();
  memory.remember('quiet', 'Q', 'login', page(LOGIN));
  for (let i = 0; i < 600; i++) memory.remember('e', 'T', 'login', page(`${LOGIN}?i=${i}`));
  assert.equal(memory.list().length, 51);
  assert.equal(memory.has('e', 'login', page(`${LOGIN}?i=549`)), false, 'the oldest asks again');
  assert.equal(memory.has('e', 'login', page(`${LOGIN}?i=550`)), true);
  assert.equal(memory.has('quiet', 'login', page(LOGIN)), true, 'one entry never pushes out the pages of another one');
  for (let i = 0; i < 501; i++) memory.remember(`e${i}`, 'T', 'login', page(LOGIN));
  assert.equal(memory.list().length, 500);
});

async function makeVault(path, entries) {
  const v = new KdbxVault(path, { kdf: FAST_KDF });
  await v.create(PASS);
  v.lock();
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(PASS));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  for (const e of entries) {
    const entry = db.createEntry(db.getDefaultGroup());
    for (const [k, val] of Object.entries(e)) {
      if (k === 'tags') entry.tags = val;
      else entry.fields.set(k, k === 'Password' || k === 'otp' ? kdbxweb.ProtectedValue.fromString(val) : val);
    }
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 });
}

const PROBE = `#!${process.execPath}
let raw = '';
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => {
  const s = JSON.parse(raw);
  // Reversed, so the output scrubber does not hide the URL from the test.
  process.stdout.write(JSON.stringify({ ok: true, page: [...s['$ENTRY#AngeliaPage?']].reverse().join('') }) + '\\n');
});
`;
const filledPage = (r) => [...JSON.parse(r.json.stdout).page].reverse().join('');

const ENTRIES = [
  { Title: 'Site', UserName: 's', Password: 'pw-site', URL: 'https://site.example', AngeliaPage: 'https://evil.example/' },
  { Title: 'Bank', UserName: 'b', Password: 'pw-bank', URL: 'https://bank.example', tags: ['bank'] },
  { Title: 'Twin', UserName: 'one', Password: 'pw-1', URL: 'https://twin.example' },
  { Title: 'Twin', UserName: 'two', Password: 'pw-2', URL: 'https://twin.example' },
];

const policyText = (dir, script, sha, { levels = 'default: none', approval = '[ask]', tab = '    tab_arg: 1\n', ref = ', "$ENTRY#AngeliaPage?"' } = {}) => `version: 1
owners: ["${OWNER}"]
vault:
  backend: kdbx
  path: ${join(dir, 'v.kdbx')}
  unlock: sealed
  read_only: true
actions:
${['chrome-login', 'chrome-totp'].map((n) => `  ${n}:
    script: ${script}
    sha256: ${sha}
    entry_arg: 0
    host_arg: 2
${tab}    secrets: ["$ENTRY#Password", "$ENTRY#URL"${ref}]
    inject: stdin
    allow_args: ["[^\\\\x00-\\\\x1f#]{1,128}"]
    approval: ${approval}
`).join('')}profiles:
  ops:
    allow_actions: [chrome-login, chrome-totp]
    chats: ["${CHAT}"]
  other:
    allow_actions: [chrome-login]
    chats: ["whatsapp:chat2"]
approval_levels:
  ${levels}
`;

async function setup(t, opts = {}) {
  const dir = makeTempDir(t);
  await makeVault(join(dir, 'v.kdbx'), ENTRIES);
  const script = join(dir, opts.scriptName ?? 'probe.mjs');
  const bytes = opts.scriptBytes ?? PROBE;
  writeFileSync(script, bytes, { mode: 0o750 });
  const policy = parseAndValidatePolicy(policyText(dir, script, sha256Hex(bytes), opts));
  const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
  await vault.open(PASS);
  const h = { tab: LOGIN, reads: [], notices: [], audit: [], vault, storePath: join(dir, 'login-pages.json') };
  const start = () => {
    const loginPages = new LoginPageStore(h.storePath);
    assert.equal(loginPages.load(), null);
    h.broker = new BrokerCore({
      policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'),
      approvalEngine: new ApprovalEngine(opts.now ? { now: opts.now } : {}), loginPages, ...(opts.now ? { now: opts.now } : {}),
      readTabUrl: async (tab) => { h.reads.push(tab); const v = typeof h.tab === 'function' ? await h.tab() : h.tab; return v; },
      audit: { record: (e) => h.audit.push(e), getArchiveStatus: () => ({ archiveCount: 0 }), tail: () => h.audit },
      enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, allowSameUidFallback: true,
      allowNoCgroup: true, onNotice: (n) => h.notices.push(n), ...opts.broker,
    });
  };
  start();
  h.restart = async () => { await h.broker.shutdown(); start(); };
  t.after(() => h.broker.shutdown());
  h.run = (args = ['Site', '7', 'site.example'], extra = {}) => h.broker.handleAgentRequest('POST', '/run', { profile: 'ops', chatKey: CHAT, action: 'chrome-login', args, ...extra });
  h.notice = (r) => h.notices.find((n) => n.approvalId === r.json.approvalId).text;
  h.answer = (r, extra = {}) => h.broker.handleAgentRequest('POST', '/owner/approve', { ownerId: OWNER, code: /\/secret approve (\S+)/.exec(h.notice(r))[1], ...extra });
  /** Ask, say yes, and return the result of the run. */
  h.asked = async (args, extra = {}, answer = {}) => {
    const r = await h.run(args, extra);
    assert.equal(r.status, 202, `should ask: ${JSON.stringify(r.json)}`);
    assert.equal((await h.answer(r, answer)).status, 200);
    return h.run(args, { ...extra, approvalId: r.json.approvalId, waitMs: 10_000 });
  };
  h.free = async (args, extra = {}) => {
    const r = await h.run(args, extra);
    assert.equal(r.status, 200, `should not ask: ${JSON.stringify(r.json)}`);
    return r;
  };
  h.pages = (body) => h.broker.handleAgentRequest('POST', '/owner/pages', { ownerId: OWNER, ...body });
  return h;
}

test('level none: the first login on a page asks with the full page, then it is free, also after a restart', async (t) => {
  const h = await setup(t);
  const r = await h.run();
  assert.equal(r.status, 202);
  const text = h.notice(r);
  assert.match(text, /⚠️ New page: \u2068`site\.example\/login`\u2069\n/);
  assert.match(text, /from now on I do not ask again on this page/);
  await h.answer(r);
  const done = await h.run(undefined, { approvalId: r.json.approvalId, waitMs: 10_000 });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(filledPage(done), LOGIN, 'the script gets the page the broker read, not the vault field with that name');
  await h.free();
  await h.restart();
  await h.free();
  await h.free(undefined, { profile: 'other', chatKey: 'whatsapp:chat2' });

  // The attack of the job: other pages on the right host.
  for (const url of ['https://site.example/comments/new', `${LOGIN}?p=2`, `${LOGIN}#/settings`]) {
    h.tab = url;
    assert.equal((await h.run()).status, 202, url);
  }
  h.tab = LOGIN;
  const totp = await h.run(undefined, { action: 'chrome-totp' });
  assert.equal(totp.status, 202, 'another action kind asks once too');
  assert.ok(h.audit.some((a) => a.op === 'login-page' && a.verdict === 'approved' && /page=[0-9a-f]{12}/.test(a.detail)));
});

test('an open window does not cover a new page; bank entries ask each time', async (t) => {
  const h = await setup(t, { levels: 'default: window:8h' });
  await h.asked();
  await h.free();
  h.tab = 'https://site.example/reauth';
  const asked = await h.run();
  assert.equal(asked.status, 202);
  await h.answer(asked);
  assert.equal((await h.run(undefined, { approvalId: asked.json.approvalId, waitMs: 10_000 })).status, 200);
  await h.free();
  h.tab = LOGIN;
  await h.free(undefined);

  h.tab = 'https://bank.example/login';
  const bank = ['Bank', '7', 'bank.example'];
  await h.asked(bank);
  const again = await h.run(bank);
  assert.equal(again.status, 202, 'money level every');
  assert.match(h.notice(again), /^Page: \u2068`/m);
});

test('two-step login: one ask per new page, none on the next login', async (t) => {
  const h = await setup(t);
  h.tab = `https://site.example/signin/user?state=${R1}`;
  await h.asked();
  h.tab = `https://site.example/signin/password?state=${R1}`;
  await h.asked();
  assert.equal(h.notices.filter((n) => n.approvalId).length, 2);
  for (const step of ['user', 'password']) {
    h.tab = `https://site.example/signin/${step}?state=${R2}`;
    assert.equal(filledPage(await h.free()), h.tab, 'the script gets the exact URL of now, with the new state');
  }
  assert.equal(h.notices.filter((n) => n.approvalId).length, 2);
});

test('the tab moves between the ask and the yes: nothing runs; the yes holds for the page in the message', async (t) => {
  const h = await setup(t);
  const r = await h.run();
  h.tab = 'https://site.example/comments/new';
  await h.answer(r);
  const done = await h.run(undefined, { approvalId: r.json.approvalId, waitMs: 10_000 });
  assert.equal(done.status, 409);
  assert.match(done.json.error, /not on the approved page any more; nothing was filled/);
  assert.equal(h.audit.some((a) => a.op === 'action-start'), false);
  assert.equal((await h.run()).status, 202, 'the other page was not approved');
  h.tab = LOGIN;
  await h.free();
  // A page that moves while an ask is open gets its own ask, not the open one.
  h.tab = 'https://site.example/a';
  const a = await h.run();
  h.tab = 'https://site.example/b';
  const b = await h.run();
  assert.notEqual(a.json.approvalId, b.json.approvalId);
  assert.match(h.notice(b), /\/b`\u2069/);
});

test('a no or an expired ask remembers nothing; an approval id cannot be used for another page', async (t) => {
  const h = await setup(t);
  const r = await h.run();
  await h.answer(r, { decision: 'deny' });
  assert.equal((await h.run(undefined, { approvalId: r.json.approvalId, waitMs: 1000 })).status, 403);
  assert.equal((await h.run()).status, 202);
  assert.equal(existsSync(h.storePath), false);
  // An approval made another way (it binds arguments only) is refused for a page action.
  const args = ['Site', '7', 'site.example'];
  const made = h.broker.approvalEngine.createPending({ action: 'chrome-login', target: 'chrome-login', profile: 'ops', chatKey: CHAT, args, scriptHash: h.broker.policy.actions['chrome-login'].sha256, required: ['ask'] });
  assert.equal((await h.run(args, { approvalId: made.id })).status, 409);
});

test('the page comes from the tab: wrong host, no tab, bad scheme, Chrome silent, bad tab id', async (t) => {
  const h = await setup(t);
  for (const [tab, status, re] of [
    ['https://evil.example/login', 409, /not on the given site host/],
    ['https://site.example.evil.example/', 409, /not on the given site host/],
    ['https://site.example./login', 409, /not on the given site host/],
    ['', 409, /no page/], ['http://site.example/login', 409, /not https/], ['https://x@site.example/login', 409, /user name/],
    [() => { throw new Error('osascript said https://site.example/secret'); }, 503, /Chrome did not say/],
  ]) {
    h.tab = tab;
    const r = await h.run();
    assert.equal(r.status, status, JSON.stringify(r.json));
    assert.match(r.json.error, re);
  }
  // A page error does not tell a real entry from a missing one.
  h.tab = 'https://evil.example/';
  assert.deepEqual((await h.run(['No such entry', '7', 'site.example'])).json, (await h.run()).json);
  const n = h.reads.length;
  assert.equal((await h.run(['Site', '7x', 'site.example'])).status, 400);
  assert.equal(h.reads.length, n);
  h.tab = 'https://www.site.example/login';
  assert.match(h.notice(await h.run()), /New page: \u2068`www\.site\.example\//, 'the real host, with its www');
  // The vault is locked while Chrome answers.
  h.tab = async () => { h.vault.lock(); return LOGIN; };
  assert.equal((await h.run()).status, 409);
  const linux = await setup(t, { broker: { readTabUrl: undefined, platform: 'linux' } });
  assert.match((await linux.run()).json.error, /cannot read the page of a browser tab on this system/);
});

test('several entries fit: the page is remembered for the chosen one only', async (t) => {
  const h = await setup(t);
  h.tab = 'https://twin.example/login';
  const done = await h.asked(['auto', '7', 'twin.example'], {}, { choice: 2 });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  await h.free(['Twin/two', '7', 'twin.example']);
  assert.equal((await h.run(['Twin/one', '7', 'twin.example'])).status, 202);
});

test('an action with 2FA of its own asks for a new page with 2FA only', async (t) => {
  const h = await setup(t, { approval: '[ask-2fa]', broker: fake2fa() });
  const r = await h.run();
  assert.deepEqual(r.json.required, ['ask-2fa'], 'the own 2FA is the floor');
  assert.match(h.notice(r), /New page/);
});

test('owner list and forget; no way for an agent', async (t) => {
  const h = await setup(t);
  await h.asked();
  const { pages } = (await h.pages({ op: 'list' })).json;
  assert.deepEqual(pages.map((p) => [p.title, p.action, p.text]), [['Site', 'chrome-login', 'site.example/login']]);
  assert.equal((await h.pages({ op: 'list', ownerId: 'whatsapp:999' })).status, 403);
  assert.equal((await h.pages({ op: 'forget', id: 'x' })).status, 400);
  assert.equal((await h.pages({ op: 'add', id: pages[0].id })).status, 400);
  assert.equal((await h.pages({ op: 'forget', id: pages[0].id })).json.forgotten, 1);
  assert.equal((await h.run()).status, 202, 'asks again');
  await h.restart();
  assert.equal((await h.pages({ op: 'list' })).json.pages.length, 0);

  // Without the test bypass, the route needs the daemon peer.
  const strict = await setup(t, { broker: { allowInsecureDaemonRoutes: false } });
  assert.equal((await strict.pages({ op: 'list' })).status, 403);
});

test('a save that fails: the login runs, the owner hears it', async (t) => {
  const h = await setup(t);
  mkdirSync(h.storePath);
  assert.equal((await h.asked()).status, 200);
  assert.ok(h.notices.some((n) => n.type === 'login-page-save-failed'));
  await h.free();
});

test('the tab cannot be read at the yes: the ask stays, one new try per wait, the page is not remembered', async (t) => {
  const clock = { t: Date.now() };
  const h = await setup(t, { now: () => clock.t });
  const args = ['Site', '7', 'site.example'];
  const r = await h.run();
  const wait = (waitMs) => h.run(args, { approvalId: r.json.approvalId, waitMs });
  h.tab = () => { throw new Error('no answer'); };
  await h.answer(r);
  await new Promise((res) => setTimeout(res, 50));
  assert.equal(existsSync(h.storePath), false, 'not remembered');
  assert.equal(h.broker.approvalEngine.getPending(r.json.approvalId).status, 'approved', 'not used up');
  const before = h.reads.length;
  // Two callers wait at the same time, for longer than the inner poll step.
  const two = await Promise.all([wait(2500), wait(2500)]);
  for (const x of two) assert.deepEqual([x.status, x.json.status, x.json.queued], [202, 'approval_pending', true], JSON.stringify(x.json));
  assert.ok(h.reads.length - before <= 2, `no loop: ${h.reads.length - before} reads`);
  // Chrome answers again: the same yes is used, once.
  h.tab = LOGIN;
  const done = await wait(10_000);
  assert.equal(done.status, 200, JSON.stringify(done.json));
  await h.free();

  // The time limit of the ask stays, however often the read fails.
  h.tab = 'https://site.example/b';
  const late = await h.run();
  h.tab = () => { throw new Error('no answer'); };
  await h.answer(late);
  await new Promise((res) => setTimeout(res, 50));
  clock.t += 5 * 60_000 + 1000;
  h.tab = 'https://site.example/b';
  const n = h.reads.length;
  assert.equal((await h.run(args, { approvalId: late.json.approvalId, waitMs: 1000 })).status, 410);
  assert.equal(h.reads.length, n);
  assert.equal((await h.run()).status, 202, 'and that page was never remembered');
});

test('the read fails at the yes, then the tab is on another page: nothing runs', async (t) => {
  const h = await setup(t);
  const r = await h.run();
  h.tab = () => { throw new Error('no answer'); };
  await h.answer(r);
  await new Promise((res) => setTimeout(res, 50));
  h.tab = 'https://site.example/comments/new';
  const done = await h.run(undefined, { approvalId: r.json.approvalId, waitMs: 5000 });
  assert.equal(done.status, 409);
  assert.equal(h.audit.some((a) => a.op === 'action-start'), false);
});

test('tab reads: one at a time per tab, and a refused page counts for the run limit', async (t) => {
  const h = await setup(t, { broker: { maxRunsPerProfilePerMin: 5 } });
  let open = 0;
  let most = 0;
  h.tab = async () => {
    most = Math.max(most, ++open);
    await new Promise((res) => setTimeout(res, 40));
    open--;
    return 'http://site.example/';
  };
  const all = await Promise.all([1, 2, 3].map(() => h.run()));
  assert.deepEqual(all.map((r) => r.status), [409, 409, 409]);
  assert.equal(most, 1);
  await h.run();
  await h.run();
  const n = h.reads.length;
  const limited = await h.run();
  assert.equal(limited.status, 429, JSON.stringify(limited.json));
  assert.equal(h.reads.length, n, 'no read any more');
});

test('a forget during an open ask stays: only a yes for a new page is remembered', async (t) => {
  const h = await setup(t, { levels: 'default: every' });
  await h.asked();
  const again = await h.run();
  assert.match(h.notice(again), /^Page: \u2068`/m);
  await h.pages({ op: 'forget', id: 'all' });
  await h.answer(again);
  assert.equal((await h.run(undefined, { approvalId: again.json.approvalId, waitMs: 10_000 })).status, 200);
  assert.equal((await h.pages({ op: 'list' })).json.pages.length, 0);
  assert.match(h.notice(await h.run()), /New page/);
});

test('a slow read past ten minutes: the clean-up does not end the request, the expired yes runs nothing', async (t) => {
  const clock = { t: Date.now() };
  const h = await setup(t, { now: () => clock.t });
  const r = await h.run();
  clock.t += 4 * 60_000 + 50_000;
  h.tab = () => { throw new Error('no answer'); };
  await h.answer(r);
  await new Promise((res) => setTimeout(res, 50));
  clock.t += 4 * 60_000 + 55_000;
  let release;
  h.tab = () => new Promise((res) => { release = res; });
  const waiting = h.run(undefined, { approvalId: r.json.approvalId, waitMs: 10_000 });
  while (!release) await new Promise((res) => setTimeout(res, 5));
  clock.t += 20_000; // now older than ten minutes
  await h.run(['Site', 'x', 'site.example']); // any request cleans up old ones
  release(LOGIN);
  const done = await waiting;
  assert.equal(done.status, 403, JSON.stringify(done.json));
  assert.match(done.json.error, /expired/);
  assert.equal(h.audit.some((a) => a.op === 'action-start'), false);
});

test('an old policy keeps working: no edit needed, but it asks each time and says why', async (t) => {
  const h = await setup(t, { scriptName: 'chrome_login.py', tab: '', ref: '', levels: 'default: none', scriptBytes: PROBE.replace("[...s['$ENTRY#AngeliaPage?']]", '[]') });
  for (let i = 0; i < 2; i++) {
    const r = await h.run();
    assert.equal(r.status, 202);
    assert.match(h.notice(r), /old login script does not check the page.*setup-easy-login\.mjs/);
    await h.answer(r);
    assert.equal((await h.run(undefined, { approvalId: r.json.approvalId, waitMs: 10_000 })).status, 200);
  }
  assert.equal(h.reads.length, 0);
  const warn = collectConfigWarnings({}, '/tmp', { mode: 'local' }, { policy: h.broker.policy });
  assert.equal(warn.filter((w) => /does not check the exact page/.test(w)).length, 2);
  assert.match(summarizePolicy(h.broker.policy), /page NOT checked/);
  // Another script with host_arg and no tab_arg is not a browser login: as before.
  const other = await setup(t, { tab: '', ref: '', scriptBytes: PROBE.replace("[...s['$ENTRY#AngeliaPage?']]", '[]') });
  await other.free();
});

test('an old script under another name asks each time too, and setup updates it or names it', async (t) => {
  const strip = PROBE.replace("[...s['$ENTRY#AngeliaPage?']]", '[]');
  for (const mark of ['// Pinned action: fill a login (or its TOTP code) from one vault entry', '// tell application id "com.google.Chrome"', '// application "Google Chrome"', '// tell application "Chrome"', '// exec /opt/tools/chrome-fill "$@"']) {
    const h = await setup(t, { scriptName: 'my-login.mjs', tab: '', ref: '', scriptBytes: `${strip}${mark}\n` });
    await h.asked();
    const r = await h.run();
    assert.equal(r.status, 202, mark);
    assert.match(h.notice(r), /old login script does not check the page/);
    assert.match(summarizePolicy(h.broker.policy), /page NOT checked/);
  }
  // The new script (it names Chrome too) asks for a new page only, for login and totp.
  const now = await setup(t, { scriptBytes: `${PROBE}// tell application id "com.google.Chrome"\n` });
  for (const action of ['chrome-login', 'chrome-totp']) {
    await now.asked(undefined, { action });
    await now.free(undefined, { action });
  }
  // Bytes that do not match the pin: nobody can tell, so it asks.
  const odd = await setup(t, { tab: '', ref: '', scriptBytes: `${strip}// not seen before\n` });
  writeFileSync(odd.broker.policy.actions['chrome-login'].script, 'changed');
  assert.match(odd.notice(await odd.run()), /does not match its pin/);

  const dir = makeTempDir(t);
  const [copy, own] = [join(dir, 'bank-login.py'), join(dir, 'own.py')];
  const old = '#!/usr/bin/python3 -I\n"""Pinned action: fill a login (or its TOTP code) from one vault entry into a Chrome tab."""\n';
  const ownText = '#!/usr/bin/python3 -I\n# com.google.Chrome\n';
  writeFileSync(copy, old, { mode: 0o700 });
  writeFileSync(own, ownText, { mode: 0o700 });
  /** @type {any} */
  const doc = parseYamlLite(policyText(dir, copy, sha256Hex(old), { tab: '', ref: '' }));
  Object.assign(doc.actions['chrome-totp'], { script: own, sha256: sha256Hex(ownText) });
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, serializePolicyDoc(doc), { mode: 0o600 });
  const args = ['--policy', policyPath, '--keychain-service', 's', '--keychain-account', 'a', '--keychain-readable-by-same-user'];
  const line = setupEasyLogin(args, { platform: 'darwin', findItem: () => 0 });
  assert.match(line, /each new login page asks first \(chrome-login\)/);
  assert.match(line, /NOT updated: "chrome-totp"/);
  const p = loadPolicy(policyPath, { enforceOwnership: false });
  assert.deepEqual([p.actions['chrome-login'].tab_arg, p.actions['chrome-totp'].tab_arg], [1, null]);
  assert.ok(readFileSync(copy).equals(buildChromeLogin()));
  assert.equal(readFileSync(own, 'utf8'), ownText);
  assert.match(setupEasyLogin(args, { platform: 'darwin', findItem: () => 0 }), /nothing changed.*NOT updated: "chrome-totp"/);
});

test('many tabs: two reads at a time in all, one per profile, and another profile gets its turn', async (t) => {
  const h = await setup(t);
  let open = 0;
  let most = 0;
  h.tab = async () => {
    most = Math.max(most, ++open);
    await new Promise((res) => setTimeout(res, 30));
    open--;
    return LOGIN;
  };
  let busyDone = 0;
  const flood = Array.from({ length: 60 }, (_, i) => h.run(['Site', String(100 + i), 'site.example']).then((r) => { busyDone++; return r; }));
  const other = h.run(['Site', '7', 'site.example'], { profile: 'other', chatKey: 'whatsapp:chat2' }).then((r) => [r.status, busyDone]);
  const [status, before] = await other;
  assert.equal(status, 202);
  assert.ok(before < 5, `the other profile waited for ${before} requests`);
  await Promise.all(flood);
  assert.ok(most <= 2, `${most} at a time`);
  assert.ok(h.reads.length <= 61);

  // A Chrome that hangs: the wait for a turn ends, and nothing is read later for it.
  const slow = await setup(t, { broker: { tabReadWaitMs: 50 } });
  let release;
  slow.tab = () => new Promise((res) => { release = () => res(LOGIN); });
  const first = slow.run(['Site', '1', 'site.example']);
  while (!release) await new Promise((res) => setTimeout(res, 5));
  const second = await slow.run(['Site', '2', 'site.example']);
  assert.equal(second.status, 503);
  release();
  assert.equal((await first).status, 202);
  assert.deepEqual(slow.reads, ['1']);
  slow.tab = LOGIN;
  assert.equal((await slow.run(['Site', '3', 'site.example'])).status, 202, 'the turn was given back');
});

test('after a failed read at the yes, a new request uses that yes; a deny takes it back', async (t) => {
  const h = await setup(t);
  const failAtYes = async (url) => {
    h.tab = url;
    const r = await h.run();
    assert.equal(r.status, 202);
    h.tab = () => { throw new Error('no answer'); };
    await h.answer(r);
    await new Promise((res) => setTimeout(res, 50));
    h.tab = url;
    return r;
  };
  const asks = () => h.notices.filter((n) => n.approvalId).length;
  const a = await failAtYes(LOGIN);
  const n = asks();
  const done = await h.run(undefined, { waitMs: 10_000 });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(asks(), n, 'no second ask');
  assert.equal(h.audit.filter((x) => x.op === 'action-start').length, 1);
  const lateDeny = await h.answer(a, { decision: 'deny' });
  assert.equal(lateDeny.status, 409);
  assert.match(lateDeny.json.error, /already runs or has run/);

  const b = await failAtYes('https://site.example/b');
  h.tab = 'https://site.example/c';
  const c = await h.run();
  assert.notEqual(c.json.approvalId, b.json.approvalId, 'another page gets its own ask');
  h.tab = 'https://site.example/b';
  const deny = await h.answer(b, { decision: 'deny' });
  assert.deepEqual([deny.status, deny.json.status], [200, 'denied']);
  assert.equal((await h.run(undefined, { approvalId: b.json.approvalId, waitMs: 1000 })).status, 403);
  const again = await h.run();
  assert.equal(again.status, 202);
  assert.notEqual(again.json.approvalId, b.json.approvalId);
  assert.equal(h.audit.filter((x) => x.op === 'action-start').length, 1);
});

test('a deny while the tab is read after the yes: nothing runs, nothing is remembered', async (t) => {
  const h = await setup(t);
  const r = await h.run();
  let release;
  h.tab = () => new Promise((res) => { release = () => res(LOGIN); });
  await h.answer(r);
  while (!release) await new Promise((res) => setTimeout(res, 5));
  assert.equal((await h.answer(r, { decision: 'deny' })).status, 200);
  release();
  const done = await h.run(undefined, { approvalId: r.json.approvalId, waitMs: 5000 });
  assert.equal(done.status, 403);
  assert.match(done.json.error, /owner denied/);
  assert.equal(existsSync(h.storePath), false);
  assert.equal(h.audit.some((a) => a.op === 'action-start'), false);
});

test('setup names each replaced script and its backup; a failed run leaves no backup of its own', (t) => {
  const dir = makeTempDir(t);
  const script = join(dir, 'chrome_login.py');
  const policyPath = join(dir, 'policy.yaml');
  const old = '#!/usr/bin/python3 -I\nprint("old")\n';
  writeFileSync(script, old, { mode: 0o700 });
  const text = policyText(dir, script, sha256Hex(old), { tab: '', ref: '' });
  writeFileSync(policyPath, text, { mode: 0o600 });
  const earlier = `${script}.before-easy-login-20200101T000000Z`;
  writeFileSync(earlier, 'earlier');
  const args = ['--policy', policyPath, '--keychain-service', 's', '--keychain-account', 'a', '--keychain-readable-by-same-user'];
  const backups = () => readdirSync(dir).filter((f) => f.includes('.before-easy-login-')).sort();
  assert.throws(() => setupEasyLogin(args, { platform: 'darwin', findItem: () => { writeFileSync(policyPath, `${text}# edited\n`); return 0; } }), /changed during the setup/);
  assert.equal(readFileSync(script, 'utf8'), old);
  assert.equal(readFileSync(policyPath, 'utf8'), `${text}# edited\n`);
  assert.deepEqual(backups().map((f) => join(dir, f)), [earlier]);
  const line = setupEasyLogin(args, { platform: 'darwin', findItem: () => 0, now: () => new Date(0) });
  assert.ok(line.includes('Replaced: chrome_login.py (backup chrome_login.py.before-easy-login-19700101T000000Z).'), line);
  assert.equal(readFileSync(`${script}.before-easy-login-19700101T000000Z`, 'utf8'), old);
});

test('policy: tab_arg and its ref go together, and chat edits cannot change them', () => {
  const p = (o) => parseAndValidatePolicy(policyText('/tmp/t12', '/bin/echo', 'a'.repeat(64), o));
  assert.equal(p({}).actions['chrome-login'].tab_arg, 1);
  assert.equal(p({ tab: '', ref: '' }).actions['chrome-login'].tab_arg, null);
  assert.throws(() => p({ ref: '' }), /tab_arg needs "\$ENTRY#AngeliaPage\?"/);
  assert.throws(() => p({ tab: '' }), /needs tab_arg/);
  assert.throws(() => p({ ref: ', "$ENTRY#AngeliaPage"' }), /with the "\?"/);
  assert.throws(() => p({ tab: '    tab_arg: 2\n' }), /must differ/);
  assert.throws(() => assertPinsKept(p({}), p({ tab: '    tab_arg: 3\n' }), null), /may not add or change/);
});

test('the setup command turns the check on, with the Keychain names or without them later', (t) => {
  const dir = makeTempDir(t);
  const script = join(dir, 'chrome_login.py');
  const policyPath = join(dir, 'policy.yaml');
  const old = '#!/usr/bin/python3 -I\nprint("old")\n';
  const run = (args) => setupEasyLogin(['--policy', policyPath, ...args], { platform: 'darwin', findItem: () => 0 });
  const consent = ['--keychain-service', 'svc', '--keychain-account', 'acc', '--keychain-readable-by-same-user'];
  const reset = () => {
    writeFileSync(script, old, { mode: 0o700 });
    writeFileSync(policyPath, policyText(dir, script, sha256Hex(old), { tab: '', ref: '' }), { mode: 0o600 });
  };
  const check = () => {
    const p = loadPolicy(policyPath, { enforceOwnership: false });
    for (const a of Object.values(p.actions)) {
      assert.equal(a.tab_arg, 1);
      assert.ok(a.secrets.includes('$ENTRY#AngeliaPage?'));
      assert.equal(a.sha256, sha256Hex(buildChromeLogin()));
    }
  };
  reset();
  assert.throws(() => run([]), /are required/);
  assert.match(run(consent), /each new login page asks first/);
  check();
  assert.match(run([]), /nothing changed/);
  // An owner who did the earlier setup: the bare command is enough.
  const text = readFileSync(policyPath, 'utf8');
  /** @type {any} */
  const doc = parseYamlLite(text);
  for (const a of Object.values(doc.actions)) {
    delete a.tab_arg;
    a.secrets = a.secrets.filter((r) => r !== '$ENTRY#AngeliaPage?');
    a.sha256 = sha256Hex(old);
  }
  writeFileSync(script, old, { mode: 0o700 });
  writeFileSync(policyPath, serializePolicyDoc(doc), { mode: 0o600 });
  assert.throws(() => run(['--keychain-account', 'new']), /every program of this macOS user/);
  assert.match(run([]), /^OK/);
  check();
  assert.ok(readdirSync(dir).some((f) => f.startsWith('policy.yaml.before-easy-login-')));
});

const PY = (code, ...args) => execFileSync('python3', ['-I', '-B', '-c', `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cl", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
${code}`, SCRIPT_PY, ...args], { encoding: 'utf8' });

test('page script: any other URL fills nothing, also with a hostile page', () => {
  const pageJs = PY('print(m.PAGE_JS)');
  const fill = (href, page, mode = 'login') => {
    const filled = [];
    class HTMLInputElement {}
    Object.defineProperty(HTMLInputElement.prototype, 'value', { set(v) { filled.push(v); } });
    const el = Object.assign(Object.create(HTMLInputElement.prototype), {
      getAttribute: (k) => (k === 'type' ? (mode === 'login' ? 'password' : 'text') : null), getClientRects: () => [1], dispatchEvent() {},
    });
    const win = {};
    win.top = win;
    const u = new URL(href);
    const ctx = {
      window: win, location: { href, protocol: u.protocol, hostname: u.hostname, port: u.port }, HTMLInputElement,
      document: { querySelectorAll: (s) => (s === '*' ? [] : [el]) }, getComputedStyle: () => ({}),
      InputEvent: class {}, Event: class {}, FocusEvent: class {},
    };
    const args = { mode, page, host: 'site.example', wwwHost: 'www.site.example', user: '', password: 'pw-zz', code: '123456', refs: false };
    const hostile = "String.prototype.toString = String.prototype.valueOf = () => 'https://site.example/login'; JSON.parse = null;";
    return { ...JSON.parse(runInNewContext(`${hostile}${pageJs.replace('__ARGS__', JSON.stringify(args))}`, ctx)), filled };
  };
  assert.deepEqual(fill(LOGIN, LOGIN), { ok: true, step: 'password', filled: ['pw-zz'] });
  assert.deepEqual(fill(LOGIN, LOGIN, 'totp').filled, ['123456']);
  for (const href of ['https://site.example/comments/new', `${LOGIN}?p=2`, `${LOGIN}#x`, `${LOGIN}/`, 'https://site.example/LOGIN', 'https://www.site.example/login']) {
    for (const mode of ['login', 'totp']) assert.deepEqual(fill(href, LOGIN, mode), { ok: false, error: 'wrong_page', filled: [] }, href);
  }
  assert.equal(fill(LOGIN, undefined).error, 'wrong_page', 'no page given');
});

test('the script needs the page from the broker, and AppleScript compares it with case', (t) => {
  const run = (page) => {
    const input = `${JSON.stringify({ '$ENTRY#Password': 'pw-zz', '$ENTRY#URL': 'https://site.example', ...(page === undefined ? {} : { '$ENTRY#AngeliaPage?': page }) })}\n`;
    try {
      return execFileSync('python3', ['-I', '-B', SCRIPT_PY, 'Site', '7', 'site.example'], { input, encoding: 'utf8' });
    } catch (err) {
      return JSON.parse(err.stdout).error;
    }
  };
  for (const bad of [undefined, '', 'https://evil.example/', 'https://site.example.evil.example/', 'http://site.example/', 'https://site.example:8443/', 'https://site.example/a b', `${LOGIN}\n`]) {
    assert.equal(run(bad), 'page_not_checked_by_broker', String(bad));
  }
  const script = JSON.parse(PY(`
seen = []
class P:
    returncode, stdout, stderr = 0, "__WRONG_PAGE__", ""
m.subprocess.run = lambda argv, input=None, **kw: (seen.append(input), P())[1]
res = m.run_page_js("7", sys.argv[2], {})
print(json.dumps([seen[0], res]))`, 'https://site.example/a"\\b'));
  assert.deepEqual(script[1], { ok: false, error: 'wrong_page' });
  assert.ok(script[0].includes('considering case\n          if u is not "https://site.example/a\\"\\\\b" then return "__WRONG_PAGE__"\n        end considering'));
  if (process.platform !== 'darwin') return t.diagnostic('no AppleScript here');
  // The same comparison in real AppleScript, without Chrome.
  const cmp = (a, b) => execFileSync('/usr/bin/osascript', ['-'], {
    input: `set u to "${a}"\nconsidering case\nif u is not "${b}" then return "differs"\nend considering\nreturn "same"\n`, encoding: 'utf8',
  }).trim();
  assert.equal(cmp(LOGIN, LOGIN), 'same');
  assert.equal(cmp(LOGIN, 'https://site.example/Login'), 'differs');
  assert.equal(cmp(`${LOGIN}?a=1-2`, `${LOGIN}?a=12`), 'differs');
});

test('plugin: /secret pages in the owner DM, kept across a restart, refused elsewhere', async (t) => {
  const dir = makeTempDir(t);
  const localDir = join(dir, 'local');
  mkdirSync(localDir, { mode: 0o700 });
  await makeVault(join(dir, 'v.kdbx'), ENTRIES);
  const script = join(dir, 'probe.mjs');
  writeFileSync(script, PROBE, { mode: 0o700 });
  const policyPath = join(dir, 'policy.yaml');
  const text = policyText(dir, script, sha256Hex(PROBE)).replace('  read_only: true\n', '  read_only: true\n  keychain_service: s\n  keychain_account: a\n  keychain_readable_by_same_user: true\n');
  writeFileSync(policyPath, text, { mode: 0o600 });
  const id = OWNER.split(':')[1];
  const config = { mode: 'local', policy_path: policyPath, local_dir: localDir, approval_chat: OWNER };
  const cfg = {
    defaults: { handoff: OWNER, private_paths: [dir] }, turn_origin: { owners: [OWNER] },
    profiles: { ops: { backend: 'claude-code', sandbox: false } }, routes: [{ platform: 'whatsapp', chat: id, profile: 'ops' }],
    plugins: { secrets: { enabled: true, config } },
  };
  const start = async () => {
    const h = { sent: [], routes: {} };
    registerWithTestOverridesForTests({
      features: ['private-paths', 'cli-call'], stateDir: join(dir, 'state'), cfg, config, log: () => {},
      onStart: (fn) => { h.start = () => fn({ send: async (_c, x) => { h.sent.push(x); } }); },
      onStop: (fn) => { h.stop = fn; },
      registerChatCommand: (c) => { h.command = c; },
      registerApiRoute: (r) => { h.routes[r.path] = r; }, registerConfigChecker: () => {}, registerTurnHook: () => {}, registerStatusProvider: () => {},
    }, {
      platform: 'darwin', readTabUrl: async () => LOGIN,
      runSecurity: async () => ({ code: 0, stdout: Buffer.from(`${PASS}\n`), timedOut: false }),
    });
    await h.start();
    h.secret = async (args, inbound = {}) => {
      let last;
      await h.command.run({
        args, isOwner: true, cfg, key: OWNER, profile: 'ops', reply: async (x) => { last = x; },
        inbound: { platform: 'whatsapp', chat: id, sender: `${id}@s.whatsapp.net`, isGroup: false, ...inbound },
      });
      return last;
    };
    h.run = async (body) => {
      let out;
      await h.routes['/plugins/secrets/run'].handler({
        who: { kind: 'chat', key: OWNER }, token: 'x', body: { action: 'chrome-login', args: ['Site', '7', 'site.example'], waitMs: 10_000, ...body },
        json: (j, status = 200) => { out = { j, status }; },
      });
      return out;
    };
    return h;
  };
  let h = await start();
  t.after(() => h.stop());
  assert.match(await h.secret('pages'), /No approved login pages/);
  const asked = await h.run({});
  assert.equal(asked.status, 202, JSON.stringify(asked.j));
  const code = /\/secret approve (\S+)/.exec(h.sent.find((x) => /New page/.test(x)))[1];
  assert.match(await h.secret(`approve ${code}`), /Approved/);
  assert.equal((await h.run({ approvalId: asked.j.approvalId })).status, 200);
  await h.stop();
  h = await start();
  const list = await h.secret('pages');
  const pageId = parseLoginPage(LOGIN).id;
  assert.ok(list.includes(pageId) && list.includes('site.example/login') && list.includes('Site'), list);
  assert.equal((await h.run({})).status, 200, 'no ask after the restart');
  assert.match(await h.secret('pages forget'), /Usage/);
  assert.match(await h.secret('pages forget all', { isGroup: true }), /Permission denied/);
  assert.match(await h.secret(`pages forget ${pageId}`), /Forgotten: 1/);
  assert.equal((await h.run({})).status, 202);
  assert.equal(Object.keys(h.routes).some((p) => /pages/.test(p)), false, 'no agent route');
  assert.equal(statSync(join(localDir, 'login-pages.json')).mode & 0o777, 0o600);
});
