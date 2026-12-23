// Login browser: request, URL check, step logic, limits, socket, Chrome file check, unit and installer.
// The page code runs in a real Chrome in login-browser-chrome.test.mjs and ci/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { dirname, join, resolve } from 'node:path';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { takeSystemdSockets } from '../bin/angelia-login-browser.mjs';
import { checkChromeFiles, chromeFilesAdvice } from '../src/login-browser/chrome-files.mjs';
import { CHROME_FLAGS, CdpPipe, sweepProfiles } from '../src/login-browser/chrome.mjs';
import { DEFAULT_TIMING, decide, runLogin } from '../src/login-browser/login-flow.mjs';
import { StorageWatch, passwordNeedles, textHasPassword } from '../src/login-browser/password-check.mjs';
import { ERROR_CODES, LoginError, errorCode, pageError, parseLoginRequest, parseLoginUrl, pickCode } from '../src/login-browser/request.mjs';
import { LoginService, createLoginServer } from '../src/login-browser/service.mjs';
import { CHECK_ADVICE, checkDns, checkIpRules, checkLimits } from '../src/login-browser/system-check.mjs';
import { parseLoginPage } from '../src/broker/login-pages.mjs';
import { makeTempDir } from './helpers/index.mjs';
import { EXTRA_STEP } from '../src/login-browser/page-scripts.mjs';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const PW = 'FAKEPW-0123456789';
const URL_OK = 'https://login.sample.test/v/login?next=1#top';
const body = (over = {}) => ({ entry: 'Sample', login_url: URL_OK, values: { user: 'someone', password: PW }, ...over });
const code = (c) => (err) => err instanceof LoginError && err.code === c;

test('login URL: https, exact and in normal form only', () => {
  assert.equal(parseLoginUrl(URL_OK).pathname, '/v/login');
  assert.equal(parseLoginUrl('https://login.sample.test:8443/').port, '8443');
  for (const bad of [
    '', null, 'login.sample.test', 'http://login.sample.test/', 'file:///etc/passwd', 'javascript:alert(1)', 'chrome://version/',
    'https://login.sample.test', 'https://LOGIN.sample.test/', 'https://login.sample.test:443/', 'https://login.sample.test/a/../b',
    'https://user:pw@login.sample.test/', 'https://login.sample.test/a b', 'https://login.sample.test/\n', 'https://münchen.test/',
    'https://localhost/', 'https://127.0.0.1/', 'https://2130706433/', 'https://[::1]/', 'https://10.0.0.1/', 'https://login.sample.test\\@evil.test/',
    'https://login.sample.test./', `https://login.sample.test/${'a'.repeat(2048)}`,
  ]) assert.throws(() => parseLoginUrl(bad), code('bad_url'), String(bad));
});

test('the first fill uses the page rule of the broker approval, with one table for both', () => {
  const base = 'https://login.sample.test/a?state=9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f&next=%2Fhome#/in';
  const url = parseLoginUrl(base);
  for (const [href, code_] of [
    [base, ''],
    [base.replace('9f1c2d3e', '11111111'), ''],
    [base.replace('%2Fhome', '%2Fevil'), 'wrong_page'],
    [base.replace('9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f', 'admin'), 'wrong_page'],
    [base.replace('#/in', '#/other'), 'wrong_page'],
    [base.replace('?', '?x=1&'), 'wrong_page'],
    [base.replace('/a?', '/b?'), 'wrong_path'],
    [base.replace('https:', 'http:'), 'wrong_scheme'],
    [base.replace('.test/', '.test:444/'), 'wrong_port'],
    [base.replace('login.', 'evil.'), 'wrong_host'],
    ['chrome-error://chromewebdata/', 'wrong_scheme'],
    ['', 'wrong_page'],
  ]) {
    assert.equal(pageError(href, url, true), code_, href);
    if (href.startsWith('https:')) assert.equal(parseLoginPage(href, { defaultPortOnly: false }).key === parseLoginPage(base).key, code_ === '', href);
  }
  assert.equal(pageError('https://login.sample.test/b?y', url, false), '');
});

test('a page that can never be read: gives up, with a pause between the looks', async () => {
  let looks = 0;
  const page = new (await import('../src/login-browser/login-flow.mjs')).LoginPage({ on: () => () => {}, closed: false }, 'T', 'S');
  page.navigate = async () => {};
  page.settle = async () => {};
  page.login = async () => { looks++; return null; };
  const start = Date.now();
  await assert.rejects(runLogin(page, parseLoginRequest(body())), code('page_unreadable'));
  assert.equal(looks, 20);
  assert.ok(Date.now() - start > 2000);
});

test('the last load has to be a new document, with nothing between it and the empty page', async () => {
  const { loadAgain } = await import('../src/login-browser/login-flow.mjs');
  const answer = async (last, between = []) => {
    const page = {
      url: 'https://login.sample.test/a#x', targetId: 'T', status: 200, failed: false, documentAt: 0, pendingRequests: 0, loaders: ['old'],
      cdp: { send: async () => ({ targetInfos: [], processInfo: [] }) },
      send: async (m) => { if (m === 'Network.clearBrowserCache') page.loaders.push(...between); return {}; },
      waitForUrl: async () => {}, settle: async () => {}, look: async () => ({ href: page.url }),
      navigate: async (url) => {
        const loaderId = url === 'about:blank' ? 'blank' : last;
        page.url = url;
        if (loaderId) page.loaders.push(loaderId);
        return { loaderId };
      },
    };
    await loadAgain(page, parseLoginRequest(body()), { needles: [], byteNeedles: [] }, { quietMs: 1, loadMs: 1000, stepMs: 1000, calmMs: 1 });
  };
  await answer('new');
  await assert.rejects(answer(undefined), code('check_incomplete'), 'the same document');
  await assert.rejects(answer('new', ['other']), code('check_incomplete'), 'another load came first');
});

test('the first empty tab has the time of a page load to close, not 10 seconds', async () => {
  const { DEFAULT_TIMING, loginInBrowser } = await import('../src/login-browser/login-flow.mjs');
  const answers = {
    'Target.createTarget': { targetId: 'T' }, 'Target.attachToTarget': { sessionId: 'S' },
    'Target.getTargets': { targetInfos: [{ targetId: 'T', type: 'page', url: '' }, { targetId: 'FIRST', type: 'page', url: 'about:blank' }] },
  };
  const cdp = { closed: false, on: () => () => {}, send: async (m) => answers[m] ?? {} };
  const start = Date.now();
  const timing = { ...DEFAULT_TIMING, loadMs: 300 };
  await assert.rejects(loginInBrowser({ cdp, pid: 0 }, parseLoginRequest(body()), { timing, sandboxCheck: async () => {} }), code('check_incomplete'));
  assert.ok(Date.now() - start < 5000);
  assert.ok(DEFAULT_TIMING.loadMs > 10_000);
});

test('a browser whose own profile cannot be removed stops the next login', async (t) => {
  if (process.getuid() === 0) { t.skip('root can remove everything'); return; }
  const { launchChrome } = await import('../src/login-browser/chrome.mjs');
  const bin = join(makeTempDir(t), 'chrome');
  writeFileSync(bin, '#!/bin/sh\nmkdir stuck && touch stuck/f && chmod 500 stuck\n', { mode: 0o755 });
  const { service, workDir } = fakeService(t, { launch: (o) => launchChrome({ ...o, bin }) });
  await assert.rejects(service.login(body()), code('chrome_start_failed'));
  const [left] = readdirSync(workDir);
  try {
    await assert.rejects(service.login(body()), code('profile_left'));
  } finally {
    chmodSync(join(workDir, left, 'stuck'), 0o700);
  }
});

test('machine check: limits, network rules, DNS, and one line of advice for each code', async () => {
  const files = { '/proc/self/cgroup': '0::/system.slice/x.service\n', '/proc/swaps': 'Filename\n/swap file\n', '/sys/fs/cgroup/system.slice/x.service/memory.max': '2147483648\n', '/sys/fs/cgroup/system.slice/x.service/memory.swap.max': '0\n' };
  const read = (over) => (p) => { const f = { ...files, ...over }; if (f[p] === undefined) throw new Error('ENOENT'); return f[p]; };
  checkLimits(read({}));
  checkLimits(read({ '/proc/swaps': 'Filename\n', '/sys/fs/cgroup/system.slice/x.service/memory.swap.max': undefined }));
  for (const over of [{ '/proc/self/cgroup': '1:memory:/x\n' }, { '/proc/swaps': undefined, '/sys/fs/cgroup/system.slice/x.service/memory.swap.max': undefined }, { '/sys/fs/cgroup/system.slice/x.service/memory.max': 'max\n' }, { '/sys/fs/cgroup/system.slice/x.service/memory.swap.max': 'max\n' }]) {
    assert.throws(() => checkLimits(read(over)), code('limits_off'));
  }
  await assert.rejects(checkIpRules(), code('ip_rules_off')); // no unit here, so nothing blocks loopback
  await checkDns('x', { resolve: async () => {} });
  await assert.rejects(checkDns('x', { resolve: async () => { throw new Error('ENOTFOUND'); } }), code('dns_failed'));
  await assert.rejects(checkDns('x', { resolve: () => new Promise(() => {}), waitMs: 20 }), code('dns_failed'));
  for (const c of [...ERROR_CODES.slice(ERROR_CODES.indexOf('busy'), ERROR_CODES.indexOf('page_load_failed')), 'forbidden']) {
    assert.match(CHECK_ADVICE[c] ?? '', /^[^\n]{20,}$/, c);
  }
});

test('request: unknown keys, wrong types and sizes are refused', () => {
  const ok = parseLoginRequest(body({ selectors: { user: '#u' } }));
  assert.deepEqual([ok.selectors.user, ok.values.codes], ['#u', []]);
  const c = { code: '123456', not_before: 1, not_after: 2 };
  for (const bad of [
    null, [], {}, body({ extra: 1 }), body({ entry: '' }), body({ entry: 'a\nb' }), body({ values: { user: 'x' } }), body({ values: { password: '' } }),
    body({ values: { password: PW, totp_seed: 'x' } }), body({ values: { password: 'a\0b' } }), body({ selectors: { other: 'x' } }), body({ selectors: { user: 1 } }),
    body({ values: { password: PW, codes: [{ ...c, code: '12a456' }] } }), body({ values: { password: PW, codes: [{ ...c, not_after: 1 }] } }),
    body({ values: { password: PW, codes: Array(11).fill(c) } }),
  ]) assert.throws(() => parseLoginRequest(bad), code('bad_request'));
});

test('error codes: an unknown error never shows its text', () => {
  assert.equal(errorCode(new Error(PW)), 'internal');
  assert.equal(new LoginError(PW).message, 'internal');
});

test('one-time code: the one for now, or a wait for the next', () => {
  const codes = [{ code: '111111', not_before: 0, not_after: 30_000 }, { code: '222222', not_before: 30_000, not_after: 60_000 }];
  assert.deepEqual(pickCode(codes, 10_000), { code: '111111' });
  assert.deepEqual(pickCode(codes, 28_000), { waitMs: 2000 });
  assert.deepEqual(pickCode(codes, 31_000), { code: '222222' });
  assert.equal(pickCode(codes, 59_000), null);
});

test('password forms: found in each usual encoding, at each base64 offset', () => {
  for (const pw of ['p@ss wörd/"1"&<x>', 'simple-password-1']) {
    const n = passwordNeedles(pw);
    const b = Buffer.from(pw);
    for (const text of [
      `a${pw}b`, encodeURIComponent(pw), encodeURIComponent(pw).toLowerCase(), new URLSearchParams({ pw }).toString(), JSON.stringify({ pw }),
      b.toString('hex'), Buffer.from(`x${pw}y`).toString('base64'), Buffer.from(`xy${pw}`).toString('base64url'), Buffer.from(`xyz${pw}`).toString('base64'),
      Buffer.from(pw, 'latin1').toString('base64'), pw.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;'),
    ]) assert.equal(textHasPassword(text, n), true, text);
    assert.equal(textHasPassword('a normal token 8f2c', n), false);
    assert.ok(n.byteNeedles.includes(Buffer.from(pw, 'utf16le').toString('latin1')));
  }
});

test('storage writes during the login: found, then overwritten or removed', () => {
  const w = new StorageWatch(passwordNeedles(PW));
  const storageId = { storageKey: 'https://a.test/', isLocalStorage: false };
  const set = (key, newValue) => w.event({ method: 'DOMStorage.domStorageItemAdded', params: { storageId, key, newValue } });
  set('t', 'token');
  assert.equal(w.exposed, false);
  set('p', btoa(PW));
  assert.equal(w.exposed, true);
  set('p', 'x');
  assert.equal(w.exposed, false);
  set('p', PW);
  w.event({ method: 'DOMStorage.domStorageItemsCleared', params: { storageId: { ...storageId, isLocalStorage: true } } });
  assert.equal(w.exposed, true);
  w.event({ method: 'DOMStorage.domStorageItemRemoved', params: { storageId, key: 'p' } });
  assert.equal(w.exposed, false);
});

test('what to do next', () => {
  const none = { here: '', user: false, userEmpty: false, password: false, code: false, maybeCode: false, success: false };
  const nothing = { user: false, password: false, code: false };
  const out = { user: true, password: true, code: false };
  const s = (over = {}) => ({ since: 100, sinceClear: -1, newDocument: false, failed: false, status: 200, pending: 0, hasUser: true, hasCodes: false, wantsSuccess: false, timing: DEFAULT_TIMING, ...over });
  const both = { ...none, user: true, userEmpty: true, password: true };
  const late = DEFAULT_TIMING.stepMs + 1;
  const table = [
    [both, nothing, s(), { fill: ['user', 'password'] }],
    [{ ...both, code: true }, nothing, s({ hasCodes: true }), { fill: ['user', 'password', 'code'] }],
    [{ ...both, code: true }, nothing, s(), { error: 'code_needed' }],
    [both, nothing, s({ hasUser: false }), { error: 'user_needed' }],
    [{ ...both, here: 'wrong_path' }, nothing, s(), { wait: true }],
    [{ ...both, here: 'wrong_path' }, nothing, s({ since: 4000 }), { error: 'wrong_path' }],
    [both, nothing, s({ status: 503 }), { error: 'site_error' }],
    [{ ...none, user: true, userEmpty: true }, nothing, s(), { fill: ['user'] }],
    [{ ...none, password: true }, { ...nothing, user: true }, s(), { fill: ['password'] }],
    [{ ...none, password: true, here: 'wrong_host' }, { ...nothing, user: true }, s(), { error: 'wrong_host' }],
    [{ ...none, user: true }, { ...nothing, user: true }, s({ since: late }), { error: 'user_name_rejected' }],
    [none, nothing, s({ since: late }), { error: 'login_form_not_found' }],
    // The password never goes out twice.
    [both, out, s(), { wait: true }],
    [both, out, s({ newDocument: true, since: 2000 }), { error: 'login_rejected' }],
    [both, out, s({ since: 2000 }), { wait: true }],
    [both, out, s({ since: late }), { error: 'login_rejected' }],
    [{ ...none, code: true }, out, s({ hasCodes: true }), { fill: ['code'] }],
    [{ ...none, code: true, here: 'wrong_host' }, out, s({ hasCodes: true }), { error: 'wrong_host' }],
    [{ ...none, code: true }, out, s(), { error: 'code_needed' }],
    [{ ...none, code: true }, { ...out, code: true }, s({ since: late }), { error: 'code_rejected' }],
    [none, out, s({ sinceClear: 100 }), { wait: true }],
    [none, out, s({ sinceClear: 2000 }), { done: 'unconfirmed' }],
    [none, out, s({ sinceClear: 2000, pending: 1 }), { wait: true }],
    [none, out, s({ sinceClear: 2000, newDocument: true, status: 500 }), { error: 'site_error' }],
    [none, out, s({ sinceClear: 2000, newDocument: true, status: 403 }), { error: 'login_rejected' }],
    [none, out, s({ sinceClear: 2000, wantsSuccess: true }), { wait: true }],
    [none, out, s({ sinceClear: late, since: late, wantsSuccess: true }), { error: 'not_confirmed' }],
    // A step that only a person can do. It never counts as signed in.
    [{ ...none, extraStep: true }, out, s({ sinceClear: 100 }), { wait: true }],
    [{ ...none, extraStep: true }, out, s({ sinceClear: 2000 }), { error: 'extra_step' }],
    [{ ...none, maybeCode: true }, out, s({ sinceClear: 2000 }), { error: 'extra_step' }],
    [{ ...none, maybeCode: true }, { ...out, code: true }, s({ sinceClear: 2000 }), { done: 'unconfirmed' }],
    [{ ...none, extraStep: true }, out, s({ sinceClear: 2000, newDocument: true, status: 403 }), { error: 'extra_step' }],
    [{ ...none, extraStep: true }, out, s({ sinceClear: late, since: late, wantsSuccess: true }), { error: 'extra_step' }],
    [{ ...none, extraStep: true, success: true }, out, s({ wantsSuccess: true }), { done: 'confirmed' }],
    [{ ...both, extraStep: true }, out, s({ since: late }), { error: 'extra_step' }],
    [{ ...none, extraStep: true }, nothing, s({ status: 403 }), { error: 'extra_step' }],
    [{ ...none, extraStep: true }, nothing, s({ since: late }), { error: 'extra_step' }],
    [{ ...both, extraStep: true }, nothing, s(), { fill: ['user', 'password'] }],
    [{ ...both, success: true }, out, s({ wantsSuccess: true }), { done: 'confirmed' }],
    [none, out, s({ sinceClear: 2000, failed: true }), { error: 'page_load_failed' }],
    [{ ...none, success: true }, out, s({ failed: true, wantsSuccess: true }), { error: 'page_load_failed' }],
    [{ ...both, success: true }, nothing, s({ wantsSuccess: true }), { fill: ['user', 'password'] }],
  ];
  for (const [v, sent, state, want] of table) assert.deepEqual(decide(v, sent, state), want);
});

test('Chrome files: refuses each place that another user can write to', (t) => {
  const root = makeTempDir(t);
  const me = [process.getuid()];
  const opts = { root, trustedUids: me };
  const home = join(root, 'opt/google/chrome');
  mkdirSync(join(home, 'locales'), { recursive: true });
  for (const d of ['opt', 'opt/google', 'opt/google/chrome', 'opt/google/chrome/locales']) chmodSync(join(root, d), 0o755);
  const bin = join(home, 'chrome');
  assert.throws(() => checkChromeFiles('/opt/google/chrome/chrome', opts), { reason: 'not found' });
  writeFileSync(bin, Buffer.from('\x7fELFrest', 'latin1'));
  chmodSync(bin, 0o755);
  writeFileSync(join(home, 'locales/en.pak'), 'x', { mode: 0o644 });
  const check = () => checkChromeFiles('/opt/google/chrome/chrome', opts);
  assert.equal(check(), bin);
  for (const [p, mode] of [['opt', 0o777], ['opt/google', 0o775], ['opt/google/chrome', 0o1777], ['opt/google/chrome/chrome', 0o757], ['opt/google/chrome/locales', 0o775], ['opt/google/chrome/locales/en.pak', 0o666]]) {
    const old = p.endsWith('.pak') ? 0o644 : 0o755;
    chmodSync(join(root, p), mode);
    assert.throws(check, (e) => /can write/.test(e.reason) && e.path === join(root, p) && /Remove it and install it again/.test(chromeFilesAdvice(e)), p);
    chmodSync(join(root, p), old);
  }
  assert.throws(() => checkChromeFiles('/opt/google/chrome/chrome', { root, trustedUids: [me[0] + 1] }), { reason: 'not owned by root' });
  mkdirSync(join(root, 'etc/opt/chrome'), { recursive: true });
  for (const d of ['etc', 'etc/opt']) chmodSync(join(root, d), 0o755);
  chmodSync(join(root, 'etc/opt/chrome'), 0o777);
  assert.throws(check, /can write/, 'the policy folder counts too');
  chmodSync(join(root, 'etc/opt/chrome'), 0o755);
  symlinkSync('/tmp', join(home, 'extensions'));
  assert.throws(check, { reason: 'outside the install root' });
  assert.throws(() => { writeFileSync(join(root, 'opt/run'), '#!/bin/sh\n'); chmodSync(join(root, 'opt/run'), 0o755); checkChromeFiles('/opt/run', opts); }, /start script/);
});

test('Chrome flags: a pipe and never a port; the sandbox is never turned off', () => {
  assert.ok(CHROME_FLAGS.includes('--remote-debugging-pipe'));
  assert.doesNotMatch(CHROME_FLAGS.join(' '), /remote-debugging-(port|address)|no-sandbox|disable-(setuid|namespace|seccomp)|single-process|no-zygote|load-extension|ignore-certificate/);
  for (const f of ['chrome', 'login-flow', 'service']) assert.doesNotMatch(readFileSync(join(ROOT, `src/login-browser/${f}.mjs`), 'utf8'), /['"`]--[a-z-]*(no-sandbox|remote-debugging-port)/);
});

test('DevTools pipe: split messages, errors without text, and close', async () => {
  const [to, from] = [new PassThrough(), new PassThrough()];
  const cdp = new CdpPipe(to, from);
  const events = [];
  cdp.on((m) => events.push(m.method));
  const a = cdp.send('A.a');
  const b = cdp.send('B.b');
  from.write('{"id":1,"result":{"x"');
  from.write(`:"é"}}\0{"method":"E.e"}\0{"id":2,"error":{"message":"${PW}"}}\0`);
  assert.deepEqual(await a, { x: 'é' });
  await assert.rejects(b, (e) => !e.message.includes(PW));
  assert.deepEqual(events, ['E.e']);
  await assert.rejects(cdp.send('C.c', {}, undefined, 10), code('timeout'));
  const d = cdp.send('D.d');
  from.destroy();
  await assert.rejects(d, code('browser_closed'));
  await assert.rejects(cdp.send('F.f'), code('browser_closed'));
});

function fakeService(t, opts = {}) {
  const workDir = makeTempDir(t);
  const launched = [];
  const launch = async () => {
    let gone;
    const b = { exited: new Promise((r) => { gone = r; }), closed: false, cdp: {} };
    b.close = async () => { b.closed = true; gone(); };
    launched.push(b);
    return b;
  };
  const service = new LoginService({
    chromeBin: '/x', workDir, launch, checkFiles: (x) => x, sandboxCheck: async () => {}, login: async () => ({ steps: ['password'], confirmed: false, targetId: 'T' }), ...opts,
  });
  return { service, launched, workDir };
}
const never = (browser) => browser.exited.then(() => { throw new LoginError('browser_closed'); });

test('service: closes the browser after each result, and has no way out for it by default', async (t) => {
  const { service, launched } = fakeService(t);
  assert.deepEqual(await service.login(body()), { ok: true, confirmed: false, steps: ['password'], browser: 'closed' });
  assert.deepEqual([launched.length, launched[0].closed, service.browsers], [1, true, 0]);
  const bad = fakeService(t, { login: async () => { throw new LoginError('password_exposed'); }, attach: () => assert.fail('attach after a failure') });
  await assert.rejects(bad.service.login(body()), code('password_exposed'));
  assert.deepEqual([bad.launched[0].closed, bad.service.browsers], [true, 0]);
  const main = readFileSync(join(ROOT, 'bin/angelia-login-browser.mjs'), 'utf8');
  assert.deepEqual(main.match(/.*attach.*/g), ['    attach: (session) => proxy.attach(session),'], 'the only way out is the filtered proxy');
});

test('service: limits for number and time, abort, stop, unsafe Chrome', async (t) => {
  const { service, launched } = fakeService(t, { login: never, maxLogins: 2, loginMs: 150 });
  const gone = new AbortController();
  const one = service.login(body(), gone.signal);
  const two = service.login(body());
  await assert.rejects(service.login(body()), code('busy'));
  gone.abort();
  await assert.rejects(one, code('cancelled'));
  await assert.rejects(two, code('timeout'));
  assert.deepEqual([launched.every((b) => b.closed), service.browsers], [true, 0]);
  const three = service.login(body());
  await Promise.all([assert.rejects(three, code('cancelled')), service.stop()]);
  assert.equal(service.browsers, 0);
  await assert.rejects(service.login(body()), code('cancelled'));
  // An abort while Chrome still starts must not leave it running.
  const slow = fakeService(t);
  const b = { closed: false, exited: Promise.resolve(), close: async () => { b.closed = true; } };
  const slowService = new LoginService({ chromeBin: '/x', workDir: slow.workDir, checkFiles: (x) => x, launch: () => new Promise((r) => { setTimeout(() => r(b), 50); }), login: never });
  await assert.rejects(slowService.login(body(), AbortSignal.timeout(10)), code('cancelled'));
  assert.equal(b.closed, true);
  const unsafe = fakeService(t, { checkFiles: () => { throw new Error('/opt/google'); } });
  await assert.rejects(unsafe.service.login(body()), code('chrome_unsafe'));
  assert.equal(unsafe.launched.length, 0);
});

test('service: attach gets the browser; it closes on request, in time, and when attach fails', async (t) => {
  const got = [];
  const { service, launched } = fakeService(t, { attach: (s) => { got.push(s); }, sessionMs: 100 });
  const r = await service.login(body());
  assert.deepEqual([r.browser, r.session, got[0].entry, got[0].targetId, service.browsers], ['open', got[0].id, 'Sample', 'T', 1]);
  await got[0].close();
  await service.login(body());
  await got[1].closed;
  assert.deepEqual([launched.map((b) => b.closed), service.browsers], [[true, true], 0]);
  const bad = fakeService(t, { attach: () => { throw new Error('x'); } });
  await assert.rejects(bad.service.login(body()));
  assert.deepEqual([bad.launched[0].closed, bad.service.browsers], [true, 0]);
});

test('service: open sessions have their own limit; the one that is idle longest goes first', async (t) => {
  const got = [];
  let fail = false;
  const { service, launched } = fakeService(t, {
    attach: (s) => { got.push(s); }, maxLogins: 1, maxSessions: 2,
    login: async () => { if (fail) throw new LoginError('login_rejected'); return { steps: [], confirmed: false, targetId: 'T' }; },
  });
  const pause = () => new Promise((r) => { setTimeout(r, 5); });
  const open = () => launched.map((b) => !b.closed);
  await service.login(body());
  await pause();
  await service.login(body());
  const done = got[0].use(); // the first one works, so the second is the idle one
  fail = true;
  await assert.rejects(service.login(body()), code('login_rejected'));
  assert.deepEqual(open(), [true, true, false], 'a login that fails closes no session');
  fail = false;
  await service.login(body());
  assert.deepEqual(open(), [true, false, false, true]);
  await pause();
  done();
  done();
  const other = got[2].use();
  got[0].use();
  await assert.rejects(service.login(body()), code('busy'), 'both work');
  assert.equal(launched.length, 4, 'no browser starts for it');
  other();
  await service.login(body());
  assert.deepEqual([open(), service.browsers], [[true, false, false, false, true], 2]);
  await service.stop();
  assert.equal(service.browsers, 0);
});

test('an old profile that cannot be removed stops new logins, and only until it is gone', async (t) => {
  if (process.getuid() === 0) { t.skip('root can remove everything'); return; }
  const { service, workDir, launched } = fakeService(t);
  const stuck = join(workDir, 'login-old/stuck');
  mkdirSync(stuck, { recursive: true });
  writeFileSync(join(stuck, 'f'), '');
  chmodSync(stuck, 0o500);
  await assert.rejects(service.login(body()), code('profile_left'));
  assert.equal(launched.length, 0);
  chmodSync(stuck, 0o700);
  assert.equal((await service.login(body())).ok, true);
  assert.deepEqual(readdirSync(workDir), []);
});

test('profiles of a crashed run are removed at the start; the folder must be private', (t) => {
  const dir = makeTempDir(t);
  mkdirSync(join(dir, 'login-old/profile'), { recursive: true });
  sweepProfiles(dir);
  assert.deepEqual(readdirSync(dir), []);
  chmodSync(dir, 0o755);
  assert.throws(() => sweepProfiles(dir), /too open/);
});

async function overSocket(t, options) {
  const path = join(makeTempDir(t, 'a-', '/tmp'), 's');
  const logs = [];
  const server = createLoginServer({ log: (l) => logs.push(l), ...options });
  await new Promise((r) => { server.listen(path, r); });
  t.after(() => server.close());
  const send = (url, data, method = 'POST') => new Promise((ok, no) => {
    const q = request({ socketPath: path, path: url, method, agent: false }, (r) => {
      let b = '';
      r.on('data', (d) => { b += d; }).on('end', () => ok([r.statusCode, JSON.parse(b)]));
    });
    q.on('error', no);
    q.end(data);
  });
  return { send, logs, path };
}

test('socket: only the broker uid; fixed codes; no value or name in the log', async (t) => {
  const { service, launched } = fakeService(t);
  const mine = await overSocket(t, { service, brokerUid: process.getuid() });
  assert.deepEqual(await mine.send('/login', JSON.stringify(body())), [200, { ok: true, confirmed: false, steps: ['password'], browser: 'closed' }]);
  assert.deepEqual(await mine.send('/check', '{}'), [200, { ok: true }]);
  assert.deepEqual(await mine.send('/login', `{"values":"${PW}`), [200, { ok: false, error: 'bad_request' }]);
  assert.deepEqual(await mine.send('/login', JSON.stringify(body({ login_url: 'http://x/' }))), [200, { ok: false, error: 'bad_url' }]);
  assert.deepEqual(await mine.send('/other', '{}'), [404, { ok: false, error: 'not_found' }]);
  assert.match(mine.logs[0], /^login ok \d+ms$/);
  assert.doesNotMatch(mine.logs.join('\n'), /FAKEPW|Sample|sample\.test|someone/);
  const before = launched.length;
  const other = await overSocket(t, { service, brokerUid: process.getuid() + 1 });
  assert.deepEqual(await other.send('/login', JSON.stringify(body())), [403, { ok: false, error: 'forbidden' }]);
  const broken = await overSocket(t, { service, brokerUid: -1, getPeerUid: async () => { throw new Error('x'); } });
  assert.notEqual(launched.length, before + 1);
  assert.deepEqual(await broken.send('/check', '{}').then((r) => r[1].error), 'forbidden');
});

test('socket: a caller that goes away ends its login', async (t) => {
  const { service, launched } = fakeService(t, { login: never });
  const s = await overSocket(t, { service, brokerUid: process.getuid() });
  const q = request({ socketPath: s.path, path: '/login', method: 'POST', agent: false });
  q.on('error', () => {});
  q.end(JSON.stringify(body()));
  while (!launched.length) await new Promise((r) => { setTimeout(r, 10); });
  q.destroy();
  while (service.browsers) await new Promise((r) => { setTimeout(r, 10); });
  assert.equal(launched[0].closed, true);
});

test('systemd hands over the sockets "login" and "session", or the service does not start', () => {
  const env = { LISTEN_PID: '7', LISTEN_FDS: '2', LISTEN_FDNAMES: 'login:session' };
  assert.deepEqual(takeSystemdSockets({ ...env, LISTEN_FDNAMES: 'session:login' }, 7), { login: 4, session: 3 });
  assert.deepEqual(takeSystemdSockets(env, 7), { login: 3, session: 4 });
  assert.deepEqual(env, {});
  for (const over of [{ LISTEN_PID: '8' }, { LISTEN_FDS: '1' }, { LISTEN_FDS: '3' }, { LISTEN_FDNAMES: 'login:agent' }, { LISTEN_FDNAMES: 'login:login' }]) {
    assert.throws(() => takeSystemdSockets({ LISTEN_PID: '7', LISTEN_FDS: '2', LISTEN_FDNAMES: 'login:session', ...over }, 7));
  }
});

test('unit files: hardening that must not get lost', (t) => {
  const read = (n) => readFileSync(join(ROOT, 'deploy/linux', n), 'utf8');
  const unit = read('angelia-login-browser.service');
  const lines = unit.split('\n');
  for (const l of [
    'User=angelia-login-browser', 'NoNewPrivileges=yes', 'CapabilityBoundingSet=', 'AmbientCapabilities=', 'RestrictNamespaces=user pid net', 'ProtectSystem=strict',
    'ProtectHome=yes', 'ProtectProc=invisible', 'PrivateTmp=yes', 'PrivateDevices=yes', 'ProtectControlGroups=yes', 'MemoryPressureWatch=off', 'LimitCORE=1',
    'MemoryMax=2G', 'MemorySwapMax=0', 'RuntimeDirectory=angelia-login-browser', 'RuntimeDirectoryMode=0700', 'KillMode=control-group', 'NotifyAccess=none',
    'IPAddressDeny=localhost link-local multicast', 'IPAddressDeny=10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7', 'BindReadOnlyPaths=-/run/systemd/resolve/resolv.conf:/etc/resolv.conf',
    'InaccessiblePaths=-/etc/angelia-secrets -/var/lib/angelia-secrets -/run/angelia-origin -/run/dbus -/run/tailscale',
  ]) assert.ok(lines.includes(l), l);
  assert.doesNotMatch(unit, /^IPAddressAllow=/m, 'an allowed address opens each of its ports');
  assert.doesNotMatch(unit, /^(SupplementaryGroups|Delegate|RuntimeDirectoryPreserve)=/m);
  const socket = read('angelia-login-browser.socket');
  for (const l of ['SocketUser=angelia-secrets', 'SocketGroup=root', 'SocketMode=0600', 'FileDescriptorName=login']) assert.ok(socket.split('\n').includes(l), l);
  const agentSocket = read('angelia-login-session.socket');
  for (const l of ['SocketUser=angelia', 'SocketGroup=root', 'SocketMode=0600', 'FileDescriptorName=session', 'Service=angelia-login-browser.service']) assert.ok(agentSocket.split('\n').includes(l), l);
  // Angelia's own unit: tmux panes can outlive a restart, and must not keep a dead memory.pressure bind.
  const daemon = read('angelia-daemon.service.example').split('\n');
  assert.ok(daemon.includes('ProtectKernelTunables=no') && daemon.includes('ProtectControlGroups=yes') && daemon.includes('MemoryPressureWatch=off'));
  assert.ok(daemon.some((l) => /^ReadWritePaths=.* \/run\/angelia-origin$/.test(l)), 'ProtectSystem=strict: else the daemon cannot make its turn-origin socket');
  if (process.platform !== 'linux' || spawnSync('systemd-analyze', ['--version']).status !== 0) return;
  // The program is not installed on a test machine, so verify a copy that names an existing one.
  const dir = makeTempDir(t);
  writeFileSync(join(dir, 'angelia-login-browser.service'), unit.replace(/^ExecStart=.*$/m, 'ExecStart=/bin/true'));
  writeFileSync(join(dir, 'angelia-login-browser.socket'), socket);
  writeFileSync(join(dir, 'angelia-login-session.socket'), agentSocket);
  const r = spawnSync('systemd-analyze', ['verify', '--man=no', '--generators=no', ...['browser.service', 'browser.socket', 'session.socket'].map((n) => join(dir, `angelia-login-${n}`))], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.doesNotMatch(r.stderr, /angelia-login.*(Unknown|Failed to parse)/);
});

test('extra step: headings that ask for one more proof, and headings of a signed-in page', () => {
  const asks = (t) => new RegExp(EXTRA_STEP, 'i').test(t);
  for (const t of [
    "Verify it's you", 'Verify it\u2019s you', "Verify that it's you", 'Verify your identity', "Confirm it's you", 'Confirm that it is really you', 'Confirm your identity', "Let's make sure it's you",
    'Enter the verification code', 'Enter your security code', 'Enter the 6-digit code', 'We sent you a verification code', 'Verification code', 'One-time passcode',
    'Check your phone', 'Enter the code we sent you', 'Two-factor authentication required', 'Enter the code sent to your phone', 'Enter your code', 'Verification required', 'Open your authenticator app', 'Approve sign-in', 'Approve the login', 'Unusual sign-in', 'Confirm you are not a robot', 'Are you a robot?', 'Verify you are human',
    '\u05d4\u05d6\u05df \u05e7\u05d5\u05d3 \u05d0\u05d9\u05de\u05d5\u05ea', '\u05d0\u05d9\u05de\u05d5\u05ea \u05d6\u05d4\u05d5\u05ea',
  ]) assert.equal(asks(t), true, t);
  for (const t of [
    'Security check', 'Security checkup', 'Two-factor authentication', 'Two-step verification', '2-step verification is on', 'Security codes', 'Verify your e-mail address', 'Verify your account',
    'Verify you received the order', 'Confirm your booking', 'Get backup codes', 'Unusual activity report', 'Welcome', 'Your account', 'Dashboard', 'Discount code', 'Enter your discount codes', 'Verify your email address', 'Turn on two-factor authentication', 'Set up 2-step verification', 'Check your inbox for our newsletter', 'How to get a verification code', 'How to enter the code', 'Unusual sign-in alerts', 'Check your email', 'Check your inbox', 'Check your email settings', 'Robots', 'Human resources',
  ]) assert.equal(asks(t), false, t);
});

test('installer: opt-in, refuses an unsafe Chrome before any change, repeatable, uninstall', (t) => {
  if (process.platform !== 'linux') { t.skip('Linux only'); return; }
  if (process.getuid() === 0) { t.skip('runs unprivileged (--prefix is refused as root)'); return; }
  const dir = makeTempDir(t);
  const shims = join(dir, 'shims');
  const log = join(dir, 'log');
  mkdirSync(shims);
  const shim = (name, sh) => writeFileSync(join(shims, name), `#!/bin/bash\n${sh}\n`, { mode: 0o755 });
  shim('id', `if [[ "$1" == -u && $# -eq 2 ]]; then [[ "$2" == angelia || -e "${dir}/user-$2" ]] && echo 1001 || exit 1; exit 0; fi; exec /usr/bin/id "$@"`);
  shim('getent', 'if [[ "$1" == group ]]; then exit 2; fi; if [[ -e "' + dir + '/user-$2" ]]; then cat "' + dir + '/user-$2"; exit 0; fi; [[ "$2" == angelia-* ]] && exit 2; exec /usr/bin/getent "$@"'); // not the accounts of a real install on this machine
  shim('ip', 'echo "1: lo    inet 203.0.113.7/32 scope global lo"; echo "2: eth0    inet6 2001:db8::7/64 scope global"');
  for (const n of ['groupadd', 'usermod', 'chown', 'setpriv']) shim(n, 'exit 0');
  shim('useradd', `echo "useradd $*" >> "${log}"; [[ -e "${dir}/half" ]] && [[ "$*" == *login-half ]] && ex=1; echo "x:x:9:9:$([[ "$*" == *'Angelia login browser'* ]] && echo Angelia login browser):/nonexistent:/x" > "${dir}/user-\${*: -1}"; exit \${ex:-0}`);
  shim('userdel', `echo "userdel $*" >> "${log}"; rm -f "${dir}/user-$1"`);
  const root = join(dir, 'root');
  const home = join(root, 'opt/google/chrome');
  mkdirSync(home, { recursive: true });
  for (let d = home; d !== dir; d = dirname(d)) chmodSync(d, 0o755);
  writeFileSync(join(home, 'chrome'), 'x');
  chmodSync(join(home, 'chrome'), 0o777);
  const run = (...args) => spawnSync('bash', [join(ROOT, 'deploy/install-broker.sh'), '--prefix', root, '--skip-systemd', '--allow-nonroot', '--node-bin', process.execPath, ...args], {
    env: { ...process.env, PATH: `${shims}:${process.env.PATH}` }, encoding: 'utf8',
  });
  const unit = join(root, 'etc/systemd/system/angelia-login-browser.service');

  const refused = run('--login-browser');
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /users other than root can write to it.*\n.*install it again/);
  assert.match(refused.stderr, /--uninstall-login-browser/);
  assert.match(refused.stderr, /nothing was changed/);
  assert.deepEqual([existsSync(log), existsSync(join(root, 'etc'))], [false, false]);

  assert.equal(run().status, 0, 'without the option there is no login browser');
  assert.equal(existsSync(unit), false);
  chmodSync(join(home, 'chrome'), 0o755);
  assert.notEqual(run('--login-browser', '--login-user', 'angelia-secrets').status, 0);
  mkdirSync(join(root, 'run/systemd/resolve'), { recursive: true });
  writeFileSync(join(root, 'run/systemd/resolve/resolv.conf'), 'nameserver 9.9.9.9\nnameserver 192.168.5.1\nnameserver 169.254.169.254\nnameserver 203.0.113.7\nnameserver 127.0.0.1\n');
  const first = run('--login-browser', '--login-user', 'login-test', '--broker-user', 'broker-test');
  assert.equal(first.status, 0, first.stderr);
  const text = readFileSync(unit, 'utf8');
  assert.match(text, /^User=login-test$/m);
  assert.match(text, /^IPAddressDeny=2001:db8::7 203\.0\.113\.7$/m, 'the addresses of the server');
  assert.deepEqual(text.match(/^IPAddressAllow=.*$/gm), ['IPAddressAllow=192.168.5.1'], 'only the private name server');
  assert.match(first.stdout, /can reach every port of the DNS server 192\.168\.5\.1/);
  assert.match(first.stderr, /WARNING: .*127\.0\.0\.1, 169\.254\.169\.254, 203\.0\.113\.7/);
  assert.match(text, /^InaccessiblePaths=.* -\/run\/tailscale$/m);
  assert.match(text, /^Environment=ANGELIA_LOGIN_BROKER_USER=broker-test$/m);
  assert.match(readFileSync(unit.replace('.service', '.socket'), 'utf8'), /^SocketUser=broker-test$/m);
  assert.match(text, /^Environment=ANGELIA_LOGIN_AGENT_USER=angelia$/m);
  const agentSocket = join(dirname(unit), 'angelia-login-session.socket');
  assert.match(readFileSync(agentSocket, 'utf8'), /^SocketUser=angelia$/m);
  assert.match(readFileSync(log, 'utf8'), /^useradd --system --home-dir \/nonexistent --no-create-home --shell \/usr\/sbin\/nologin --comment Angelia login browser --user-group login-test$/m);
  const again = run('--broker-user', 'broker-test');
  assert.equal(again.status, 0, again.stderr);
  assert.equal(readFileSync(unit, 'utf8'), text, 'a later run keeps the user and Chrome');
  chmodSync(home, 0o777);
  const code_ = join(root, 'opt/angelia-secrets/package.json');
  rmSync(code_);
  const broker = run('--broker-user', 'broker-test');
  assert.equal(broker.status, 0, 'Chrome does not hold back an update of the broker');
  assert.equal(existsSync(code_), true);
  assert.match(broker.stderr, /WARNING: Chrome is not safe/);
  assert.match(broker.stdout, /Login browser: STOPPED/);
  assert.notEqual(run('--login-browser', '--broker-user', 'broker-test').status, 0, 'asked for by name: an error');

  assert.equal(run('--uninstall-login-browser', '--dry-run').status, 0);
  assert.equal(existsSync(unit), true);
  assert.equal(run('--uninstall-login-browser', '--node-bin', '/no/such/node').status, 0, 'needs no node');
  assert.equal(existsSync(unit), false);
  assert.equal(existsSync(agentSocket), false);
  assert.equal(existsSync(unit.replace('login-browser', 'secrets')), true, 'the broker stays');
  assert.match(readFileSync(log, 'utf8'), /^userdel login-test$/m);
  assert.equal(run('--uninstall-login-browser').status, 0, 'a second time is fine');
  assert.equal(readFileSync(log, 'utf8').match(/userdel/g).length, 1);

  // An install that stopped right after it made the account; and an account that is not ours.
  chmodSync(home, 0o755);
  writeFileSync(join(dir, 'half'), '');
  assert.notEqual(run('--login-browser', '--login-user', 'login-half').status, 0);
  assert.equal(existsSync(unit), false);
  assert.equal(run('--uninstall-login-browser', '--login-user', 'login-half').status, 0);
  assert.match(readFileSync(log, 'utf8'), /^userdel login-half$/m);
  writeFileSync(join(dir, 'user-somebody'), 'somebody:x:9:9:Some Body:/home/somebody:/x\n');
  assert.match(run('--uninstall-login-browser', '--login-user', 'somebody').stdout, /was not made by this installer/);
  writeFileSync(join(dir, 'user-somebody'), 'somebody:x:9:9:Some Body:/home/somebody:/x\n');
  assert.equal(run('--login-browser', '--login-user', 'somebody').status, 0);
  const kept = run('--uninstall-login-browser');
  assert.equal(kept.status, 0, kept.stderr);
  assert.equal(existsSync(unit), false);
  assert.match(kept.stdout, /The account somebody was not made by this installer, so it stays/);
  assert.equal(readFileSync(log, 'utf8').match(/userdel/g).length, 2);
});

test('the program refuses to run without its unit', (t) => {
  if (process.platform !== 'linux') { t.skip('Linux only'); return; }
  assert.throws(() => execFileSync(process.execPath, [join(ROOT, 'bin/angelia-login-browser.mjs')], { stdio: 'pipe', env: {} }), /from systemd|as root/);
});
