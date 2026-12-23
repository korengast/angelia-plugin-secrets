// The login flow in a real browser against the sample site. Opt-in: ANGELIA_LOGIN_TEST_CHROME=<program>
// (CI: Google Chrome on ubuntu. A Mac: Playwright's Chrome for Testing, never the system Chrome).
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { launchChrome } from '../src/login-browser/chrome.mjs';
import { DEFAULT_TIMING, checkSandbox, loginInBrowser } from '../src/login-browser/login-flow.mjs';
import { LoginService } from '../src/login-browser/service.mjs';
import { APP, HOST, EXTRA_KINDS, KEEP_KINDS, OTHER, codesFrom, makeCerts, sha, startLoginSite } from './helpers/login-site.mjs';

const BIN = process.env.ANGELIA_LOGIN_TEST_CHROME;
const linux = process.platform === 'linux';
const timing = { ...DEFAULT_TIMING, stepMs: 6000 };

describe('login browser in a real Chrome', { skip: BIN ? false : 'ANGELIA_LOGIN_TEST_CHROME is not set', concurrency: 6 }, () => {
  let dir;
  let site;
  let work;
  let service;
  let made = 0;
  const services = [];
  const start = (flags) => (o) => launchChrome({
    ...o,
    extraFlags: [`--ignore-certificate-errors-spki-list=${site.pin}`, '--use-mock-keychain', ...flags,
      `--host-resolver-rules=${[HOST, APP, OTHER].map((h) => `MAP ${h}:443 127.0.0.1:${site.port}`).join(', ')}`],
  });
  const make = (opts = {}) => services[services.push(new LoginService({
    chromeBin: BIN,
    workDir: join(work, String(++made)), // its own: a new service removes what it finds there
    maxLogins: 20,
    checkFiles: (b) => b, // the test machine's Chrome need not belong to root; chrome-files has its own tests
    launch: start(['--disable-popup-blocking']),
    login: (b, req, o) => loginInBrowser(b, req, { ...o, timing }),
    sandboxCheck: linux ? checkSandbox : async () => {},
    ...opts,
  })) - 1];
  before(async () => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'aps-login-')));
    chmodSync(dir, 0o700);
    work = join(dir, 'work');
    mkdirSync(work, { mode: 0o700 });
    const certs = makeCerts(dir);
    site = Object.assign(await startLoginSite(certs), { pin: certs.pin });
    service = make();
  });
  after(async () => {
    await Promise.all(services.map((x) => x.stop()));
    site?.close();
    if (dir) {
      assert.deepEqual(readdirSync(work).flatMap((d) => readdirSync(join(work, d))), [], 'every profile is removed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const run = async (page, { query = '', password = `FAKEPW-${randomBytes(8).toString('hex')}~é "&<`, user = 'someone', codes, selectors, svc = service, signal } = {}) => {
    const body = { entry: 'Sample', login_url: `https://${HOST}/v/${page}/login${query}`, values: { password, ...(user ? { user } : {}), ...(codes ? { codes } : {}) }, ...(selectors ? { selectors } : {}) };
    let r;
    try { r = await svc.login(body, signal); } catch (err) { r = { ok: false, error: err.code ?? String(err) }; }
    assert.ok(!JSON.stringify(r).includes('FAKEPW'), 'no value in the result');
    return { ...r, arrived: site.got.some((g) => g.sha === sha(password)) };
  };
  const good = (r, steps = ['user', 'password']) => assert.deepEqual(r, { ok: true, confirmed: false, steps, browser: 'closed', arrived: true });
  const fails = (page, error, arrived, opts) => test(`${page}: ${error}`, async () => assert.deepEqual(await run(page, opts), { ok: false, error, arrived }));

  test('one step', async () => good(await run('plain')));
  test('one step, the success box confirms it', async () => {
    const r = await run('plain', { selectors: { success: '#in' } });
    assert.deepEqual([r.ok, r.confirmed], [true, true]);
  });
  test('selectors name the boxes and the button', async () => good(await run('plain', { selectors: { user: '[name=u]', password: '[name=p]', submit: 'form button' } })));
  test('two steps and a one-time code', async () => good(await run('two', { codes: codesFrom() }), ['user', 'password', 'code']));
  test('a code in six boxes', async () => good(await run('row', { codes: codesFrom() }), ['user', 'password', 'code']));
  test('a page that never reloads', async () => good(await run('spa')));
  test('a dialog does not stop the login', async () => good(await run('dialog')));
  test('a pop-up is closed', async () => good(await run('popup')));
  test('normal tokens in localStorage, IndexedDB and Cache Storage pass', async () => good(await run('token')));
  test('the login ends on another site', async () => good(await run('pass-ok')));
  test('a site that answers after 9 seconds', async () => good(await run('hang-9')));
  test('a cross-site frame without the password', async () => good(await run('widget-ok')));

  for (const n of ['user', 'login', 'id']) test(`a user box known only by its ${n === 'id' ? 'id' : `name "${n}"`}`, async () => good(await run(`named-${n}`)));
  test('a search box that shows before the login form gets nothing', async () => good(await run('search')));
  test('a newsletter box on the signed-in page is not a login box', async () => good(await run('news')));
  test('only the random value of a "state" parameter may change', async () => good(await run('state', { query: '?again=1&state=9f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f' })));

  // The password in script memory (review M1). Each case first shows that the site does keep it.
  for (const where of ['page', 'sw', 'shared', 'popup']) {
    test(`the password in the memory of a ${where} is gone when the browser is handed over`, async () => {
      let s;
      const svc = make({ attach: (x) => { s = x; } });
      const r = await run(`mem-${where}`, { svc });
      assert.deepEqual([r.ok, r.browser], [true, 'open'], JSON.stringify(r));
      const { targetInfos } = await s.cdp.send('Target.getTargets');
      assert.deepEqual(targetInfos.filter((t) => t.type === 'page').map((t) => t.targetId), [s.targetId]);
      const { sessionId } = await s.cdp.send('Target.attachToTarget', { targetId: s.targetId, flatten: true });
      const js = async (expression) => (await s.cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
      assert.equal(await js('typeof window.kept + history.length'), 'undefined1');
      const askWorker = {
        sw: "(async()=>{const r=await navigator.serviceWorker.ready;const c=new MessageChannel();const p=new Promise(k=>{c.port1.onmessage=e=>k('got:'+e.data)});r.active.postMessage({},[c.port2]);return p})()",
        shared: "new Promise(k=>{const w=new SharedWorker('/worker.js');w.port.onmessage=e=>k('got:'+e.data);w.port.postMessage({})})",
      }[where];
      if (askWorker) {
        assert.equal(await js(askWorker), 'got:');
        assert.equal(await js(askWorker.replace('postMessage({}', "postMessage({keep:'x'}").replace(/^/, 'Promise.race([').replace(/$/, ",new Promise(k=>setTimeout(k,500))])")), undefined);
        assert.equal(await js(askWorker), 'got:x', 'control: the worker does remember');
      }
      await js('history.back()');
      assert.equal(await js('new Promise(k=>setTimeout(()=>k(typeof window.kept),500))'), 'undefined');
      await s.close();
    });
  }
  test('a pop-up that loads the old address again in the login tab gets nothing into the new page', async () => {
    let s;
    const r = await run('opener', { svc: make({ attach: (x) => { s = x; }, launch: start([]) }) });
    assert.deepEqual([r.ok, r.browser], [true, 'open'], JSON.stringify(r));
    const { sessionId } = await s.cdp.send('Target.attachToTarget', { targetId: s.targetId, flatten: true });
    const { result } = await s.cdp.send('Runtime.evaluate', { expression: 'typeof window.kept + location.hash' }, sessionId);
    assert.equal(result.value, 'undefined#x');
    await s.close();
  });
  fails('mem-nocookie', 'session_lost', true); // the session was only in memory
  fails('once', 'session_lost', true); // the last address does not work a second time
  fails('drop', 'page_load_failed', true);
  fails('dead', 'page_load_failed', true);
  fails('query', 'wrong_page', false);
  fails('lonely', 'login_form_not_found', false);
  fails('moved', 'wrong_path', false);
  fails('othersite', 'wrong_host', false);
  fails('down', 'site_error', false);
  fails('empty', 'login_form_not_found', false);
  fails('framed', 'login_form_not_found', false);
  fails('swap', 'password_target_not_password', false);
  fails('leave', 'wrong_path', false);
  fails('plaintext', 'password_target_not_password', false, { selectors: { user: '[name=u]', password: '#p' } });
  fails('plain', 'bad_selector', false, { selectors: { user: '!!' } });
  fails('plain', 'user_needed', false, { user: null, password: 'FAKEPW-no-user' });
  fails('two', 'code_needed', true);
  fails('two', 'code_rejected', true, { codes: codesFrom(Date.now(), 10).map((c) => ({ ...c, code: '000000' })) });
  for (const page of ['wrong', 'denied', 'spa']) fails(page, 'login_rejected', true, { password: `not-right-${page}` });
  fails('plain', 'not_confirmed', true, { selectors: { success: '#never' } });
  for (const kind of EXTRA_KINDS) fails(`extra-${kind}`, 'extra_step', true);
  test('an extra step in the title of a page that the success selector knows is no problem', async () => {
    const r = await run('extra-verify', { selectors: { success: 'h1' } });
    assert.deepEqual([r.ok, r.confirmed], [true, true]);
  });
  test('an invisible CAPTCHA on the signed-in page is no extra step', async () => good(await run('invisible')));
  for (const kind of KEEP_KINDS.filter((k) => k !== 'bucket')) fails(`keep-${kind}`, 'password_exposed', true);
  fails('keep-bucket', 'check_incomplete', true);
  for (const kind of ['ss', 'ls', 'idb']) fails(`pass-${kind}`, 'password_exposed', true); // kept on a site that the login left
  fails('widget-bad', 'password_exposed', true);

  test('a certificate that does not fit: page_load_failed', async () => {
    const svc = make({ launch: (o) => launchChrome({ ...o, extraFlags: ['--use-mock-keychain', `--host-resolver-rules=MAP ${HOST}:443 127.0.0.1:${site.port}`] }) });
    assert.equal((await run('plain', { svc })).error, 'page_load_failed');
  });
  test('time limit, and a caller that goes away', async () => {
    const [late, gone] = await Promise.all([
      run('hang', { svc: make({ loginMs: 5000 }) }),
      run('hang', { signal: AbortSignal.timeout(5000) }),
    ]);
    assert.deepEqual([late.error, gone.error], ['timeout', 'cancelled']);
  });
  test('attach gets the signed-in tab with a clean history, and close() ends the browser', async () => {
    let s;
    const svc = make({ attach: (x) => { s = x; } });
    const r = await run('plain', { svc });
    assert.deepEqual([r.ok, r.browser, r.session], [true, 'open', s.id]);
    assert.equal(svc.browsers, 1);
    const { targetInfos } = await s.cdp.send('Target.getTargets');
    const pages = targetInfos.filter((t) => t.type === 'page');
    assert.deepEqual(pages.map((t) => [t.targetId, t.attached, new URL(t.url).pathname]), [[s.targetId, false, '/v/plain/home']]);
    const { sessionId } = await s.cdp.send('Target.attachToTarget', { targetId: s.targetId, flatten: true });
    assert.equal((await s.cdp.send('Page.getNavigationHistory', {}, sessionId)).entries.length, 1);
    await s.close();
    await s.closed;
    assert.equal(svc.browsers, 0);
    await assert.rejects(s.cdp.send('Target.getTargets'), { code: 'browser_closed' });
  });
});
