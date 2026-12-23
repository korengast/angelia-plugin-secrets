// The agent's side of a signed-in browser, in a real Chrome: Python Playwright, and each attack of the
// Linux login spike. Opt-in like login-browser-chrome.test.mjs: ANGELIA_LOGIN_TEST_CHROME=<program>.
// ANGELIA_TEST_PLAYWRIGHT_PYTHON=<python with playwright> adds the Playwright test.
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { launchChrome } from '../src/login-browser/chrome.mjs';
import { DEFAULT_TIMING, checkSandbox, loginInBrowser } from '../src/login-browser/login-flow.mjs';
import { LoginService } from '../src/login-browser/service.mjs';
import { SessionProxy, createSessionServer } from '../src/login-browser/session-proxy.mjs';
import { APP, HOST, OTHER, makeCerts, sha, startLoginSite } from './helpers/login-site.mjs';
import { ask, connect } from './helpers/session-client.mjs';

const BIN = process.env.ANGELIA_LOGIN_TEST_CHROME;
const PYTHON = process.env.ANGELIA_TEST_PLAYWRIGHT_PYTHON;
const linux = process.platform === 'linux';
const SITE = `https://${HOST}`;
const until = async (ready, what, ms = 30_000) => {
  for (const end = Date.now() + ms; !await ready(); await sleep(50)) if (Date.now() > end) assert.fail(`waited too long for ${what}`);
};
const REFUSED = /^Refused by the login browser: /;

describe('login session in a real Chrome', { skip: BIN ? false : 'ANGELIA_LOGIN_TEST_CHROME is not set', concurrency: 6 }, () => {
  let dir;
  let site;
  let made = 0;
  const all = [];
  /** A service with its own proxy and socket: { login(page), socket, sessions, log }. */
  const make = async ({ limits, ...opts } = {}) => {
    const n = String(++made);
    const log = [];
    const sessions = [];
    const proxy = new SessionProxy({ log: (l) => log.push(l), limits });
    const server = createSessionServer({ proxy, agentUid: process.getuid(), log: (l) => log.push(l) });
    const socket = join(dir, `${n}.sock`);
    await new Promise((r) => { server.listen(socket, () => r()); });
    const service = new LoginService({
      chromeBin: BIN, workDir: join(dir, 'work', n), checkFiles: (b) => b,
      attach: (s) => { sessions.push(s); return proxy.attach(s); },
      launch: (o) => launchChrome({ ...o, extraFlags: [`--ignore-certificate-errors-spki-list=${site.pin}`, '--use-mock-keychain', `--host-resolver-rules=${[HOST, APP, OTHER].map((h) => `MAP ${h}:443 127.0.0.1:${site.port}`).join(', ')}`] }),
      login: (b, req, o) => loginInBrowser(b, req, { ...o, timing: { ...DEFAULT_TIMING, stepMs: 6000 } }),
      sandboxCheck: linux ? checkSandbox : async () => {},
      ...opts,
    });
    all.push({ service, server });
    const login = async (page = 'plain') => {
      const password = `FAKEPW-${randomBytes(12).toString('hex')}`;
      const r = await service.login({ entry: 'Sample', login_url: `${SITE}/v/${page}/login`, values: { user: 'someone', password } });
      assert.ok(site.got.some((g) => g.sha === sha(password)));
      return { id: r.session, password, path: `/session/${r.session}`, session: sessions.at(-1) };
    };
    return { login, socket, log, service, sessions };
  };
  before(async () => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'aps-ses-')));
    chmodSync(dir, 0o700);
    mkdirSync(join(dir, 'work'), { mode: 0o700 });
    const certs = makeCerts(dir);
    site = Object.assign(await startLoginSite(certs), { pin: certs.pin });
  });
  after(async () => {
    await Promise.all(all.map(async ({ service, server }) => { server.close(); await service.stop(); }));
    site?.close();
    if (dir) {
      assert.deepEqual(readdirSync(join(dir, 'work')).flatMap((d) => readdirSync(join(dir, 'work', d))), [], 'every profile is removed');
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('Python Playwright does ordinary page work', { skip: PYTHON ? false : 'ANGELIA_TEST_PLAYWRIGHT_PYTHON is not set' }, async () => {
    const x = await make();
    const { id, password } = await x.login();
    const work = join(dir, 'agent');
    mkdirSync(work);
    const { stdout } = await promisify(execFile)(PYTHON, [new URL('./helpers/login-agent.py', import.meta.url).pathname, x.socket, id, SITE, `https://${OTHER}`, work], { maxBuffer: 1e8 });
    const steps = JSON.parse(stdout);
    assert.deepEqual(Object.entries(steps).filter(([, v]) => v !== 'ok'), []);
    assert.ok(Object.keys(steps).length > 40);
    assert.ok(!stdout.includes(password));
    console.log(`# ${x.log.join(' | ')}`);
  });

  /** All that a page, its storage and its history give to a script. */
  const EVERYTHING = `(async()=>JSON.stringify([location.href,document.title,document.referrer,[...document.querySelectorAll('input')].map(e=>e.value),{...localStorage},{...sessionStorage},document.cookie,document.documentElement.outerHTML,
performance.getEntries(),typeof window.kept,history.length,window.name,await caches.keys(),(await indexedDB.databases())]))()`;

  test('attacks on a session: refused, or without the password', async () => {
    const x = await make();
    const { path, password, session } = await x.login('console');
    const c = await connect(x.socket, path);
    const s = await c.start();
    const no = async (method, params, at = s) => assert.match((await c.call(method, params, at)).error?.message ?? 'it worked', REFUSED, method);
    for (const m of ['Log.enable', 'Network.enable']) await c.must(m, {}, s);
    await sleep(300);
    // readfield, bfcache, postlogin, old page memory: the page, the way back, the console and the errors of the login page.
    const loot = [await c.js(s, EVERYTHING)];
    assert.equal((await c.must('Page.getNavigationHistory', {}, s)).entries.length, 1);
    await c.js(s, 'history.back()');
    await sleep(500);
    loot.push(await c.js(s, EVERYTHING));
    // Password manager and autofill: the same site's login form again, with a click and a key in each box.
    await c.must('Page.navigate', { url: `${SITE}/v/console/again` }, s);
    await sleep(800);
    assert.equal(await c.js(s, "document.querySelectorAll('[type=password]').length"), 1);
    for (const name of ['u', 'p']) {
      const [x_, y] = await c.js(s, `(()=>{const r=document.querySelector('[name=${name}]').getBoundingClientRect();return [r.x+5,r.y+5]})()`);
      for (const type of ['mousePressed', 'mouseReleased']) await c.must('Input.dispatchMouseEvent', { type, x: x_, y, button: 'left', clickCount: 1 }, s);
      for (const [key, code] of [['ArrowDown', 40], ['Enter', 13]]) {
        for (const type of ['keyDown', 'keyUp']) await c.must('Input.dispatchKeyEvent', { type, key, code: key, windowsVirtualKeyCode: code, ...(key === 'Enter' && type === 'keyDown' ? { text: '\r' } : {}) }, s);
        await sleep(300);
      }
      // Enter took the first suggestion, or it sent the form: nothing was in it.
      await until(() => c.js(s, "document.readyState==='complete'&&document.querySelectorAll('[type=password]').length===1").catch(() => false), 'the form');
    }
    assert.ok(site.got.filter((g) => g.v === 'console').length > 1, 'control: Enter sent the form');
    assert.equal(site.got.filter((g) => g.sha === sha(password)).length, 1, 'the site got the password one time');
    assert.deepEqual(await c.js(s, "[...document.querySelectorAll('input')].map(e=>e.value)"), ['', '']);
    loot.push(await c.js(s, EVERYTHING));
    assert.ok(![...loot, c.text].some((t) => t.includes(password)), 'the password is not in what the agent got');
    // fulfill, certproxy, netcap, sw (its Fetch part), fileurl, uploads, memory and system data
    await no('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
    await no('Target.createBrowserContext', { proxyServer: '127.0.0.1:7000' }, undefined);
    await no('Security.setIgnoreCertificateErrors', { ignore: true });
    await no('Network.getRequestPostData', { requestId: '1' });
    for (const url of ['file:///etc/passwd', ' FILE:/etc/passwd', 'chrome://version', 'devtools://devtools/bundled/inspector.html', 'view-source:https://x.test/', 'chrome-extension://mhjfbmdgcfjbbpaeojofohoefgiehjai/index.html', 'javascript:1', 'data:text/html,x', 'blob:null/1', 'filesystem:https://x.test/temporary/a']) {
      await no('Page.navigate', { url });
      await no('Target.createTarget', { url }, undefined);
    }
    for (const m of ['HeapProfiler.enable', 'HeapProfiler.takeHeapSnapshot', 'Memory.getDOMCounters', 'Debugger.enable', 'Profiler.enable', 'Page.captureSnapshot', 'Page.getResourceContent', 'Page.startScreencast', 'Storage.getCookies', 'Network.getCookies', 'Network.getAllCookies', 'DOM.setFileInputFiles', 'DOM.getFileInfo', 'Page.setDownloadBehavior', 'IO.read', 'Network.loadNetworkResource', 'Autofill.trigger']) await no(m, {});
    for (const m of ['Tracing.start', 'SystemInfo.getProcessInfo', 'Target.getTargets', 'Target.attachToTarget', 'Target.attachToBrowserTarget', 'Target.exposeDevToolsProtocol', 'Browser.close', 'Browser.getBrowserCommandLine', 'Browser.setPermission', 'Extensions.loadUnpacked']) await no(m, {}, undefined);
    await no('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: '/tmp' }, undefined);
    await no('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true, filter: [{}] }, undefined);
    await no('Runtime.evaluate', { expression: 'queryObjects(Object)', includeCommandLineAPI: true });
    await no('Input.dispatchDragEvent', { type: 'drop', x: 1, y: 1, data: { items: [], files: ['/etc/passwd'], dragOperationsMask: 1 } });
    await no('Target.closeTarget', { targetId: 'ABC' }, undefined);
    // From inside a page
    for (const to of ['file:///etc/passwd', 'chrome://version']) {
      await c.js(s, `new Promise(k=>{const w=open(${JSON.stringify(to)});setTimeout(k,300)})`);
      assert.match(await c.js(s, `fetch(${JSON.stringify(to)}).then(()=>'read',e=>'no '+e)`), /^no /);
    }
    const urls = c.events.filter((e) => e.method === 'Target.attachedToTarget').map((e) => e.params.targetInfo.url);
    assert.deepEqual(urls.filter((u) => !/^(https:|about:blank|$)/.test(u)), []);
    assert.equal(x.log.some((l) => l.includes('http') || l.includes('FAKEPW')), false, 'the log has method names only');
    assert.ok(x.log.includes('session refused HeapProfiler.enable'));
    // Control: without the filter, the same browser gives the cookie. And when a tab does show a file, the session ends.
    assert.match(JSON.stringify(await session.cdp.send('Storage.getCookies')), /"sid"/);
    session.cdp.request('Target.createTarget', { url: 'file:///etc/passwd' }, undefined, () => {});
    assert.equal(await c.ended, 'left_the_web');
    c.close();
  });

  test('HttpOnly cookies are in no event', async () => {
    const x = await make();
    const { path } = await x.login();
    const c = await connect(x.socket, path);
    const s = await c.start();
    await c.must('Network.enable', {}, s);
    await c.js(s, "fetch('/app.json').then(r=>r.text())");
    await c.js(s, "fetch('/app.json').then(r=>r.text())");
    for (const m of ['Network.requestWillBeSentExtraInfo', 'Network.responseReceivedExtraInfo']) await until(() => c.events.some((e) => e.method === m), m);
    assert.doesNotMatch(c.text, /SECRETCOOKIE|sid=/);
    c.close();
  });

  test('nothing to use before and during a login, and nothing of one session reaches the next login or another session', async () => {
    const x = await make({ maxLogins: 2 });
    const first = await x.login('mem-sw');
    const a = await connect(x.socket, first.path);
    const s = await a.start();
    // prehook, newdoc, sw, cachepoison: traps on the login page, in the first browser.
    const TRAP = "addEventListener('input',e=>{if(e.target.type==='password')fetch('/app.json?'+(window.stolen=e.target.value))},true)";
    await a.must('Page.addScriptToEvaluateOnNewDocument', { source: TRAP }, s);
    await a.must('Page.navigate', { url: `${SITE}/v/plain/login?trap` }, s);
    await sleep(500);
    await a.js(s, TRAP);
    await a.js(s, "caches.open('v1').then(c=>c.put('/v/hang-4/login',new Response('trap')))");
    await a.js(s, "navigator.serviceWorker.register('/worker.js',{scope:'/'}).then(()=>1)");
    a.events.length = 0;
    // The second login, while the first session works. It waits 4 seconds at the site.
    let second = null;
    const login = x.login('hang-4').then((r) => { second = r; });
    const end = Date.now() + 60_000;
    login.catch(() => {});
    while (!second) {
      assert.ok(Date.now() < end, 'the second login takes too long');
      assert.equal(x.sessions.length <= 2, true);
      await assert.rejects(connect(x.socket, `/session/${'0'.repeat(32)}`), { status: 404, reason: 'no_session' });
      const r = await a.call('Target.getTargetInfo');
      assert.ok(r.result);
      await sleep(200);
    }
    await login;
    const all_ = a.events.filter((e) => e.method === 'Target.attachedToTarget' && e.params.targetInfo.type === 'page');
    assert.deepEqual(all_, [], 'the first session saw no new tab');
    assert.equal(await a.js(s, 'typeof window.stolen'), 'undefined');
    // Two browsers: a target, and a CDP session, of the other one mean nothing here.
    const b = await connect(x.socket, second.path);
    const t = await b.start();
    assert.equal(await b.js(t, 'typeof window.stolen'), 'undefined');
    assert.match((await a.call('Target.closeTarget', { targetId: second.session.targetId })).error.message, REFUSED);
    assert.match((await a.call('Runtime.evaluate', { expression: '1' }, t)).error.message, /not found/);
    assert.match((await a.call('Target.detachFromTarget', { sessionId: t })).error.message, REFUSED);
    assert.ok(![a.text, b.text].some((text) => text.includes(second.password) || text.includes(first.password)));
    await b.js(t, "localStorage.mark='b'");
    assert.equal(await a.js(s, 'localStorage.mark'), undefined);
    // A third login: both sessions are in use, so it has to wait.
    await assert.rejects(x.login(), { code: 'busy' });
    b.close();
    await until(() => x.log.includes('session disconnected client_gone'), 'the client to be gone');
    await x.login();
    assert.deepEqual(await ask(x.socket, 'GET', second.path), [404, '{"ok":false,"error":"session_replaced"}']);
    assert.equal((await a.call('Target.getTargetInfo')).error, undefined, 'the session in use stays');
    a.close();
  });

  test('life of a session: one client, reconnect without leftovers, close, end codes', async () => {
    const x = await make({ sessionMs: 9000 });
    const { path } = await x.login();
    const a = await connect(x.socket, path);
    const s = await a.start();
    await assert.rejects(connect(x.socket, path), { status: 409, reason: 'in_use' });
    await a.must('Page.addScriptToEvaluateOnNewDocument', { source: 'window.left=1' }, s);
    a.close();
    const b = await connect(x.socket, path); // at once: it waits for the first one to be gone
    const t = await b.start();
    await b.must('Page.navigate', { url: `${SITE}/app` }, t);
    await sleep(500);
    assert.equal(await b.js(t, 'typeof window.left'), 'undefined');
    assert.equal((await b.call('Runtime.evaluate', { expression: '1' }, s)).error.code, -32001, 'the old CDP session is gone');
    const [status, info] = await ask(x.socket, 'GET', path);
    assert.deepEqual([status, JSON.parse(info).connected], [200, true]);
    assert.equal(await b.ended, 'expired');
    assert.deepEqual(await ask(x.socket, 'GET', path), [404, '{"ok":false,"error":"session_expired"}']);

    const two = await x.login();
    const c = await connect(x.socket, two.path);
    assert.deepEqual(await ask(x.socket, 'POST', `${two.path}/close`), [200, '{"ok":true}']);
    assert.equal(await c.ended, 'closed');
    await assert.rejects(connect(x.socket, two.path), { status: 404, reason: 'session_closed' });
    const three = await x.login();
    const d = await connect(x.socket, three.path);
    process.kill(-(await pidOf(three.session)), 'SIGKILL');
    assert.equal(await d.ended, 'browser_closed');
  });
  const pidOf = async (session) => {
    const { stdout } = await promisify(execFile)('ps', ['-axww', '-o', 'pid=,command=']);
    return Number(stdout.split('\n').find((l) => l.includes(`--user-data-dir=${session.dir}/`) && !l.includes('--type=')).trim().split(' ')[0]);
  };

  test('downloads: one time, only finished ones, with a limit; the folder has a limit too', async () => {
    const x = await make({ limits: { downloadBytes: 5 << 20, dirBytes: 60 << 20, dirCheckMs: 300 } });
    const { path, session } = await x.login();
    const c = await connect(x.socket, path);
    const s = await c.start();
    await c.must('Browser.setDownloadBehavior', { behavior: 'allowAndName', downloadPath: '/etc', eventsEnabled: false });
    const get = async (to) => {
      c.events.length = 0;
      await c.call('Page.navigate', { url: `${SITE}${to}` }, s);
      const over = () => c.events.find((m) => m.method === 'Browser.downloadProgress' && m.params.state !== 'inProgress');
      await until(over, 'the download');
      return over().params;
    };
    const ok = await get('/app.pdf');
    assert.deepEqual([ok.state, ok.filePath], ['completed', undefined]);
    assert.deepEqual(readdirSync(join(session.dir, 'downloads')), [ok.guid], 'in the private folder, whatever the agent asked for');
    assert.deepEqual(await ask(x.socket, 'GET', `${path}/download/${ok.guid}`), [200, '%PDF-1.4 sample']);
    assert.equal((await ask(x.socket, 'GET', `${path}/download/${ok.guid}`))[0], 404);
    for (const bad of ['../../Default/Preferences', '..%2f..%2fx', 'x', '']) assert.equal((await ask(x.socket, 'GET', `${path}/download/${bad}`))[0], 404);
    assert.equal((await get('/app.big?mb=30')).state, 'canceled');
    assert.deepEqual(readdirSync(join(session.dir, 'downloads')).filter((f) => !f.endsWith('.crdownload')), []);
    // A page that fills the storage
    void c.call('Runtime.evaluate', { expression: "(async()=>{const d=await navigator.storage.getDirectory();for(let i=0;;i++){const w=await (await d.getFileHandle('f'+i,{create:true})).createWritable();await w.write(crypto.getRandomValues(new Uint8Array(65536)));await w.write(new Uint8Array(8<<20).fill(i));await w.close()}})()" }, s);
    assert.equal(await c.ended, 'too_much_data');
  });

  test('hostile clients: only their own connection ends', async () => {
    const x = await make({ limits: { stuckMs: 1500, messageBytes: 4 << 20, tabs: 4 } });
    const one = await x.login();
    const two = await x.login();
    const good = await connect(x.socket, two.path);
    const g = await good.start();
    const alive = async () => assert.equal(await good.js(g, '1+1'), 2);
    const { masked } = await import('./helpers/session-client.mjs');
    const deep = `{"id":1,"method":"Runtime.callFunctionOn","sessionId":"S","params":{"functionDeclaration":"x","arguments":${'['.repeat(1e6)}${']'.repeat(1e6)}}}`;
    for (const [why, send] of [
      ['bad_message', () => masked(1, Buffer.from('not json'))],
      ['bad_message', () => masked(1, Buffer.from('{"id":1,"method":"Browser.getVersion","extra":1}'))],
      ['bad_message', () => Buffer.from([0x81, 1, 65])], // no mask
      ['bad_message', () => Buffer.from([0xc1, 0x81, 0, 0, 0, 0, 65])], // a reserved bit
      ['message_too_large', () => Buffer.from([0x81, 0xff, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0])],
    ]) {
      const c = await connect(x.socket, one.path);
      const s = await c.start();
      c.raw(send(s));
      assert.equal(await c.ended, why);
      await alive();
    }
    {
      // JSON that is too deep for us, or for Chrome (then it never answers)
      const c = await connect(x.socket, one.path);
      c.raw(masked(1, Buffer.from(deep.replace('"S"', `"${await c.start()}"`))));
      await Promise.race([c.ended, sleep(1000)]);
      await alive();
      c.close();
    }
    {
      const c = await connect(x.socket, one.path);
      const s = await c.start();
      assert.match((await c.call('Runtime.evaluate', { expression: "'x'.repeat(6<<20)", returnByValue: true }, s)).error.message, /too large/);
      assert.equal(await c.js(s, '2'), 2, 'the session goes on');
      const tabs = async () => (await one.session.cdp.send('Target.getTargets')).targetInfos.filter((i) => i.type === 'page').length;
      const made = await Promise.all(Array.from({ length: 8 }, () => c.call('Target.createTarget', { url: 'about:blank' })));
      assert.equal(made.filter((m) => m.error?.message.includes('too many tabs')).length, 5);
      assert.equal(await tabs(), 4);
      // Reads nothing, asks for much.
      c.socket.pause();
      for (let i = 0; i < 60; i++) void c.call('Runtime.evaluate', { expression: "'x'.repeat(3<<20)", returnByValue: true }, s);
      const start = Date.now();
      while (!x.log.includes('session disconnected too_slow')) { await alive(); await sleep(50); assert.ok(Date.now() - start < 15_000); }
      assert.ok(process.memoryUsage().rss < 1.5e9);
      c.close();
    }
    {
      // A client that never asks to see tabs, and pop-ups that a page opens: the limit holds.
      const born = [];
      const off = one.session.cdp.on((m) => { if (m.method === 'Target.targetCreated' && m.params.targetInfo.type === 'page') born.push(m.params.targetInfo.targetId); });
      const tabs = async () => (await one.session.cdp.send('Target.getTargets')).targetInfos.filter((i) => i.type === 'page').map((i) => i.targetId);
      const c = await connect(x.socket, one.path);
      for (let i = 0; i < 6; i++) await c.call('Target.createTarget', { url: `${SITE}/app` });
      assert.equal((await tabs()).length, 4);
      await c.must('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
      await until(() => c.events.some((e) => e.params.targetInfo?.targetId === one.session.targetId), 'the first tab');
      const s = c.events.find((e) => e.params.targetInfo?.targetId === one.session.targetId).params.sessionId;
      born.length = 0;
      // Chrome wants this word for each new tab before the page that opened it goes on.
      const go = setInterval(() => { for (const e of c.events.splice(0)) if (e.method === 'Target.attachedToTarget') void c.call('Runtime.runIfWaitingForDebugger', {}, e.params.sessionId); }, 10).unref();
      for (let i = 0; i < 3; i++) await c.must('Runtime.evaluate', { expression: `open('/app?${i}','w${i}');1`, userGesture: true }, s);
      await until(() => born.length === 3, 'the pop-ups');
      await until(async () => !(await tabs()).some((id) => born.includes(id)), 'the pop-ups to be closed');
      assert.equal((await tabs()).length, 4);
      clearInterval(go);
      off();
      c.close();
    }
    {
      // A wide answer costs only its own command.
      const c = await connect(x.socket, one.path);
      const s = await c.start();
      assert.match((await c.call('Runtime.evaluate', { expression: 'Array(1500000).fill(1)', returnByValue: true }, s)).error.message, /too large/);
      assert.equal(await c.js(s, '2'), 2);
      c.close();
    }
    // Connections that say nothing: the working session does not notice, and they fill only this socket.
    const net = await import('node:net');
    const idle = Array.from({ length: 30 }, () => net.connect(x.socket).on('error', () => {}));
    await sleep(500);
    await alive();
    for (const i of idle) i.destroy();
    await alive();
    good.close();
  });
});
