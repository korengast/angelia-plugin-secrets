// The agent's side of a signed-in browser, without a browser: the allowlist as one table, the WebSocket,
// the session socket. The real Chrome is in login-session-chrome.test.mjs and ci/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import net from 'node:net';
import { PassThrough, Writable } from 'node:stream';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { CdpPipe } from '../src/login-browser/chrome.mjs';
import { COMMANDS, EVENTS, TARGET_FILTER, checkCommand, cleanResult, isWebTarget, leftTheWeb, mayOpen } from '../src/login-browser/cdp-filter.mjs';
import { MAX_JSON_PARTS, MAX_JSON_SHAPES, isTooCostlyJson } from '../src/login-browser/json-limit.mjs';
import { SessionProxy, createSessionServer } from '../src/login-browser/session-proxy.mjs';
import { WebSocketConnection, acceptKey } from '../src/login-browser/websocket.mjs';
import { readJsonBody } from '../src/shared/http-transport.mjs';
import { makeTempDir } from './helpers/index.mjs';
import { ask, connect, masked } from './helpers/session-client.mjs';

const B = 'browser';
const P = 'page';
const RECT = { x: 0, y: 0, width: 1, height: 1 };

test('allowlist: method, where, parameters, allowed or not, reason', () => {
  for (const [method, at, params, ok, reason] of [
    // The browser itself
    ['Browser.getVersion', B, {}, true, 'Playwright starts with it'],
    ['Browser.getVersion', P, {}, false, 'not for a tab'],
    ['Browser.setDownloadBehavior', B, { behavior: 'allowAndName', downloadPath: '/etc', eventsEnabled: true }, true, 'the path is replaced'],
    ['Browser.setDownloadBehavior', B, { behavior: 'allow' }, false, 'the site would choose the file name'],
    ['Browser.setDownloadBehavior', B, { behavior: 'deny', browserContextId: 'x' }, false, 'there is one context'],
    ['Browser.close', B, {}, false, 'the socket has its own way to close a session'],
    ['Browser.grantPermissions', B, { permissions: [] }, false, 'not needed'],
    ['Browser.getBrowserCommandLine', B, {}, false, 'system information'],
    ['Browser.executeBrowserCommand', B, {}, false, 'not page work'],
    ['Target.setAutoAttach', B, { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, true, 'how Playwright finds tabs'],
    ['Target.setAutoAttach', P, { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, true, 'frames and workers'],
    ['Target.setAutoAttach', B, { autoAttach: true, flatten: false }, false, 'messages inside messages would pass the filter'],
    ['Target.setAutoAttach', B, { autoAttach: true, flatten: true, filter: [{}] }, false, 'the proxy sets the filter'],
    ['Target.createTarget', B, { url: 'https://a.test/' }, true, 'a new tab'],
    ['Target.createTarget', B, { url: 'https://a.test/', browserContextId: 'x' }, false, 'no other context'],
    ['Target.createTarget', B, { url: 'file:///etc/passwd' }, false, 'a file of the login user'],
    ['Target.createBrowserContext', B, { proxyServer: 'x' }, false, 'a context with a proxy could fake a site'],
    ['Target.attachToTarget', B, { targetId: 'x', flatten: true }, false, 'would reach tabs that the filter hides'],
    ['Target.attachToBrowserTarget', B, {}, false, 'a second connection to the whole browser'],
    ['Target.exposeDevToolsProtocol', B, { targetId: 'x' }, false, 'gives CDP to a page'],
    ['Target.sendMessageToTarget', B, { message: '{}' }, false, 'a message that the filter does not see'],
    ['Target.getTargets', B, {}, false, 'also lists what the filter hides'],
    ['Storage.getCookies', B, {}, false, 'no copy of the session'],
    ['Storage.setCookies', B, { cookies: [] }, false, 'not page work'],
    ['Tracing.start', B, {}, false, 'can dump memory'],
    ['SystemInfo.getInfo', B, {}, false, 'system information'],
    ['Extensions.loadUnpacked', B, { path: '/x' }, false, 'an extension'],
    // A tab, a frame or a worker
    ['Page.navigate', P, { url: 'https://a.test/', frameId: 'F', referrerPolicy: 'unsafeUrl' }, true, 'goto'],
    ['Page.navigate', P, { url: 'http://a.test/' }, true, 'a page can also go there'],
    ['Page.navigate', P, { url: 'chrome://net-export' }, false, 'a page of Chrome'],
    ['Page.navigate', P, { url: 'https://a.test/', referrer: 'file:///x' }, false, 'odd referrer'],
    ['Page.navigate', P, { url: 'https://a.test/', transitionType: 'typed' }, false, 'unknown parameter'],
    ['Page.addScriptToEvaluateOnNewDocument', P, { source: '1', worldName: 'w' }, true, 'no login happens in this browser any more'],
    ['Page.addScriptToEvaluateOnNewDocument', P, { source: '1', includeCommandLineAPI: true }, false, 'queryObjects and more'],
    ['Page.createIsolatedWorld', P, { frameId: 'F', worldName: 'w', grantUniveralAccess: true }, true, 'without its extra right'],
    ['Page.captureScreenshot', P, { format: 'png', clip: { ...RECT, scale: 1 } }, true, 'screenshot'],
    ['Page.captureScreenshot', P, { format: 'png', clip: { ...RECT, other: 1 } }, false, 'unknown field inside'],
    ['Page.captureSnapshot', P, {}, false, 'not needed'],
    ['Page.printToPDF', P, {}, false, 'needs IO.read'],
    ['Page.setDownloadBehavior', P, { behavior: 'allow', downloadPath: '/x' }, false, 'any folder'],
    ['Page.getResourceContent', P, {}, false, 'the cache of a page'],
    ['Page.setBypassCSP', P, { enabled: true }, false, 'not needed'],
    ['Runtime.evaluate', P, { expression: '1', contextId: 1 }, true, 'the agent works as the user'],
    ['Runtime.evaluate', P, { expression: '1', includeCommandLineAPI: true }, false, 'queryObjects'],
    ['Runtime.getProperties', P, { objectId: '1', ownProperties: true }, true, 'handles'],
    ['Runtime.getHeapUsage', P, {}, false, 'memory'],
    ['Runtime.queryObjects', P, { prototypeObjectId: '1' }, false, 'looks through the heap'],
    ['DOM.setFileInputFiles', P, { files: ['/x'] }, false, 'uploads a file of the login user'],
    ['DOM.getFileInfo', P, { objectId: '1' }, false, 'paths'],
    ['Input.insertText', P, { text: 'x' }, true, 'fill'],
    ['Input.insertText', P, { text: 1 }, false, 'wrong type'],
    ['Input.dispatchDragEvent', P, { type: 'drop', x: 0, y: 0, data: { items: [{ mimeType: 'text/plain', data: 'x' }], files: [], dragOperationsMask: 1 } }, true, 'drag and drop'],
    ['Input.dispatchDragEvent', P, { type: 'drop', x: 0, y: 0, data: { items: [], files: ['/x'], dragOperationsMask: 1 } }, false, 'drops a file of the login user'],
    ['Network.enable', P, {}, true, 'requests of this tab from now on'],
    ['Network.enable', P, { maxPostDataSize: 1000 }, false, 'not needed'],
    ['Network.getResponseBody', P, { requestId: '1' }, true, 'response.body()'],
    ['Network.getRequestPostData', P, { requestId: '1' }, false, 'what a form sent'],
    ['Network.getCookies', P, {}, false, 'no copy of the session'],
    ['Network.loadNetworkResource', P, { url: 'file:///x' }, false, 'any address, as the browser'],
    ['Network.setExtraHTTPHeaders', P, { headers: {} }, false, 'not needed'],
    ['Fetch.enable', P, {}, false, 'changes what a site answers'],
    ['Security.setIgnoreCertificateErrors', P, { ignore: true }, false, 'a false site'],
    ['HeapProfiler.takeHeapSnapshot', P, {}, false, 'old memory'],
    ['HeapProfiler.collectGarbage', P, {}, false, 'the whole domain is off'],
    ['Memory.getAllTimeSamplingProfile', P, {}, false, 'memory'],
    ['Debugger.enable', P, {}, false, 'reads the variables of scripts'],
    ['Profiler.enable', P, {}, false, 'not needed'],
    ['IO.read', P, { handle: 'x' }, false, 'streams of others'],
    ['Autofill.trigger', P, {}, false, 'saved values'],
    ['WebAuthn.enable', P, {}, false, 'keys'],
    ['Emulation.setUserAgentOverride', P, { userAgent: '' }, true, 'no change'],
    ['Emulation.setUserAgentOverride', P, { userAgent: 'x' }, false, 'not needed'],
    // Not a command at all
    ['constructor', P, {}, false, 'not in the list'],
    ['__proto__', B, {}, false, 'not in the list'],
    ['page.navigate', P, { url: 'https://a.test/' }, false, 'exact names only'],
    ['Page.enable', P, [], false, 'not an object'],
    ['Page.enable', P, JSON.parse('{"__proto__":{"x":1}}'), false, 'unknown parameter'],
    ['Page.enable', P, undefined, true, 'no parameters'],
  ]) assert.equal(checkCommand(method, params, at).refused === undefined, ok, `${method} ${JSON.stringify(params)}: ${reason}`);
  // Whole domains that must never come in by a later edit of the list.
  assert.deepEqual(Object.keys(COMMANDS).filter((m) => /^(HeapProfiler|Memory|Tracing|Debugger|SystemInfo|Profiler|Fetch|IO|Security|Storage|Extensions|Autofill|Audits|CSS|DOMDebugger|DOMSnapshot|WebAuthn|ServiceWorker|CacheStorage|IndexedDB|DOMStorage)\./.test(m)), []);
  assert.deepEqual(Object.values(COMMANDS).filter((c) => !['browser', 'page', 'both'].includes(c.at)), []);
});

test('what the proxy takes out and puts in', () => {
  assert.deepEqual(checkCommand('Page.createIsolatedWorld', { frameId: 'F', worldName: 'w', grantUniveralAccess: true }, P).params, { frameId: 'F', worldName: 'w' });
  assert.deepEqual(checkCommand('Browser.setDownloadBehavior', { behavior: 'allowAndName', downloadPath: '/etc', eventsEnabled: false }, B).params, { behavior: 'allowAndName', eventsEnabled: true });
  assert.deepEqual(checkCommand('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }, B).params.filter, TARGET_FILTER);
  for (const [url, ok] of [
    ['about:blank', true], ['https://a.test/', true], ['HTTP://a.test', true], ['about:srcdoc', false], ['file:///x', false], [' file:///x', false], ['chrome://x', false], ['chrome-extension://x/y', false],
    ['devtools://x', false], ['view-source:https://a.test', false], ['javascript:1', false], ['data:,x', false], ['blob:https://a.test/1', false], ['', false], [undefined, false], [['https://a.test/'], false],
  ]) assert.equal(mayOpen(url), ok, String(url));
  for (const [type, url, ok] of [
    ['page', 'https://a.test/', true], ['page', '', true], ['page', 'about:blank', true], ['iframe', 'https://b.test/', true], ['worker', 'blob:https://a.test/1', true], ['service_worker', 'https://a.test/sw.js', true],
    ['service_worker', 'chrome-extension://abc/sw.js', false], ['iframe', 'chrome-extension://abc/x.html', false], ['page', 'chrome://version/', false], ['page', 'devtools://devtools/x', false],
    ['browser', '', false], ['tab', 'https://a.test/', false], ['webview', 'https://a.test/', false], ['background_page', 'https://a.test/', false], ['other', '', false],
  ]) assert.equal(isWebTarget({ type, url }), ok, `${type} ${url}`);
  for (const [method, type, url, left] of [
    ['Target.targetInfoChanged', 'page', 'chrome://version/', true], ['Target.targetCreated', 'page', 'file:///x', true], ['Target.targetInfoChanged', 'page', 'chrome-error://chromewebdata/', false],
    ['Target.targetInfoChanged', 'page', 'https://a.test/', false], ['Target.targetCreated', 'page', '', false], ['Target.targetCreated', 'service_worker', 'chrome-extension://abc/sw.js', false],
  ]) assert.equal(leftTheWeb(method, { targetInfo: { type, url } }), left, `${method} ${type} ${url}`);
  assert.equal(leftTheWeb('Page.frameNavigated', { frame: { url: 'file:///x' } }), false, 'not an event of the browser itself');

  // The network events: the fields that Playwright reads, and nothing that a later Chrome adds.
  const h = { Cookie: 'S', cookie: 'S', 'Set-Cookie': 'S', 'x-a': '1' };
  const extra = { associatedCookies: 'S', blockedCookies: ['S'], cookiePartitionKey: 'S', headersText: 'S', requestHeaders: h, requestHeadersText: 'S', newField: 'S' };
  const all = {
    requestId: 'r', loaderId: 'l', timestamp: 1, wallTime: 2, type: 'Document', frameId: 'f', ...extra, headers: h,
    request: { url: 'u', method: 'GET', headers: h, ...extra }, initiator: { type: 'other', stack: 'S' }, redirectResponse: { status: 302, headers: h, ...extra },
    response: { status: 200, statusText: 'OK', headers: h, timing: { sendStart: 1 }, securityDetails: { issuer: 'i', sanList: 'S' }, ...extra },
  };
  const network = Object.keys(EVENTS).filter((x) => /ExtraInfo|Handshake|requestWillBeSent$|responseReceived$/.test(x));
  assert.equal(network.length, 6);
  for (const m of network) {
    const out = EVENTS[m](all);
    assert.doesNotMatch(JSON.stringify(out), /"S"/, m);
    assert.equal((out.headers ?? out.request?.headers ?? out.response?.headers)?.['x-a'], '1', m);
    assert.equal(out.requestId, 'r');
  }
  assert.deepEqual(EVENTS['Network.responseReceived'](all).response, { status: 200, statusText: 'OK', timing: { sendStart: 1 }, headers: { 'x-a': '1' }, securityDetails: { issuer: 'i' } });
  assert.deepEqual(EVENTS['Browser.downloadProgress']({ guid: 'g', state: 'completed', filePath: '/run/x' }), { guid: 'g', state: 'completed' });
  for (const m of ['Page.frameStartedLoading', 'Network.dataReceived', 'Debugger.scriptParsed', 'Target.targetCreated', 'constructor']) assert.equal(Object.hasOwn(EVENTS, m), false, m);
  assert.deepEqual(cleanResult('Runtime.getProperties', { result: [], internalProperties: [{ name: '[[Scopes]]' }] }), { result: [] });
});

test('WebSocket: messages in any pieces; a wrong frame ends it', () => {
  const run = (bytes, size, maxBytes = 1000) => {
    const socket = { on() {}, write() {}, end() {}, resume() {}, destroy() {}, writable: true };
    const got = [];
    const ws = new WebSocketConnection(socket, { maxBytes });
    ws.onMessage = (t) => got.push(t);
    ws.onBad = (why) => got.push(`!${why}`);
    for (let i = 0; i < bytes.length; i += size) ws.feed(bytes.subarray(i, i + size));
    return got;
  };
  const text = (t) => masked(1, Buffer.from(t));
  const part = (op, t, fin) => { const f = masked(op, Buffer.from(t)); if (!fin) f[0] &= 0x7f; return f; };
  const long = 'é'.repeat(300);
  const good = Buffer.concat([text('a'), part(1, 'b', false), masked(9, Buffer.from('ping')), part(0, 'c', true), text(''), text(long)]);
  for (const size of [1, 2, 3, 7, 1000]) assert.deepEqual(run(good, size), ['a', 'bc', '', long]);
  assert.deepEqual(run(text('x'.repeat(1001)), 100), ['!message_too_large']);
  assert.deepEqual(run(Buffer.concat([part(1, 'x'.repeat(600), false), part(0, 'x'.repeat(600), true)]), 100), ['!message_too_large']);
  assert.deepEqual(run(text('x'.repeat(70_000)), 5000, 1e5), ['x'.repeat(70_000)]);
  const op = (n) => masked(n, Buffer.from('x'));
  for (const bad of [op(2), op(3), op(0), Buffer.from([0x81, 1, 65]), Buffer.from([0xa1, 0x81, 0, 0, 0, 0, 65]), Buffer.concat([part(1, 'a', false), text('b')]), Buffer.from([0x09, 0x81, 0, 0, 0, 0, 1])]) {
    assert.deepEqual(run(Buffer.concat([bad, text('after')]), 1000), ['!bad_message']);
  }
  const h = { upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==' };
  assert.equal(acceptKey({ method: 'GET', headers: h }), 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=');
  for (const over of [{ upgrade: 'h2c' }, { 'sec-websocket-version': '8' }, { 'sec-websocket-key': 'x' }, { 'sec-websocket-key': undefined }]) assert.equal(acceptKey({ method: 'GET', headers: { ...h, ...over } }), null);
});

/** A browser that answers each command with its own name, and a proxy with one session on it. */
async function fakeSession(t, { uid = process.getuid(), limits } = {}) {
  const dir = makeTempDir(t);
  const log = [];
  const sent = [];
  const input = new PassThrough();
  const output = new PassThrough();
  const say = (...all) => output.write(all.map((m) => `${typeof m === 'string' ? m : JSON.stringify(m)}\0`).join(''));
  const state = { silent: new Set(), refuse: new Set() };
  input.on('data', (d) => {
    for (const raw of d.toString().split('\0').filter(Boolean)) {
      const m = JSON.parse(raw);
      sent.push(m);
      if (state.refuse.has(m.method)) say({ id: m.id, error: { code: 1, message: 'no' } });
      else if (!state.silent.has(m.method)) say({ id: m.id, result: m.method === 'Target.attachToBrowserTarget' ? { sessionId: 'ROOT' } : { did: m.method } });
    }
  });
  let end;
  const session = {
    id: 'a'.repeat(32), entry: 'Sample', cdp: new CdpPipe(input, output), targetId: 'T1', dir, expiresAt: Date.now() + 60_000, users: 0,
    closed: new Promise((r) => { end = r; }), use() { this.users++; return () => { this.users--; }; }, close: async (why) => { end(why); },
  };
  const proxy = new SessionProxy({ log: (l) => log.push(l), limits });
  await proxy.attach(session);
  const socket = join(dir, 's');
  const server = createSessionServer({ proxy, agentUid: process.getuid(), log: (l) => log.push(l), getPeerUid: async () => uid });
  await new Promise((r) => { server.listen(socket, () => r()); });
  t.after(() => { server.close(); end('closed'); });
  return { dir, log, sent, say, state, session, socket, path: `/session/${session.id}` };
}
const attached = (sessionId, targetId, type, url, parent = 'ROOT') => ({ method: 'Target.attachedToTarget', sessionId: parent, params: { sessionId, targetInfo: { targetId, type, url }, waitingForDebugger: true } });
const tab = (targetId, url = 'https://a.test/') => ({ method: 'Target.targetCreated', params: { targetInfo: { targetId, type: 'page', url } } });
const until = async (f) => { for (let i = 0; i < 200; i++) { if (f()) return; await sleep(10); } assert.fail(`timeout: ${f}`); };

test('the session socket: only the agent, only known paths, only its own things', async (t) => {
  const no = await fakeSession(t, { uid: 0 });
  await assert.rejects(connect(no.socket, no.path), { status: 403, reason: 'forbidden' });
  assert.deepEqual(await ask(no.socket, 'POST', `${no.path}/close`), [403, '{"ok":false,"error":"forbidden"}']);

  const x = await fakeSession(t);
  for (const [method, path, status] of [['GET', '/', 404], ['GET', '/session/x', 404], ['GET', `/session/${'b'.repeat(32)}`, 404], ['POST', '/login', 404], ['POST', x.path, 404], ['GET', `${x.path}/download/${'a'.repeat(36)}`, 404], ['GET', x.path, 200]]) {
    assert.equal((await ask(x.socket, method, path))[0], status, `${method} ${path}`);
  }
  await assert.rejects(connect(x.socket, `${x.path}/close`), { status: 404 });
  const c = await connect(x.socket, x.path);
  assert.equal(x.session.users, 1);
  // Chrome's own workers and pages stay hidden, and do not wait for a debugger for ever.
  x.say(attached('S1', 'T1', 'page', 'https://a.test/'), attached('S2', 'T2', 'service_worker', 'chrome-extension://abc/sw.js'), { method: 'Page.frameNavigated', sessionId: 'S2', params: { frame: { url: 'https://hidden.test/' } } }, attached('S3', 'T3', 'worker', 'https://a.test/w.js', 'S1'), attached('S9', 'T9', 'page', 'https://b.test/', 'OTHER'));
  await until(() => c.events.length === 2);
  assert.deepEqual(c.events.map((e) => [e.params.sessionId, e.sessionId]), [['S1', undefined], ['S3', 'S1']]);
  assert.doesNotMatch(c.text, /hidden|extension|ROOT|b\.test/);
  assert.deepEqual(x.sent.filter((m) => m.sessionId === 'S2' || m.params.sessionId === 'S2').map((m) => m.method), ['Runtime.runIfWaitingForDebugger', 'Target.detachFromTarget']);
  // Commands go to the client's own CDP session, never to the connection of the login.
  assert.deepEqual(await c.must('Browser.getVersion'), { did: 'Browser.getVersion' });
  assert.equal(x.sent.at(-1).sessionId, 'ROOT');
  await c.must('Browser.setDownloadBehavior', { behavior: 'allowAndName', downloadPath: '/etc' });
  assert.equal(x.sent.at(-1).params.downloadPath, join(x.dir, 'downloads'));
  const count = x.sent.length;
  for (const [method, params, at] of [['Page.enable', {}, 'S2'], ['Page.enable', {}, 'S9'], ['Browser.getVersion', {}, 'ROOT'], ['Target.closeTarget', { targetId: 'T2' }], ['Target.closeTarget', {}], ['Target.detachFromTarget', { sessionId: 'S2' }], ['Target.detachFromTarget', { sessionId: 'S3' }], ['Target.getTargetInfo', { targetId: 'T9' }], ['Evil\nline.x', {}]]) {
    assert.ok((await c.call(method, params, at)).error, method);
  }
  assert.equal(x.sent.length, count, 'none of them reached the browser');
  assert.ok(x.log.includes('session refused other') && !x.log.some((l) => /\n|Evil/.test(l)));
  await c.must('Target.detachFromTarget', { sessionId: 'S3' }, 'S1');
  // The order of the browser's messages stays, also in one piece of data.
  x.state.silent.add('Page.enable');
  const before = c.text.length;
  const answer = c.call('Page.enable', {}, 'S1');
  await until(() => x.sent.at(-1).method === 'Page.enable');
  x.say({ id: x.sent.at(-1).id, result: { first: 1 } }, { method: 'Page.windowOpen', sessionId: 'S1', params: { second: 1 } }, { method: 'Page.unknownEvent', sessionId: 'S1', params: {} });
  await answer;
  await until(() => c.text.includes('second'));
  assert.ok(c.text.indexOf('first', before) < c.text.indexOf('second', before));
  assert.doesNotMatch(c.text, /unknownEvent/);
  // A tab that closes answers what was open.
  const open = c.call('Page.enable', {}, 'S1');
  await until(() => x.sent.at(-1).method === 'Page.enable');
  x.say({ method: 'Target.detachedFromTarget', sessionId: 'ROOT', params: { sessionId: 'S1', targetId: 'T1' } });
  assert.equal((await open).error.code, -32001);
  c.close();
  await until(() => x.session.users === 0);
  assert.deepEqual(x.sent.slice(-2).map((m) => [m.method, m.sessionId, m.params.sessionId ?? m.params.behavior]), [['Target.detachFromTarget', undefined, 'ROOT'], ['Browser.setDownloadBehavior', undefined, 'deny']]);
});

test('a browser that shows something else than a website ends the session', async (t) => {
  const x = await fakeSession(t);
  const c = await connect(x.socket, x.path);
  x.say(tab('T1'), { method: 'Target.targetInfoChanged', params: { targetInfo: { targetId: 'T1', type: 'page', url: 'chrome://settings/' } } });
  assert.equal(await c.ended, 'left_the_web');
  assert.doesNotMatch(c.text, /settings/);
  assert.deepEqual(await ask(x.socket, 'GET', x.path), [404, '{"ok":false,"error":"session_left_the_web"}']);
  const y = await fakeSession(t); // also when no client is there
  y.say(tab('T2', 'file:///x'));
  assert.equal(await y.session.closed, 'left_the_web');
});

test('limits: open commands, the folder of the browser, and a browser that cannot let go', async (t) => {
  const x = await fakeSession(t, { limits: { openCommands: 3, dirBytes: 1 << 20, dirCheckMs: 50 } });
  const c = await connect(x.socket, x.path);
  x.state.silent.add('Browser.getVersion');
  for (let i = 0; i < 3; i++) void c.call('Browser.getVersion');
  assert.match((await c.call('Browser.getVersion')).error.message, /too many commands/);
  mkdirSync(join(x.dir, 'profile/deep'), { recursive: true });
  writeFileSync(join(x.dir, 'profile/deep/f'), Buffer.alloc(2 << 20, 1));
  assert.equal(await c.ended, 'too_much_data');

  const z = await fakeSession(t, { limits: { dirBytes: 1 << 20, dirCheckMs: 50 } });
  for (let i = 0; i < 300; i++) mkdirSync(join(z.dir, `empty${i}`));
  assert.equal(await z.session.closed, 'too_much_data', 'empty folders count too');

  const y = await fakeSession(t);
  const d = await connect(y.socket, y.path);
  y.state.silent.add('Target.detachFromTarget');
  d.close();
  await until(() => y.session.users === 0);
  y.session.cdp.close(); // the detach fails: nobody gets this browser again
  assert.equal(await y.session.closed, 'internal');
});

test('a client that sends much and reads nothing: the service stops reading it, then cuts it off', async (t) => {
  for (const flood of [
    Buffer.concat(Array.from({ length: 2000 }, (_, id) => masked(1, Buffer.from(JSON.stringify({ id, method: 'Heap.no' }))))),
    Buffer.concat(Array.from({ length: 2000 }, () => masked(9, Buffer.alloc(100)))),
  ]) {
    const x = await fakeSession(t, { limits: { stuckMs: 1000 } });
    const c = await connect(x.socket, x.path);
    c.socket.pause();
    const all = 40 << 20;
    for (let n = 0; n < all; n += flood.length) c.raw(flood);
    await sleep(700);
    assert.ok(c.socket.writableLength > all - (4 << 20), `the service took ${all - c.socket.writableLength} bytes`);
    await until(() => x.log.includes('session disconnected too_slow'));
    c.close();
  }
});

test('tabs are counted for a client that never asks for them', async (t) => {
  const x = await fakeSession(t, { limits: { tabs: 3 } });
  const closed = () => x.sent.filter((m) => m.method === 'Target.closeTarget').map((m) => m.params.targetId);
  x.say(tab('T1'), tab('T2'), { method: 'Target.targetCreated', params: { targetInfo: { targetId: 'W', type: 'worker', url: '' } } }, tab('T3'), tab('T4'));
  await until(() => closed().length === 1);
  assert.deepEqual(closed(), ['T4'], 'a pop-up over the limit is closed');
  assert.equal(x.sent.at(-1).sessionId, undefined, "on the service's own connection");
  const c = await connect(x.socket, x.path);
  assert.match((await c.call('Target.createTarget', { url: 'about:blank' })).error.message, /too many tabs/);
  x.say(...['T4', 'T3', 'T2'].map((targetId) => ({ method: 'Target.targetDestroyed', params: { targetId } })));
  await sleep(50);
  x.state.silent.add('Target.createTarget');
  for (let i = 0; i < 2; i++) void c.call('Target.createTarget', { url: 'about:blank' });
  assert.match((await c.call('Target.createTarget', { url: 'about:blank' })).error.message, /too many tabs/, 'those on their way count');
  c.close();
});

test('a start that fails gives an HTTP error, and a client that left leaves nothing behind', async (t) => {
  const x = await fakeSession(t);
  x.state.refuse.add('Target.attachToBrowserTarget');
  await assert.rejects(connect(x.socket, x.path), { status: 404, reason: 'session_internal' });
  assert.equal(await x.session.closed, 'internal');
  const y = await fakeSession(t);
  y.state.silent.add('Target.attachToBrowserTarget');
  const waiting = connect(y.socket, y.path);
  waiting.catch(() => {});
  await until(() => y.sent.at(-1).method === 'Target.attachToBrowserTarget');
  y.session.cdp.close();
  await assert.rejects(waiting, { status: 404, reason: 'session_browser_closed' });

  // The second client leaves while the browser still lets go of the first one.
  const z = await fakeSession(t);
  const attaches = () => z.sent.filter((m) => m.method === 'Target.attachToBrowserTarget').length;
  const first = await connect(z.socket, z.path);
  z.state.silent.add('Target.detachFromTarget');
  first.close();
  await until(() => z.sent.at(-1).method === 'Target.detachFromTarget');
  const second = net.connect(z.socket);
  second.write(`GET ${z.path} HTTP/1.1\r\nhost: x\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n`);
  await until(() => z.session.users === 1);
  second.destroy();
  await until(() => z.session.users === 0);
  z.say({ id: z.sent.at(-1).id, result: {} });
  await sleep(100);
  assert.equal(attaches(), 1, 'no CDP session that nobody uses');
});

test('the parts and the shapes of JSON are counted in its bytes', () => {
  for (const [json, parts, shapes] of /** @type {[string, number, number][]} */ ([
    ['{}', 1, 0], ['[1,2,{"a":[]}]', 5, 1], ['"{[,"', 0, 0], ['["\\"{,", "\\\\", 1]', 3, 0], ['{"a,b":"x"}', 1, 1],
    ['[{"a":1,"b":2},{"a":3,"b":"a"}]', 6, 2], // the same names again are free
    ['[{"a":1,"b":2},{"b":3,"a":4}]', 6, 4], // in another order they are not
    ['[{"a":1},{"\\u0061":1}]', 4, 2], // two spellings of one name
    ['[{"a\\"":1},{"a\\\\":1},{"a":1}]', 6, 3],
    ['{"a":{"a":{"a":1}}}', 3, 1], // each object starts from nothing
    ['{"a":{"x":1},"b":[{"x":1},"y",[]],"c":1}', 9, 4], // after an inner value the outer object goes on
    ['["a","b",["c"]]', 4, 0],
  ])) {
    const bytes = Buffer.from(json);
    assert.equal(isTooCostlyJson(bytes, parts, shapes), false, json);
    if (parts) assert.equal(isTooCostlyJson(bytes, parts - 1, shapes), true, json);
    if (shapes) assert.equal(isTooCostlyJson(bytes, parts, shapes - 1), true, json);
  }
  const names = (/** @type {number} */ n) => Buffer.from(`{${Array.from({ length: n }, (_, i) => `"n${i}":1`).join(',')}}`);
  // Two of 20,000 names share a 32-bit hash in one run of twenty, so not exactly one more.
  assert.deepEqual([isTooCostlyJson(names(MAX_JSON_SHAPES)), isTooCostlyJson(names(MAX_JSON_SHAPES + 20))], [false, true]);
  assert.deepEqual([isTooCostlyJson(Buffer.from(`[${'1,'.repeat(MAX_JSON_PARTS - 1)}1]`)), isTooCostlyJson(Buffer.from(`[${'1,'.repeat(MAX_JSON_PARTS)}1]`))], [false, true]);
});

for (const [what, wide] of [
  ['too many parts', `[${'{},'.repeat(10_000_000)}{}]`],
  // Under the limit of parts. It took 3 s and 1 GB to parse.
  ['too many different names', `[${Array.from({ length: 8200 }, (_, i) => `{${Array.from({ length: 120 }, (__, j) => `"${(i * 120 + j).toString(36)}":1`).join(',')}}`).join(',')}]`],
]) test(`JSON with ${what} is refused before it is parsed, in both directions`, async (t) => {
  const x = await fakeSession(t);
  const c = await connect(x.socket, x.path);
  x.say(attached('S1', 'T1', 'page', 'https://a.test/'));
  await until(() => c.events.length === 1);
  // From the browser: only this one command fails; an event is dropped.
  x.state.silent.add('Runtime.evaluate');
  const answer = c.call('Runtime.evaluate', { expression: '1' }, 'S1');
  await until(() => x.sent.at(-1).method === 'Runtime.evaluate');
  let slowest = 0;
  let last = performance.now();
  const tick = setInterval(() => { slowest = Math.max(slowest, performance.now() - last); last = performance.now(); }, 5);
  x.say(`{"id":${x.sent.at(-1).id},"result":{"result":{"value":${wide}}}}`, `{"method":"Runtime.consoleAPICalled","sessionId":"S1","params":{"args":${wide}}}`);
  assert.match((await answer).error.message, /too large/);
  assert.deepEqual(await c.must('Browser.getVersion'), { did: 'Browser.getVersion' });
  assert.equal(c.events.length, 1);
  // From the client
  c.raw(masked(1, Buffer.from(`{"id":99,"method":"Runtime.callFunctionOn","sessionId":"S1","params":{"functionDeclaration":"f","arguments":${wide}}}`)));
  assert.equal(await c.ended, 'message_too_large');
  clearInterval(tick);
  assert.ok(slowest < 1000, `the loop stood still for ${slowest} ms`);
  assert.ok(!x.session.cdp.closed);
});

test('after a large message the socket rests, so that others get their turn', async (t) => {
  const x = await fakeSession(t);
  const c = await connect(x.socket, x.path);
  await c.call('Heap.no', { x: 'x'.repeat(10 << 20) });
  const start = performance.now();
  await c.call('Browser.getVersion');
  assert.ok(performance.now() - start > 400, 'about 50 ms for each MB');
  const again = performance.now();
  await c.call('Browser.getVersion');
  assert.ok(performance.now() - again < 200, 'then it goes on as before');
  c.close();
});

test('the raw bytes of a login request and of its commands are cleared', async () => {
  const kept = Buffer.from('{"password":"FAKEPW-1"}');
  const req = new PassThrough();
  const body = readJsonBody(req, { maxBytes: 1000, wipe: true });
  req.end(kept);
  assert.deepEqual(await body, { password: 'FAKEPW-1' });
  assert.ok(kept.every((b) => b === 0));
  const written = [];
  const input = new Writable({ write(b, _e, done) { written.push(b, b.toString()); done(); } });
  const cdp = new CdpPipe(input, new PassThrough());
  cdp.wipe = true;
  void cdp.send('A.a', { text: 'FAKEPW-1' }).catch(() => {});
  await sleep(20);
  assert.match(written[1], /FAKEPW-1/);
  assert.ok(written[0].every((b) => b === 0));
  cdp.close();
});

test('a message over the limit fails only its own command', async () => {
  const output = new PassThrough();
  const cdp = new CdpPipe(new PassThrough(), output);
  cdp.maxMessageBytes = 100;
  const events = [];
  cdp.on((m) => events.push(m.method));
  const [big, small] = [cdp.send('A.a'), cdp.send('B.b')];
  big.catch(() => {});
  output.write(`{"id":1,"result":{"x":"${'x'.repeat(200)}`);
  output.write(`${'x'.repeat(200)}"}}\0{"method":"E.big","params":"${'x'.repeat(200)}"}\0{"method":"E.small"}\0{"id":2,"result":{"y":1}}\0`);
  await assert.rejects(big, { name: 'CdpError' });
  assert.deepEqual([await small, events, cdp.closed], [{ y: 1 }, ['E.small'], false]);
});

test('a client that reads nothing cannot stop the service (the peer check leaves the socket non-blocking)', async (t) => {
  if (!existsSync('/usr/bin/python3')) { t.skip('no python3'); return; }
  const dir = makeTempDir(t);
  // In a process of its own: a blocked write() cannot be interrupted from inside.
  const code = `import net from 'node:net'; import { peerUid } from ${JSON.stringify(new URL('../src/login-browser/service.mjs', import.meta.url).href)};
    net.createServer(async (s) => { await peerUid(s); s.write(Buffer.alloc(20 << 20)); console.log('free'); process.exit(); }).listen(${JSON.stringify(join(dir, 's'))}, () => net.connect(${JSON.stringify(join(dir, 's'))}).pause());`;
  const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', code], { timeout: 15_000, killSignal: 'SIGKILL' });
  assert.equal(stdout, 'free\n');
});
