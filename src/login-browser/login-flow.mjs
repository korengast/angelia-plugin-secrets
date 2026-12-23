// The login itself, in a browser that nobody but this process can reach.
import { setTimeout as sleep } from 'node:timers/promises';
import { CdpError } from './chrome.mjs';
import { StorageWatch, checkFromOutside, checkPasswordGone, passwordNeedles, textHasPassword } from './password-check.mjs';
import { EXTRA_STEP, pageLogin } from './page-scripts.mjs';
import { LoginError, pageError, pickCode } from './request.mjs';

const WORLD = 'angelia-login';
const MAX_FAILED_LOOKS = 20; // in a row, about 150 ms apart
export const DEFAULT_TIMING = Object.freeze({
  quietMs: 500, // no navigation for this long: the page has settled
  loadMs: 30_000, // a page that still loads after this is used as it is
  stepMs: 15_000, // how long a page may take to react to a submit
  calmMs: 1500, // no login box for this long after the password: signed in
});

/** One CDP session on one page: isolated-world calls, plus the events that the login needs. */
class PageSession {
  /** @type {Map<string, Map<number, { uniqueId: string, frameId: string, name: string }>>} */
  #worlds = new Map();
  #off;
  constructor(cdp, targetId, sessionId) {
    this.cdp = cdp;
    this.targetId = targetId;
    this.sessionId = sessionId;
    this.sessions = new Set([sessionId]);
    this.#off = cdp.on((m) => {
      if (!m.sessionId || !this.sessions.has(m.sessionId)) return;
      const known = this.#worlds.get(m.sessionId) ?? new Map();
      this.#worlds.set(m.sessionId, known);
      if (m.method === 'Runtime.executionContextCreated') {
        const c = m.params.context;
        known.set(c.id, { uniqueId: c.uniqueId, frameId: c.auxData?.frameId, name: c.name });
      } else if (m.method === 'Runtime.executionContextsCleared') known.clear();
      else if (m.method === 'Inspector.targetCrashed') known.clear();
      else if (m.method === 'Runtime.executionContextDestroyed') known.delete(m.params.executionContextId);
      this.onEvent(m);
    });
  }
  /** @param {any} _m */
  onEvent(_m) {}
  send(method, params = {}, timeoutMs = undefined) { return this.cdp.send(method, params, this.sessionId, timeoutMs); }
  on(f) { return this.cdp.on((m) => { if (m.sessionId === this.sessionId) f(m); }); }

  /**
   * Runs one of our functions in our own world of one frame. The world is named by its unique id,
   * so a call can never land in another document.
   */
  async call(fn, arg, timeoutMs = 15_000, frameId = this.targetId, sessionId = this.sessionId) {
    let world = [...(this.#worlds.get(sessionId)?.values() ?? [])].find((w) => w.frameId === frameId && w.name === WORLD);
    if (!world) {
      const { executionContextId } = await this.cdp.send('Page.createIsolatedWorld', { frameId, worldName: WORLD }, sessionId);
      world = this.#worlds.get(sessionId)?.get(executionContextId);
      if (!world) throw new CdpError();
    }
    const r = await this.cdp.send('Runtime.callFunctionOn', {
      functionDeclaration: fn.toString(), arguments: [{ value: arg }], uniqueContextId: world.uniqueId, returnByValue: true, awaitPromise: true,
    }, sessionId, timeoutMs);
    if (r.exceptionDetails) throw new CdpError();
    return r.result.value;
  }

  async waitForUrl(url, ms = 10_000) {
    for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
      const { frameTree } = await this.send('Page.getFrameTree');
      if (frameTree.frame.url === url) return;
    }
    throw new LoginError('timeout');
  }
  stop() { this.#off(); }
  async close() {
    this.stop();
    await this.cdp.send('Target.closeTarget', { targetId: this.targetId }).catch(() => {});
  }
}

async function openTab(cdp, Kind) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const tab = new Kind(cdp, targetId, sessionId);
  await tab.send('Page.enable');
  await tab.send('Runtime.enable');
  return tab;
}

/** The tab that does the login. */
export class LoginPage extends PageSession {
  /** @type {StorageWatch | null} */
  storageWatch = null;
  origins = new Set();
  url = 'about:blank';
  documents = 0;
  documentAt = 0;
  status = 0;
  /** @type {string[]} the loader of each document of the main frame, in order */
  loaders = [];
  failed = false; // the browser shows its own error page
  #loading = false;
  #changedAt = Date.now();
  #requests = new Set();
  #frames = new Map(); // targets of cross-site frames: targetId -> sessionId

  static async open(browser, needles) {
    const page = /** @type {LoginPage} */ (await openTab(browser.cdp, LoginPage));
    page.storageWatch = new StorageWatch(needles);
    await page.#prepare(page.sessionId);
    await page.send('Network.enable', { maxTotalBufferSize: 0, maxResourceBufferSize: 0, maxPostDataSize: 0 });
    return page;
  }

  async #prepare(sessionId) {
    await this.cdp.send('DOMStorage.enable', {}, sessionId);
    // A cross-site frame waits until its storage is followed too.
    await this.cdp.send('Target.setAutoAttach', {
      autoAttach: true, waitForDebuggerOnStart: true, flatten: true, filter: [{ type: 'iframe' }],
    }, sessionId);
  }

  async #adopt({ sessionId, targetInfo }) {
    this.sessions.add(sessionId);
    this.#frames.set(targetInfo.targetId, sessionId);
    try {
      await this.cdp.send('Page.enable', {}, sessionId);
      await this.cdp.send('Runtime.enable', {}, sessionId);
      await this.#prepare(sessionId);
    } catch { /* the frame is gone, or the check after the login fails on it */ }
    await this.cdp.send('Runtime.runIfWaitingForDebugger', {}, sessionId).catch(() => {});
  }

  /** @param {any} m */
  onEvent(m) {
    const p = m.params ?? {};
    if (m.method === 'Target.attachedToTarget') { void this.#adopt(p); return; }
    if (m.method === 'Target.detachedFromTarget') {
      for (const [t, s] of this.#frames) if (s === p.sessionId) this.#frames.delete(t);
      this.sessions.delete(p.sessionId);
      return;
    }
    this.storageWatch?.event(m);
    if (m.method === 'Page.javascriptDialogOpening') {
      // A dialog stops the page. "Leave this page?" gets yes, everything else gets no.
      this.cdp.send('Page.handleJavaScriptDialog', { accept: p.type === 'beforeunload' || p.type === 'alert' }, m.sessionId).catch(() => {});
      return;
    }
    if (m.sessionId !== this.sessionId) return;
    const main = this.targetId;
    if (m.method === 'Page.frameNavigated' && p.frame.id === main) {
      this.url = p.frame.url + (p.frame.urlFragment ?? ''); // Chrome gives the "#" part apart
      this.failed = Boolean(p.frame.unreachableUrl) || p.frame.url.startsWith('chrome-error:');
      try {
        const o = new URL(p.frame.url);
        if (/^https?:$/.test(o.protocol)) this.origins.add(o.origin);
      } catch { /* not a site */ }
      this.documents++;
      this.loaders.push(p.frame.loaderId);
      this.documentAt = Date.now();
      this.#changedAt = this.documentAt;
      this.#requests.clear();
    } else if (m.method === 'Page.navigatedWithinDocument' && p.frameId === main) {
      this.url = p.url;
      this.#changedAt = Date.now();
    } else if (m.method === 'Page.frameStartedLoading' && p.frameId === main) {
      this.#loading = true;
      this.#changedAt = Date.now();
    } else if (m.method === 'Page.frameStoppedLoading' && p.frameId === main) {
      this.#loading = false;
      this.#changedAt = Date.now();
    } else if (m.method === 'Network.responseReceived' && p.type === 'Document' && p.frameId === main) {
      this.status = p.response.status;
    } else if (m.method === 'Network.requestWillBeSent' && ['XHR', 'Fetch', 'Document'].includes(p.type)) {
      this.#requests.add(p.requestId);
    } else if (m.method === 'Network.loadingFinished' || m.method === 'Network.loadingFailed') {
      this.#requests.delete(p.requestId);
    }
  }

  get pendingRequests() { return this.#requests.size; }

  async navigate(url, timeoutMs) {
    this.status = 0;
    const r = await this.send('Page.navigate', { url }, timeoutMs).catch((err) => {
      if (err instanceof LoginError && err.code === 'browser_closed') throw err;
      throw new LoginError('page_load_failed'); // no answer in time, or refused
    });
    if (r.errorText) throw new LoginError('page_load_failed');
    return r;
  }

  async settle({ quietMs, loadMs }) {
    for (;;) {
      if (this.cdp.closed) throw new LoginError('browser_closed');
      const still = Date.now() - this.#changedAt;
      if (this.#loading ? still >= loadMs : still >= quietMs) return;
      await sleep(50);
    }
  }

  #failedLooks = 0;
  /** What the page shows. null: it moved on during the call; the caller waits and looks again. */
  async look(selectors) {
    const v = await this.login('look', { expect: {}, selectors, extraStep: EXTRA_STEP });
    this.#failedLooks = v ? 0 : this.#failedLooks + 1;
    if (this.#failedLooks >= MAX_FAILED_LOOKS) throw new LoginError('page_unreadable');
    return v;
  }

  /** null: the page moved on during the call. */
  async login(op, args) {
    try {
      return await this.call(pageLogin, { op, ...args });
    } catch (err) {
      if (err instanceof CdpError) return null;
      throw err;
    }
  }

  async pressEnter() {
    const key = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 };
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', text: '\r', ...key });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...key });
  }

  openHelperTab() { return openTab(this.cdp, PageSession); }

  /** Calls `visit` for every live frame. A frame that goes away is no problem; a frame that fails is. */
  async eachFrame(visit) {
    const frames = [];
    for (const [frameTarget, sessionId] of [[this.targetId, this.sessionId], ...this.#frames]) {
      const { frameTree } = await this.cdp.send('Page.getFrameTree', {}, sessionId).catch((err) => {
        if (err instanceof CdpError && !this.sessions.has(sessionId)) return { frameTree: null };
        throw err;
      });
      const walk = (t) => { frames.push([t.frame.id, sessionId]); (t.childFrames ?? []).forEach(walk); };
      if (frameTree) walk(frameTree);
      else if (frameTarget === this.targetId) throw new CdpError();
    }
    for (const [frameId, sessionId] of frames) {
      try {
        await visit((fn, arg, ms) => this.call(fn, arg, ms, frameId, sessionId));
      } catch (err) {
        if (!(err instanceof CdpError) || frameId === this.targetId || await this.#frameLives(frameId, sessionId)) throw err;
      }
    }
  }

  async #frameLives(frameId, sessionId) {
    if (!this.sessions.has(sessionId)) return false;
    const { frameTree } = await this.cdp.send('Page.getFrameTree', {}, sessionId);
    const has = (t) => t.frame.id === frameId || (t.childFrames ?? []).some(has);
    return has(frameTree);
  }
}

/**
 * What to do next, from what the page shows. Pure, so that tests can cover each case.
 * v: the answer of pageLogin('look'), with here: '' or why this is not the right page. sent: which values
 * went out. s: { since (the submit or the last new document), sinceClear (ms without a login box, or -1),
 * newDocument (since the submit), failed (an error page of the browser), status, pending, hasUser, hasCodes,
 * wantsSuccess, timing }.
 * Returns { fill: [...] }, { done: 'confirmed' | 'unconfirmed' }, { error } or { wait: true }.
 */
export function decide(v, sent, s) {
  const { stepMs, calmMs } = s.timing;
  const late = s.since > stepMs;
  const wait = { wait: true };
  if (s.failed) return { error: 'page_load_failed' };
  if (v.error) return { error: v.error };
  if (sent.password && s.wantsSuccess && v.success) return { done: 'confirmed' };

  if (!sent.user && !sent.password && !sent.code) {
    if (v.here) return s.since > calmMs * 2 ? { error: v.here } : wait;
    if (s.status >= 400) return { error: v.extraStep ? 'extra_step' : 'site_error' };
  }
  if (v.password && !sent.password) {
    if (v.here) return { error: v.here };
    const fill = [];
    if (v.user && !(sent.user && !v.userEmpty)) {
      if (s.hasUser) fill.push('user');
      else if (v.userEmpty) return { error: 'user_needed' };
    }
    fill.push('password');
    if (v.code) {
      if (!s.hasCodes) return { error: 'code_needed' };
      fill.push('code');
    }
    return { fill };
  }
  if (v.code && !sent.code && (sent.password || sent.user)) {
    if (v.here) return { error: v.here };
    return s.hasCodes ? { fill: ['code'] } : { error: 'code_needed' };
  }
  if (v.maybeCode && !sent.code && sent.password && s.hasCodes && !v.here) return { fill: ['code'] };
  if (v.user && !sent.user && !sent.password) {
    if (v.here) return { error: v.here };
    return s.hasUser ? { fill: ['user'] } : { error: 'user_needed' };
  }
  if (!sent.password) {
    if (!late) return wait;
    return { error: v.extraStep ? 'extra_step' : sent.user && v.user ? 'user_name_rejected' : 'login_form_not_found' };
  }

  // The password is out. A login box that is still there means no, after the site had time to answer.
  const answered = s.newDocument && s.since > calmMs && s.pending === 0;
  if (v.code) return answered || late ? { error: 'code_rejected' } : wait;
  // The box stays, with a CAPTCHA next to it: nobody can tell which of the two the site did not like.
  if (v.password) return answered || late ? { error: v.extraStep ? 'extra_step' : 'login_rejected' } : wait;
  if (s.newDocument && s.status >= 400 && !v.extraStep) return { error: [401, 403].includes(s.status) ? 'login_rejected' : 'site_error' };
  // A step that only a person can do: a CAPTCHA, "approve on your phone", a code by SMS or e-mail.
  const extra = v.extraStep || (v.maybeCode && !sent.code);
  if (s.wantsSuccess) return late ? { error: extra ? 'extra_step' : 'not_confirmed' } : wait;
  if (s.sinceClear > calmMs && (s.pending === 0 || late)) return extra ? { error: 'extra_step' } : { done: 'unconfirmed' };
  return wait;
}

/** Fills and submits until the site has answered. Returns { steps, confirmed }. */
export async function runLogin(page, req, timing = DEFAULT_TIMING) {
  const { url, selectors, values } = req;
  const sent = { user: false, password: false, code: false };
  const steps = [];
  const site = { protocol: url.protocol, hostname: url.hostname, port: url.port };
  await page.navigate(url.href, timing.loadMs);
  let submitAt = Date.now();
  let documentsAt = page.documents;
  let clearSince = 0;

  for (;;) {
    await page.settle(timing);
    const v = await page.look(selectors);
    if (!v) { await sleep(150); continue; }
    // The first value goes only to the exact page. The site itself leads from there to its next
    // step (nobody else can touch this browser), so a later step has to be on the same site only.
    const first = steps.length === 0;
    if (!v.error) v.here = pageError(v.href, url, first);
    const expect = first ? { ...site, pathname: url.pathname, href: v.href } : site;
    const box = v.password || v.code;
    if (box) clearSince = 0;
    else clearSince ||= Date.now();
    const next = decide(v, sent, {
      since: Date.now() - Math.max(submitAt, page.documentAt), sinceClear: clearSince ? Date.now() - clearSince : -1,
      newDocument: page.documents > documentsAt, failed: page.failed, status: page.status, pending: page.pendingRequests,
      hasUser: values.user !== '', hasCodes: values.codes.length > 0, wantsSuccess: Boolean(selectors.success), timing,
    });
    if (next.error) throw new LoginError(next.error);
    if (next.done) return { steps, confirmed: next.done === 'confirmed' };
    if (!next.fill) { await sleep(150); continue; }

    /** @type {Record<string, string>} */
    const fields = {};
    for (const f of next.fill) {
      if (f !== 'code') { fields[f] = values[f]; continue; }
      const c = pickCode(values.codes);
      if (!c) throw new LoginError('code_needed');
      if (c.waitMs) await sleep(c.waitMs + 50); // a timer can fire a moment early, and then there is no code yet
      fields.code = c.code ?? pickCode(values.codes)?.code ?? '';
      if (!fields.code) throw new LoginError('code_needed');
    }
    // Each value goes out one time only, also when the page moves on during the fill.
    for (const f of next.fill) sent[f] = true;
    steps.push(...next.fill);
    submitAt = Date.now();
    documentsAt = page.documents;
    clearSince = 0;
    const filled = await page.login('fill', { expect, selectors, fields });
    if (filled?.error) throw new LoginError(filled.error);
    if (filled) await submit(page, { expect: site, selectors }, documentsAt);
    submitAt = Date.now();
  }
}

/** The page's scripts may need a moment to enable the button. Some forms send themselves. */
async function submit(page, args, documentsAt) {
  for (let i = 0; i < 20; i++) {
    await sleep(150);
    if (page.documents > documentsAt) return;
    const r = await page.login('submit', args);
    if (!r || r.state === 'clicked') return;
    if (r.error) {
      if (page.documents > documentsAt) return;
      throw new LoginError(r.error);
    }
    if (r.state === 'enter') break;
  }
  const f = await page.login('focus', args);
  if (f?.ok) await page.pressEnter();
}

/** chrome://sandbox, read from the browser that will get the password. */
export async function checkSandbox(browser) {
  const tab = await openTab(browser.cdp, PageSession);
  try {
    await tab.send('Page.navigate', { url: 'chrome://sandbox/' });
    for (const end = Date.now() + 8000; Date.now() < end; await sleep(50)) {
      const status = await tab.call(sandboxStatus, null).catch((err) => {
        if (err instanceof CdpError) return '';
        throw err;
      });
      if (status === 'on') return;
      if (status === 'off') break;
    }
    throw new LoginError('sandbox_off');
  } finally {
    await tab.close();
  }
}

function sandboxStatus() {
  const { document, location } = /** @type {any} */ (globalThis);
  if (location.href !== 'chrome://sandbox/') return '';
  const t = document.body?.innerText ?? '';
  const yes = (name) => new RegExp(`${name}\\s+Yes`).test(t);
  if (/You are NOT adequately sandboxed/i.test(t)) return 'off';
  if (!/You are adequately sandboxed/i.test(t)) return '';
  return /Layer 1 Sandbox\s+Namespace/.test(t) && yes('PID namespaces') && yes('Network namespaces') && yes('Seccomp-BPF sandbox') ? 'on' : 'off';
}

/**
 * Ends everything in this browser but the login tab: pop-ups, and workers, whose memory outlives a page.
 * @param {LoginPage} page @param {{ workers: boolean, ms?: number }} o
 */
async function endOtherTargets(page, { workers, ms = 10_000 }) {
  for (const end = Date.now() + ms; ; await sleep(100)) {
    const { targetInfos } = await page.cdp.send('Target.getTargets');
    // Chrome has workers of its own (chrome-extension:), which hold nothing of a site and always run.
    const others = targetInfos.filter((t) => t.targetId !== page.targetId
      && (t.type === 'page' || (workers && !/^(chrome|devtools)[a-z-]*:/.test(t.url))));
    if (!others.length) return;
    if (Date.now() > end) throw new LoginError('check_incomplete');
    if (others.some((t) => t.type === 'service_worker')) await page.send('ServiceWorker.stopAllWorkers').catch(() => {});
    for (const t of others) {
      if (t.type !== 'service_worker') await page.cdp.send('Target.closeTarget', { targetId: t.targetId }).catch(() => {});
    }
  }
}

/**
 * Kills every page process of this browser. Old memory of such a process can hold the password: the
 * login page's own, and our search for it. The next page then gets a new process.
 */
async function endPageProcesses({ cdp }) {
  const list = async () => (await cdp.send('SystemInfo.getProcessInfo')).processInfo.filter((p) => p.type === 'renderer').map((p) => p.id);
  const old = await list();
  for (const pid of old) {
    if (!Number.isSafeInteger(pid) || pid < 2 || pid === process.pid) throw new LoginError('check_incomplete');
    // Chrome's own list is trusted: its page processes are not dumpable, so ProtectProc=invisible hides their /proc from this service.
    try { process.kill(pid, 'SIGKILL'); } catch { /* it has just ended, or it is still in the list below */ }
  }
  for (const end = Date.now() + 10_000; (await list()).some((pid) => old.includes(pid)); await sleep(20)) {
    if (Date.now() > end) throw new LoginError('check_incomplete');
  }
}

/**
 * The scripts of each page that was open when the password was typed can still hold it in a variable,
 * where no check can find it. So all of them end here: the tab goes to an empty page, pop-ups, workers
 * and all page processes end, and then the tab loads the site's last address again as a new page. The session has to
 * survive that, as it does when a person opens the site in a new tab: else `session_lost`.
 * @param {LoginPage} page
 */
export async function loadAgain(page, req, needles, timing) {
  const { url } = page;
  if (textHasPassword(url, needles)) throw new LoginError('password_exposed');
  await page.send('ServiceWorker.enable');
  // Pop-ups first: one with an "opener" could load a page of its own in the tab during the steps below.
  await endOtherTargets(page, { workers: false });
  // By way of an empty page: a load of the same address with a "#" part could keep the document.
  await page.navigate('about:blank', timing.loadMs);
  await page.waitForUrl('about:blank');
  const until = async (ready) => {
    for (const end = Date.now() + timing.stepMs; !ready(); await sleep(20)) {
      if (Date.now() > end) throw new LoginError('check_incomplete');
    }
  };
  await until(() => page.url === 'about:blank'); // its event is here too
  const empty = page.loaders.length;
  await endOtherTargets(page, { workers: true });
  await endPageProcesses(page);
  await page.send('Network.clearBrowserCache');
  // A plain GET: a real "reload" of the answer to a form would send the password again.
  const { loaderId } = await page.navigate(url, timing.loadMs);
  // No loader: the browser only moved inside an open document. Another loader: something else was
  // loaded after the empty page. Either way an old script could have reached the page.
  if (!loaderId) throw new LoginError('check_incomplete');
  await until(() => page.loaders.length > empty);
  if (page.loaders[empty] !== loaderId) throw new LoginError('check_incomplete');

  const start = Date.now();
  let boxSince = 0;
  let clearSince = 0;
  for (;; await sleep(150)) {
    await page.settle(timing);
    const v = await page.look(req.selectors);
    if (page.failed) throw new LoginError('page_load_failed');
    if (page.status >= 400) throw new LoginError('session_lost');
    const now = Date.now();
    const late = now - Math.max(start, page.documentAt) > timing.stepMs;
    if (now - start > 3 * timing.stepMs) throw new LoginError('session_lost');
    if (!v) continue;
    if (req.selectors.success) {
      if (v.success) return;
      if (late) throw new LoginError('session_lost');
      continue;
    }
    // A user name box alone can be a newsletter. It counts on the login page, or when it is marked.
    if (v.password || v.code || (v.user && (v.userMarked || !pageError(v.href, req.url, true)))) {
      clearSince = 0;
      boxSince ||= now;
      if (now - boxSince > timing.calmMs) throw new LoginError('session_lost');
    } else {
      boxSince = 0;
      clearSince ||= now;
      if (now - clearSince > timing.calmMs && (page.pendingRequests === 0 || late)) {
        if (v.extraStep) throw new LoginError('extra_step');
        return;
      }
    }
  }
}

/**
 * The whole job in one clean browser. When it returns:
 * - the browser is signed in, and the open page was loaded after the login. No page, pop-up or worker
 *   that was alive when the password was typed is left, so no variable of theirs holds it;
 * - the password was not found in what the sites stored or show now;
 * - no page process is left that had the password, or our search for it, in its memory;
 * - the history holds only the open page, and this code has let go of the tab.
 */
export async function loginInBrowser(browser, req, { timing = DEFAULT_TIMING, scanLimits = undefined, sandboxCheck = checkSandbox } = {}) {
  const { cdp } = browser;
  await sandboxCheck(browser);
  await cdp.send('Browser.setDownloadBehavior', { behavior: 'deny' });
  const needles = passwordNeedles(req.values.password);
  const page = await LoginPage.open(browser, needles);
  try {
    // Chrome's first, empty tab. On a busy machine it can need more than 10 seconds to close.
    await endOtherTargets(page, { workers: false, ms: timing.loadMs });
    const result = await runLogin(page, req, timing);
    await page.settle(timing);
    await loadAgain(page, req, needles, timing);
    await checkPasswordGone(page, needles, scanLimits);
    // The check brought the password into these page processes: once more a new page in a new process.
    await loadAgain(page, req, needles, timing);
    await checkFromOutside(page, needles);
    await page.send('Page.resetNavigationHistory');
    await endOtherTargets(page, { workers: false }); // a pop-up of the new page
    await cdp.send('Target.detachFromTarget', { sessionId: page.sessionId });
    return { ...result, targetId: page.targetId };
  } finally {
    page.stop();
    for (const list of Object.values(needles)) list.length = 0;
  }
}
