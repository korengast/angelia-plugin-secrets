// The login service: one Unix socket that only the broker's user may use, and the browsers behind it.
//
// POST /login the request of request.mjs -> { ok: true, confirmed, steps, browser: 'open'|'closed', session?, expires_in_ms? }
// or { ok: false, error: <code> }
// POST /check {} -> the machine's rules (system-check.mjs), then Chrome and its sandbox
//
// Nothing here gives an agent access to a browser. A signed-in browser goes to `attach` (see
// LoginSession), which is the filtered proxy of session-proxy.mjs; without `attach` it is closed
// right after the login.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { requireBrokerPython3 } from '../broker/security/python-path.mjs';
import { readJsonBody } from '../shared/http-transport.mjs';
import { checkChromeFiles } from './chrome-files.mjs';
import { launchChrome, sweepProfiles } from './chrome.mjs';
import { checkSandbox, loginInBrowser } from './login-flow.mjs';
import { LOGIN_MS, LoginError, errorCode, parseLoginRequest } from './request.mjs';

const MAX_BODY_BYTES = 64 * 1024;

setFlagsFromString('--expose-gc');
/** Node cannot overwrite a text. This gives back the memory of those that nobody uses any more. */
const collectGarbage = runInNewContext('gc');
setFlagsFromString('--no-expose-gc');

/**
 * A signed-in browser, as `attach` gets it. This is the only way to it.
 * - cdp: the browser's DevTools pipe, with no filter. The proxy that uses it owns the allowlist.
 * - targetId: the signed-in tab. No CDP session is attached to it.
 * - dir: the browser's private folder. It goes away with the browser.
 * - close(): kills the browser and removes its profile. It also happens at `expiresAt`, when the
 *   browser dies, when a new login needs the place, and when the service stops. `closed` resolves after it,
 *   with the reason: closed, expired, browser_closed, replaced or service_stopped.
 * - use(): say that a client works with the browser; it returns the function that ends this. A session
 *   without a client is idle, and the one that is idle for the longest time makes place for a new login.
 * @typedef {{ id: string, entry: string, cdp: import('./chrome.mjs').CdpPipe, targetId: string, dir: string,
 *   use: () => () => void, expiresAt: number, closed: Promise<string>, close: (reason?: string) => Promise<void> }} LoginSession
 */

export class LoginService {
  #opts;
  /** One entry for each browser, from before its start until its profile is gone. */
  #running = new Set();
  /** The open sessions among them. */
  #sessions = new Set();
  #stopped = false;

  /**
   * @param {{ chromeBin: string, workDir: string, attach?: ((s: LoginSession) => void | Promise<void>) | null,
   *   maxLogins?: number, maxSessions?: number, systemCheck?: () => Promise<void>, loginMs?: number, sessionMs?: number, launch?: Function, checkFiles?: Function,
   *   login?: Function, sandboxCheck?: (b: any) => Promise<void> }} opts
   */
  constructor(opts) {
    this.#opts = {
      // 3 browsers at most: that is what the unit's 2 GB can hold.
      attach: null, maxLogins: 1, maxSessions: 2, systemCheck: async () => {}, loginMs: LOGIN_MS, sessionMs: 30 * 60_000,
      launch: launchChrome, checkFiles: checkChromeFiles, login: loginInBrowser, sandboxCheck: checkSandbox, ...opts,
    };
    sweepProfiles(this.#opts.workDir);
  }

  get browsers() { return this.#running.size; }

  /**
   * Runs `job(browser, keep)` in a new browser and closes it, unless the job called `keep()` and did
   * well. The browser also closes at the time limit, on abort and on stop().
   */
  async #withBrowser(signal, job) {
    const { chromeBin, workDir, maxLogins, loginMs, launch, checkFiles } = this.#opts;
    if (this.#stopped || signal?.aborted) throw new LoginError('cancelled');
    if (this.#running.size - this.#sessions.size >= maxLogins) throw new LoginError('busy');
    let browser = null;
    let why = null; // set once: the reason that this browser has to end
    let starting = true;
    let closing = null;
    const run = {
      end: (code) => {
        why ??= code;
        return starting ? Promise.resolve() : run.close();
      },
      endedBy: '',
      close: (reason = 'closed') => {
        run.endedBy ||= reason;
        closing ??= Promise.resolve(browser?.close()).finally(() => {
          this.#running.delete(run);
          this.#sessions.delete(run);
        });
        return closing;
      },
      clients: 0,
      idleSince: 0,
    };
    this.#running.add(run);
    const onAbort = () => void run.end('cancelled');
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => void run.end('timeout'), loginMs);
    let kept = false;
    try {
      let bin;
      try { bin = checkFiles(chromeBin); } catch { throw new LoginError('chrome_unsafe'); }
      // An old profile can hold a signed-in session: no new login until it is gone.
      if (sweepProfiles(workDir) > 0) throw new LoginError('profile_left');
      browser = await launch({ bin, workDir });
      starting = false;
      if (why) throw new LoginError(why);
      const result = await job(browser, () => { kept = true; return run; });
      if (why) throw new LoginError(why);
      return result;
    } catch (err) {
      kept = false;
      throw why ? new LoginError(why) : err;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (!kept) await run.close();
    }
  }

  check(signal = undefined) {
    return this.#withBrowser(signal, async (browser) => {
      await this.#opts.systemCheck();
      await this.#opts.sandboxCheck(browser);
      return { ok: true };
    });
  }

  async login(body, signal = undefined) {
    const req = parseLoginRequest(body);
    const { attach, login, sandboxCheck, sessionMs, maxSessions } = this.#opts;
    if (attach && !this.#placeForSession(maxSessions)) throw new LoginError('busy');
    return this.#withBrowser(signal, async (browser, keep) => {
      const { steps, confirmed, targetId } = await login(browser, req, { sandboxCheck });
      // This function's variables live as long as the session: keep no value in them.
      req.values = { user: '', password: '', codes: [] };
      delete body.values;
      if (!attach) return { ok: true, confirmed, steps, browser: 'closed' };
      // Only now, so that a login that fails closes nobody's session.
      for (let place; (place = this.#placeForSession(maxSessions)) !== 'free'; await place.close('replaced')) {
        if (!place) throw new LoginError('busy');
      }
      const run = keep();
      run.idleSince = Date.now();
      this.#sessions.add(run);
      const timer = setTimeout(() => void run.close('expired'), sessionMs);
      const closed = browser.exited.then(async () => {
        clearTimeout(timer);
        await run.close('browser_closed');
        return run.endedBy;
      });
      const id = randomBytes(16).toString('hex');
      await attach({
        id, entry: req.entry, cdp: browser.cdp, targetId, dir: browser.dir, expiresAt: Date.now() + sessionMs, closed,
        use: () => {
          run.clients++;
          let ended = false;
          return () => {
            if (ended) return;
            ended = true;
            run.clients--;
            run.idleSince = Date.now();
          };
        },
        close: (reason) => run.close(reason),
      });
      return { ok: true, confirmed, steps, browser: 'open', session: id, expires_in_ms: sessionMs };
    });
  }

  /** 'free', the idle session that has to go first, or null when a client uses each of them. */
  #placeForSession(maxSessions) {
    if (this.#sessions.size < maxSessions) return 'free';
    return [...this.#sessions].filter((r) => r.clients === 0).sort((a, b) => a.idleSince - b.idleSince)[0] ?? null;
  }

  async stop() {
    this.#stopped = true;
    await Promise.all([...this.#running].map((r) => (this.#sessions.has(r) ? r.close('service_stopped') : r.end('cancelled'))));
    // A browser that was still starting closes by itself; systemd kills what is left after its time limit.
    while (this.#running.size) await new Promise((r) => setTimeout(r, 50));
  }
}

// The uid of the process at the other end of an accepted Unix socket. (peer-identity.mjs also
// needs the peer's /proc entry, which this unit's ProtectProc=invisible hides.)
const PEER_UID_PY = [
  'import os, socket, struct, sys',
  's = socket.socket(fileno=3)',
  'if sys.platform == "darwin":',
  '    print(struct.unpack("2I", s.getsockopt(0, 1, 76)[:8])[1])', // LOCAL_PEERCRED: version, uid (tests only)
  'else:',
  '    print(struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1])',
  // On macOS, libuv makes a socket "blocking" when it hands it to a child, for this process too. A client
  // that reads nothing could then stop this whole service in one write(). (Linux: it stays as it was.)
  'os.set_blocking(3, False)',
].join('\n');

/** @returns {Promise<number>} */
export function peerUid(socket) {
  const fd = socket?._handle?.fd;
  if (!Number.isInteger(fd) || fd < 0) return Promise.reject(new Error('no socket fd'));
  return new Promise((resolve, reject) => {
    const child = spawn(requireBrokerPython3(), ['-I', '-c', PEER_UID_PY], {
      env: { PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'ignore', fd], timeout: 5000, killSignal: 'SIGKILL',
    });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    child.once('error', reject);
    child.once('close', (code) => {
      if (code === 0 && /^[0-9]{1,10}\n$/.test(out)) resolve(Number(out));
      else reject(new Error('peer uid unavailable'));
    });
  });
}

/**
 * The HTTP server for the socket. `log` gets one line for each request: the kind, the fixed result
 * code and the time. No entry name, no URL, no value.
 * @param {{ service: LoginService, brokerUid: number, log?: (line: string) => void, getPeerUid?: (s: any) => Promise<number> }} o
 */
export function createLoginServer({ service, brokerUid, log = () => {}, getPeerUid = peerUid }) {
  const answer = (res, status, body) => {
    if (res.destroyed) return;
    const raw = JSON.stringify(body);
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(raw), connection: 'close' });
    res.end(raw);
  };
  const server = createServer(async (req, res) => {
    const start = Date.now();
    const kind = req.method === 'POST' && ['/login', '/check'].includes(req.url) ? req.url.slice(1) : 'other';
    let code = 'internal';
    try {
      // Before one byte of the body is read.
      const uid = await getPeerUid(req.socket).catch(() => null);
      if (uid === null || uid !== brokerUid) { code = 'forbidden'; answer(res, 403, { ok: false, error: code }); return; }
      if (kind === 'other') { code = 'not_found'; answer(res, 404, { ok: false, error: code }); return; }
      const body = await readJsonBody(req, { maxBytes: MAX_BODY_BYTES, wipe: true }).catch(() => { throw new LoginError('bad_request'); });
      // The broker went away: nobody waits for this login any more.
      const gone = new AbortController();
      res.once('close', () => { if (!res.writableFinished) gone.abort(); });
      const result = kind === 'login' ? await service.login(body, gone.signal) : await service.check(gone.signal);
      code = 'ok';
      answer(res, 200, result);
    } catch (err) {
      code = errorCode(err);
      answer(res, 200, { ok: false, error: code });
    } finally {
      log(`${kind} ${code} ${Date.now() - start}ms`);
      if (kind === 'login') setTimeout(collectGarbage, 500).unref();
    }
  });
  server.maxConnections = 16;
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  return server;
}
