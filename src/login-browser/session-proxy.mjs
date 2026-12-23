// The agent's way to a signed-in browser: a second Unix socket, which only the agent's user may use.
//
// GET /session/<id> with a WebSocket upgrade: CDP for Playwright's connect_over_cdp,
// through the allowlist of cdp-filter.mjs. One client at a time.
// GET /session/<id> -> { ok: true, connected, expires_in_ms }
// GET /session/<id>/download/<guid> -> the bytes of one finished download, one time
// POST /session/<id>/close -> { ok: true }
// anything else, or a session that is gone -> { ok: false, error: <code> }
//
// A session gets here only after its login is done (LoginService's `attach`), so there is nothing to
// connect to before or during a login. No command of the agent goes to the connection of the login:
// each client gets a CDP session of its own, and all that hangs on it ends with it.
import { createReadStream, mkdirSync, rmSync } from 'node:fs';
import { lstat, readdir, statfs } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { pipeline } from 'node:stream';
import { EVENTS, checkCommand, cleanResult, isWebTarget, leftTheWeb } from './cdp-filter.mjs';
import { peerUid } from './service.mjs';
import { WebSocketConnection, acceptKey } from './websocket.mjs';

export const LIMITS = Object.freeze({
  messageBytes: 32 * 1024 * 1024, // one message, in either direction
  openCommands: 1000, // without an answer yet
  tabs: 20,
  stuckMs: 30_000, // a client that reads nothing for this long is cut off
  downloadBytes: 64 * 1024 * 1024, // each; downloads are in memory (tmpfs)
  allDownloadBytes: 128 * 1024 * 1024,
  downloads: 50,
  dirBytes: 400 * 1024 * 1024, // the whole folder of the browser: also what pages store. Or half of the free space, if that is less
  dirCheckMs: 2000,
});
const MB = 1024 * 1024;
const PAUSE_MS_FOR_MB = 50; // after a client's message over 1 MB, so that the other sessions get their turn. By size, not by cost: see json-limit.mjs
const ENTRY_BYTES = 4096; // a file or a folder takes memory too, also an empty one
const METHOD = /^[A-Z][A-Za-z]{1,30}\.[a-z][A-Za-z]{1,50}$/;
const GUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

/** The size of a folder with all its files and folders, as far as it can be read while the browser works in it. */
async function sizeOf(dir) {
  let total = 0;
  for (const e of await readdir(dir, { withFileTypes: true }).catch(() => [])) {
    const p = join(dir, e.name);
    total += ENTRY_BYTES;
    if (e.isDirectory()) total += await sizeOf(p);
    else if (e.isFile()) total += await lstat(p).then((s) => s.blocks * 512, () => 0);
  }
  return total;
}

/** The finished and running downloads of one session. Chrome writes them in a folder of the login user. */
class Downloads {
  /** @type {Map<string, { bytes: number, done: boolean }>} */
  #files = new Map();
  constructor(dir, limits, cancel) {
    this.dir = dir;
    this.limits = limits;
    this.cancel = cancel;
    mkdirSync(dir, { mode: 0o700 });
  }

  /** What the agent gets for a progress event: a download over the limit ends as "canceled". */
  progress(p) {
    if (!GUID.test(p.guid)) return p;
    const known = this.#files.get(p.guid) ?? { bytes: 0, done: false };
    known.bytes = p.receivedBytes ?? 0;
    this.#files.set(p.guid, known);
    const all = [...this.#files.values()].reduce((n, f) => n + f.bytes, 0);
    const over = known.bytes > this.limits.downloadBytes || all > this.limits.allDownloadBytes || this.#files.size > this.limits.downloads;
    if (p.state === 'canceled' || over) {
      if (p.state === 'inProgress') this.cancel(p.guid);
      this.forget(p.guid);
      return { ...p, state: 'canceled' };
    }
    known.done = p.state === 'completed';
    return p;
  }

  forget(guid) {
    this.#files.delete(guid);
    rmSync(join(this.dir, guid), { force: true });
  }

  /** Nobody follows them any more. The finished ones stay. */
  stopRunning() {
    for (const [guid, f] of this.#files) if (!f.done) { this.cancel(guid); this.forget(guid); }
  }

  take(guid) { return this.#files.get(guid)?.done ? join(this.dir, guid) : null; }
}

/** One connected client: its CDP session on the browser, and everything below that. */
class Client {
  /** CDP sessions of this client: id -> { parent, targetId, type }. The first one is the connection itself. */
  #sessions = new Map();
  #root = '';
  /** Commands without an answer yet. @type {Set<{ method: string, reply: (m: any) => void, sessionId: string, forget: () => void }>} */
  #open = new Set();
  #logged = new Set();
  #off = () => {};
  #stuck = null;
  /** Why the client's socket is not read now: slow (the client), full (the browser), big (a large message). */
  #holds = new Set();
  /** Why it ended, or ''. */
  ended = '';
  /** @type {WebSocketConnection | null} */
  ws = null;
  #started = Promise.resolve();

  constructor({ session, downloads, tabs, socket, limits, log, onEnd }) {
    this.session = session;
    this.downloads = downloads;
    this.tabs = tabs;
    this.socket = socket;
    this.limits = limits;
    this.log = log;
    this.onEnd = onEnd;
    this.cdp = session.cdp;
    socket.on('error', () => this.end('client_gone'));
    socket.on('end', () => this.end('client_gone')); // the HTTP server's sockets stay half open after this
    socket.on('close', () => this.end('client_gone'));
    socket.on('drain', () => {
      clearTimeout(this.#stuck);
      this.#stuck = null;
      this.cdp.resume();
      this.#release('slow');
    });
  }

  /** A message that breaks our code (JSON can be too deep to write again) ends this client, never the service. */
  #safely(job) {
    try { job(); } catch { this.end('bad_message'); }
  }

  #hold(why) { this.#holds.add(why); this.socket.pause(); }
  #release(why) {
    this.#holds.delete(why);
    if (!this.#holds.size) this.socket.resume();
  }

  /** The handshake is answered: from here on, read what the client sends. */
  open() {
    const ws = this.ws = new WebSocketConnection(this.socket, { maxBytes: this.limits.messageBytes });
    ws.onMessage = (raw, bytes) => {
      if (bytes > MB) {
        this.#hold('big');
        setTimeout(() => this.#release('big'), (bytes / MB) * PAUSE_MS_FOR_MB).unref();
      }
      this.#safely(() => this.#command(raw));
    };
    ws.onBad = (why) => this.end(why);
    ws.onSlow = () => this.#wait();
    this.socket.resume();
  }

  /** Has to be done before the handshake is answered. */
  start() { return (this.#started = this.#start()); }
  async #start() {
    const { sessionId } = await this.cdp.send('Target.attachToBrowserTarget');
    this.#root = sessionId;
    this.#sessions.set(sessionId, { parent: '', targetId: '', type: 'browser' });
    if (!this.ended) this.#off = this.cdp.on((m) => this.#safely(() => this.#event(m)));
  }

  #send(m) {
    if (!this.ended && this.ws && !this.ws.send(JSON.stringify(m))) this.#wait();
  }

  /**
   * The client does not read what it gets. Until it has caught up, take nothing more from the browser, and
   * nothing from the client either: each command, also a refused one, makes an answer that would pile up.
   */
  #wait() {
    if (this.ended || this.#stuck) return;
    this.cdp.pause();
    this.#hold('slow');
    this.#stuck = setTimeout(() => this.end('too_slow'), this.limits.stuckMs);
  }

  #command(raw) {
    if (this.ended) return;
    let q;
    try { q = JSON.parse(raw); } catch { this.end('bad_message'); return; }
    const { id, method, params, sessionId, ...rest } = q ?? {};
    if (!Number.isSafeInteger(id) || typeof method !== 'string' || (sessionId !== undefined && typeof sessionId !== 'string') || Object.keys(rest).length) {
      this.end('bad_message');
      return;
    }
    const echo = sessionId ? { id, sessionId } : { id };
    const target = sessionId || this.#root;
    // -32001: what Chrome says, and what Playwright ignores after a tab has closed.
    if (!this.#sessions.has(target) || sessionId === this.#root) { this.#send({ ...echo, error: { code: -32001, message: 'Session with given id not found.' } }); return; }
    const c = checkCommand(method, params, sessionId ? 'page' : 'browser');
    const refused = c.refused ?? this.#refuse(c, method, target);
    if (refused) {
      const name = METHOD.test(method) ? method : 'other';
      // Playwright detaches from workers that are already gone. That is not worth a line.
      if (c.rule?.own !== 'sessionId' && !this.#logged.has(name) && this.#logged.size < 50) { this.#logged.add(name); this.log(`refused ${name}`); }
      this.#send({ ...echo, error: { code: -32000, message: `Refused by the login browser: ${name}: ${refused}` } });
      return;
    }
    if (c.rule.download) c.params.downloadPath = this.downloads.dir;
    const reply = (m) => {
      this.#open.delete(command);
      if (m.closed) return; // the session ends, and says why
      this.#safely(() => this.#send({ ...echo, ...(m.error ? { error: { code: m.error.code, message: m.error.message } } : { result: cleanResult(method, m.result) }) }));
    };
    const command = { method, reply, sessionId: target, forget: () => {} };
    this.#open.add(command);
    command.forget = this.cdp.request(method, c.params, target, reply);
    // The browser reads slower than the client writes: stop reading the client.
    if (!this.#holds.has('full') && this.cdp.waitToWrite(() => this.#release('full'))) this.#hold('full');
  }

  /** The rules that depend on this session. @returns {string} */
  #refuse(c, method, target) {
    const { rule, params } = c;
    if (this.#open.size >= this.limits.openCommands) return 'too many commands without an answer';
    const all = [...this.#sessions.entries()];
    if (rule.own === 'targetId' && params.targetId !== undefined && !all.some(([, s]) => s.targetId === params.targetId)) return 'not a tab of this session';
    if (rule.own === 'sessionId' && !all.some(([id, s]) => id === params.sessionId && s.parent === target)) return 'not a session of this connection';
    if (rule.own && !params[rule.own] && method !== 'Target.getTargetInfo') return 'it needs a target';
    if (method === 'Target.createTarget' && this.tabs.size + [...this.#open].filter((x) => x.method === method).length >= this.limits.tabs) return 'too many tabs';
    return '';
  }

  #event({ method, params, sessionId }) {
    const from = this.#sessions.get(sessionId);
    if (!from || !Object.hasOwn(EVENTS, method)) return;
    let out = params;
    if (method === 'Target.attachedToTarget') {
      const info = params.targetInfo;
      const child = params.sessionId;
      if (!isWebTarget(info)) {
        // The agent never hears of it. It may be waiting for a debugger, so let it run.
        this.cdp.request('Runtime.runIfWaitingForDebugger', {}, child, () => {});
        this.cdp.request('Target.detachFromTarget', { sessionId: child }, sessionId, () => {});
        return;
      }
      this.#sessions.set(child, { parent: sessionId, targetId: info.targetId, type: info.type });
    } else if (method === 'Target.detachedFromTarget') {
      if (!this.#sessions.has(params.sessionId)) return;
      this.#forgetSession(params.sessionId);
    } else if (method === 'Browser.downloadProgress') out = this.downloads.progress(params);
    out = EVENTS[method](out);
    this.#send({ method, params: out, ...(sessionId === this.#root ? {} : { sessionId }) });
  }

  #forgetSession(id) {
    for (const [child, s] of this.#sessions) if (s.parent === id) this.#forgetSession(child);
    this.#sessions.delete(id);
    // Chrome does not answer the commands of a session that is gone.
    for (const c of this.#open) {
      if (c.sessionId !== id) continue;
      c.forget();
      c.reply({ error: { code: -32001, message: 'Session with given id not found.' } });
    }
  }

  async #letGo() {
    await this.#started;
    if (this.cdp.closed || !this.#root) return;
    await this.cdp.send('Target.detachFromTarget', { sessionId: this.#root });
    await this.cdp.send('Browser.setDownloadBehavior', { behavior: 'deny' });
  }

  /** Ends the connection, not the session. `why` goes to the client as the reason of the WebSocket. */
  end(why) {
    if (this.ended) return;
    this.ended = why;
    clearTimeout(this.#stuck);
    this.#off();
    for (const c of this.#open) c.forget();
    this.#open.clear();
    this.cdp.resume();
    this.downloads.stopRunning();
    this.ws?.end(4000, why);
    this.log(`disconnected ${why}`);
    // What this client left in the browser (scripts for new pages, waiting tabs) ends with its CDP session.
    // If that does not work, the next client must not get this browser.
    this.onEnd(this.#letGo().catch(() => this.session.close('internal')));
  }
}

/** The open sessions, and the HTTP server in front of them. */
export class SessionProxy {
  /** @type {Map<string, { session: import('./service.mjs').LoginSession, downloads: Downloads, tabs: Set<string>, client: Client | null, leaving: Promise<any> }>} */
  #open = new Map();
  /** Why the last sessions ended, so that a late client gets an answer that helps. */
  #ended = new Map();
  #limits;
  #log;

  /** @param {{ log?: (line: string) => void, limits?: Partial<typeof LIMITS> }} [o] */
  constructor({ log = () => {}, limits = {} } = {}) {
    this.#limits = { ...LIMITS, ...limits };
    this.#log = (line) => log(`session ${line}`);
  }

  /** LoginService's `attach`. @param {import('./service.mjs').LoginSession} session */
  async attach(session) {
    const { cdp } = session;
    cdp.maxMessageBytes = this.#limits.messageBytes;
    // Tabs are watched here, on the service's own connection: also pop-ups that no client has asked to see.
    /** @type {Set<string>} */
    const tabs = new Set();
    cdp.on(({ method, params, sessionId }) => {
      if (sessionId) return;
      if (leftTheWeb(method, params)) {
        this.#log('left_the_web');
        void session.close('left_the_web');
      } else if (method === 'Target.targetDestroyed') tabs.delete(params.targetId);
      else if (method === 'Target.targetCreated' && params.targetInfo.type === 'page') {
        const { targetId } = params.targetInfo;
        tabs.add(targetId);
        // Not at once: a page that opens a pop-up waits until the client has let the pop-up run. If it goes
        // before that, Chrome sometimes never answers the call that opened it.
        if (tabs.size > this.#limits.tabs) setTimeout(() => cdp.request('Target.closeTarget', { targetId }, undefined, () => {}), 250).unref();
      }
    });
    await cdp.send('Target.setDiscoverTargets', { discover: true });
    const { bavail, bsize } = await statfs(session.dir);
    const dirBytes = Math.min(this.#limits.dirBytes, (bavail * bsize) / 2);
    const cancel = (guid) => cdp.request('Browser.cancelDownload', { guid }, undefined, () => {});
    const s = { session, downloads: new Downloads(join(session.dir, 'downloads'), this.#limits, cancel), tabs, client: null, leaving: Promise.resolve() };
    this.#open.set(session.id, s);
    this.#log('open');
    // The folder is memory that all browsers share. No event of the browser is needed for this limit, but it
    // acts after the write.
    let measuring = false;
    const watch = setInterval(async () => {
      if (measuring) return;
      measuring = true;
      if (await sizeOf(session.dir) > dirBytes) await session.close('too_much_data');
      measuring = false;
    }, this.#limits.dirCheckMs);
    void session.closed.then((why) => {
      clearInterval(watch);
      this.#open.delete(session.id);
      this.#ended.set(session.id, why);
      if (this.#ended.size > 50) this.#ended.delete(this.#ended.keys().next().value);
      s.client?.end(why);
      this.#log(`end ${why}`);
    });
  }

  /** The session that a path names: { s, rest } or { error }. */
  find(url) {
    const m = /^\/session\/([0-9a-f]{32})(\/[a-z0-9/-]{1,80})?$/.exec(url ?? '');
    if (!m) return { error: 'not_found' };
    const s = this.#open.get(m[1]);
    return s ? { s, rest: m[2] ?? '' } : { error: this.#ended.has(m[1]) ? `session_${this.#ended.get(m[1])}` : 'no_session' };
  }

  /** The socket becomes a CDP connection. `accept` sends the answer of the handshake. Returns an error code or ''. */
  async connect(s, socket, accept) {
    if (s.client) return 'in_use';
    const endUse = s.session.use();
    const client = s.client = new Client({
      session: s.session, downloads: s.downloads, tabs: s.tabs, socket, limits: this.#limits, log: this.#log,
      onEnd: (left) => { s.leaving = left; s.client = null; endUse(); },
    });
    const before = s.leaving;
    socket.pause();
    try {
      await before; // the client before this one is really gone
      if (!client.ended) await client.start();
    } catch {
      client.end(s.session.cdp.closed ? 'browser_closed' : 'internal');
    }
    if (client.ended) return `session_${client.ended}`; // for a client that is gone, nobody reads this
    accept();
    client.open();
    this.#log('connected');
    return '';
  }
}

/**
 * The HTTP server of the agent's socket. `log` gets fixed words and refused method names only.
 * @param {{ proxy: SessionProxy, agentUid: number, log?: (line: string) => void, getPeerUid?: (s: any) => Promise<number> }} o
 */
export function createSessionServer({ proxy, agentUid, log = () => {}, getPeerUid = peerUid }) {
  // One peer check at a time: each starts a program, and a flood of connections must not take the machine.
  /** @type {Promise<any>} */
  let last = Promise.resolve();
  const isAgent = (socket) => (last = last.catch(() => {}).then(async () => !socket.destroyed && await getPeerUid(socket).catch(() => null) === agentUid));
  const status = (code) => (code === 'forbidden' ? 403 : code === 'in_use' ? 409 : code === 'bad_request' ? 400 : 404);
  const answer = (res, code, body) => {
    const raw = JSON.stringify(body);
    res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(raw), connection: 'close' });
    res.end(raw);
  };

  const server = createServer(async (req, res) => {
    const fail = (error) => { if (!res.destroyed) answer(res, status(error), { ok: false, error }); };
    try {
      if (!await isAgent(req.socket)) { log('session forbidden'); fail('forbidden'); return; }
      const { s, rest, error } = proxy.find(req.url);
      if (error) { fail(error); return; }
      if (req.method === 'POST' && rest === '/close') {
        await s.session.close('closed');
        answer(res, 200, { ok: true });
        return;
      }
      if (req.method !== 'GET') { fail('not_found'); return; }
      if (rest === '') {
        answer(res, 200, { ok: true, connected: s.client !== null, expires_in_ms: Math.max(0, s.session.expiresAt - Date.now()) });
        return;
      }
      const guid = /^\/download\/([0-9a-f-]{36})$/.exec(rest)?.[1];
      const file = guid && s.downloads.take(guid);
      if (!file) { fail('no_download'); return; }
      res.writeHead(200, { 'content-type': 'application/octet-stream', connection: 'close' });
      res.setTimeout(LIMITS.stuckMs, () => res.destroy());
      pipeline(createReadStream(file), res, (err) => { if (!err) s.downloads.forget(guid); });
    } catch {
      res.destroy();
    }
  });

  server.on('upgrade', async (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    // The code is also the reason text of the answer, because Playwright shows that.
    const fail = (error) => {
      const raw = JSON.stringify({ ok: false, error });
      if (socket.writable) socket.end(`HTTP/1.1 ${status(error)} ${error}\r\ncontent-type: application/json\r\ncontent-length: ${raw.length}\r\nconnection: close\r\n\r\n${raw}`);
    };
    try {
      if (!await isAgent(socket)) { log('session forbidden'); fail('forbidden'); return; }
      const key = acceptKey(req);
      // A client waits for the answer before it sends more.
      if (!key || head.length) { fail('bad_request'); return; }
      const { s, rest, error } = proxy.find(req.url);
      if (error || rest) { fail(error ?? 'not_found'); return; }
      const no = await proxy.connect(s, /** @type {any} */ (socket), () => socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ${key}\r\n\r\n`));
      if (no) fail(no);
    } catch {
      socket.destroy();
    }
  });
  server.maxConnections = 16;
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  return server;
}

