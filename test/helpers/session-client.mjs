// A raw client for the agent's socket: what a hostile agent can send, without Playwright in between.
import { randomBytes } from 'node:crypto';
import { request } from 'node:http';
import { frame } from '../../src/login-browser/websocket.mjs';

/** One plain HTTP request: [status, body as text]. */
export const ask = (socketPath, method, path) => new Promise((resolve, reject) => {
  const q = request({ socketPath, method, path, headers: { connection: 'close' } }, (r) => {
    const parts = [];
    r.on('data', (d) => parts.push(d)).on('end', () => resolve([r.statusCode, Buffer.concat(parts).toString()])).on('error', reject);
  });
  q.on('error', reject);
  q.end();
});

export function masked(opcode, data) {
  const plain = frame(opcode, data);
  const head = plain.subarray(0, plain.length - data.length);
  const mask = randomBytes(4);
  const body = Buffer.from(data);
  for (let i = 0; i < body.length; i++) body[i] ^= mask[i & 3];
  head[1] |= 0x80;
  return Buffer.concat([head, mask, body]);
}

/** Connects like a WebSocket client. Rejects with { status, reason } when the handshake is refused. */
export const connect = (socketPath, path) => new Promise((resolve, reject) => {
  const q = request({ socketPath, path, headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': randomBytes(16).toString('base64') } });
  q.on('error', reject);
  q.on('response', (r) => { r.resume(); reject(Object.assign(new Error(r.statusMessage), { status: r.statusCode, reason: r.statusMessage })); });
  q.on('upgrade', (_r, socket, head) => resolve(new RawClient(socket, head)));
  q.end();
});

export class RawClient {
  id = 0;
  events = [];
  text = ''; // everything that came, for a search
  #waiting = new Map();
  #buf = Buffer.alloc(0);
  constructor(socket, head) {
    this.socket = socket;
    this.ended = new Promise((r) => { this.sayEnded = r; });
    socket.on('error', () => {});
    socket.on('close', () => { this.sayEnded('gone'); for (const w of this.#waiting.values()) w({ error: { message: 'connection gone' } }); });
    socket.on('data', (d) => this.#feed(d));
    this.#feed(head);
  }
  #feed(d) {
    this.#buf = Buffer.concat([this.#buf, d]);
    for (;;) {
      const b = this.#buf;
      if (b.length < 2) return;
      const short = b[1] & 127;
      const at = short < 126 ? 2 : short === 126 ? 4 : 10;
      if (b.length < at) return;
      const n = short < 126 ? short : short === 126 ? b.readUInt16BE(2) : Number(b.readBigUInt64BE(2));
      if (b.length < at + n) return;
      const body = b.subarray(at, at + n);
      this.#buf = b.subarray(at + n);
      if ((b[0] & 15) === 8) { this.sayEnded(body.subarray(2).toString()); this.socket.end(); return; }
      if ((b[0] & 15) !== 1) continue;
      const t = body.toString();
      if (t.length < 1e6) this.text += t;
      const m = JSON.parse(t);
      if (m.id === undefined) this.events.push(m);
      else { this.#waiting.get(m.id)?.(m); this.#waiting.delete(m.id); }
    }
  }
  raw(data) { this.socket.write(data); }
  /** The whole answer: { result } or { error }. */
  call(method, params = {}, sessionId = undefined) {
    const id = ++this.id;
    return new Promise((r) => {
      this.#waiting.set(id, r);
      setTimeout(() => r({ error: { message: 'no answer in 60 seconds' } }), 60_000).unref();
      this.raw(masked(1, Buffer.from(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }))));
    });
  }
  async must(method, params, sessionId) {
    const m = await this.call(method, params, sessionId);
    if (m.error) throw new Error(`${method}: ${m.error.message}`);
    return m.result;
  }
  /** Attaches to the tabs as Playwright does. Returns the CDP session of the first tab. */
  async start() {
    await this.must('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
    await this.must('Target.getTargetInfo');
    const s = this.events.find((e) => e.method === 'Target.attachedToTarget' && e.params.targetInfo.type === 'page').params.sessionId;
    await this.must('Page.enable', {}, s);
    await this.must('Runtime.enable', {}, s);
    return s;
  }
  async js(sessionId, expression) {
    const r = await this.must('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId);
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }
  close() { this.socket.destroy(); }
}
