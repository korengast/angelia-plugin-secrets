// The server side of one WebSocket (RFC 6455) after its handshake: text messages, no extensions.
// Strict: a frame that is not exactly right ends the connection. Memory is bounded by maxBytes.
import { createHash } from 'node:crypto';
import { isTooCostlyJson } from './json-limit.mjs';

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const [CONTINUE, TEXT, CLOSE, PING, PONG] = [0, 1, 8, 9, 10];
const CLOSE_WAIT_MS = 1000;

/** The answer to a handshake, or null when the request is not a correct one. */
export function acceptKey(req) {
  const key = req.headers['sec-websocket-key'];
  if (req.method !== 'GET' || req.headers.upgrade?.toLowerCase() !== 'websocket' || req.headers['sec-websocket-version'] !== '13'
    || !/^[A-Za-z0-9+/]{22}==$/.test(key ?? '')) return null;
  return createHash('sha1').update(key + GUID).digest('base64');
}

export function frame(opcode, data) {
  const n = data.length;
  const head = Buffer.alloc(n < 126 ? 2 : n < 65536 ? 4 : 10);
  head[0] = 0x80 | opcode;
  if (n < 126) head[1] = n;
  else if (n < 65536) { head[1] = 126; head.writeUInt16BE(n, 2); } else { head[1] = 127; head.writeBigUInt64BE(BigInt(n), 2); }
  return Buffer.concat([head, data]);
}

export class WebSocketConnection {
  #socket;
  #maxBytes;
  #parts = [];
  #have = 0;
  #frame = null; // the head of the frame whose data is still coming
  #message = []; // the parts of a message in several frames
  #messageBytes = 0;
  #ended = false;
  /** @type {(text: string, bytes: number) => void} */
  onMessage = () => {};
  /** @type {(why: string) => void} the other side broke a rule: bad_message or message_too_large */
  onBad = () => {};
  /** An answer of this class had to wait: the other side does not read. */
  onSlow = () => {};

  constructor(socket, { maxBytes }) {
    this.#socket = socket;
    this.#maxBytes = maxBytes;
    socket.on('data', (d) => this.feed(d));
  }

  /** @param {Buffer} chunk */
  feed(chunk) {
    if (this.#ended || !chunk.length) return;
    this.#parts.push(chunk);
    this.#have += chunk.length;
    while (!this.#ended && this.#step());
  }

  #peek(n) {
    if (this.#have < n) return null;
    if (this.#parts[0].length < n) this.#parts = [Buffer.concat(this.#parts)];
    return this.#parts[0];
  }

  #take(n) {
    const all = this.#peek(n);
    const out = all.subarray(0, n);
    if (all.length === n) this.#parts.shift();
    else this.#parts[0] = all.subarray(n);
    this.#have -= n;
    return out;
  }

  #bad(why) {
    this.#ended = true;
    this.#parts = [];
    this.#message = [];
    this.onBad(why);
    return false;
  }

  /** One head or one body. false: more bytes are needed, or it ended. */
  #step() {
    if (!this.#frame) {
      const h = this.#peek(2);
      if (!h) return false;
      const [a, b] = h;
      const op = a & 15;
      const fin = (a & 0x80) !== 0;
      const short = b & 127;
      const control = op >= CLOSE;
      if ((a & 0x70) || !(b & 0x80) || ![CONTINUE, TEXT, CLOSE, PING, PONG].includes(op)) return this.#bad('bad_message');
      if (control && (!fin || short > 125)) return this.#bad('bad_message');
      if (!control && (op === CONTINUE) !== (this.#message.length > 0)) return this.#bad('bad_message');
      const extra = short === 126 ? 2 : short === 127 ? 8 : 0;
      const full = this.#peek(2 + extra + 4);
      if (!full) return false;
      const size = extra === 2 ? full.readUInt16BE(2) : extra === 8 ? Number(full.readBigUInt64BE(2)) : short;
      if (!control && this.#messageBytes + size > this.#maxBytes) return this.#bad('message_too_large');
      const head = this.#take(2 + extra + 4);
      this.#frame = { op, fin, size, mask: Buffer.from(head.subarray(2 + extra)) };
    }
    const { op, fin, size, mask } = this.#frame;
    if (this.#have < size) return false;
    const data = size ? Buffer.from(this.#take(size)) : Buffer.alloc(0);
    for (let i = 0; i < data.length; i++) data[i] ^= mask[i & 3];
    this.#frame = null;
    if (op === PING) { if (!this.#socket.write(frame(PONG, data))) this.onSlow(); }
    else if (op === CLOSE) this.end(1000, '');
    else if (op !== PONG) {
      this.#message.push(data);
      this.#messageBytes += size;
      if (this.#message.length > 10_000) return this.#bad('bad_message');
      if (fin) {
        const whole = Buffer.concat(this.#message);
        this.#message = [];
        this.#messageBytes = 0;
        if (isTooCostlyJson(whole)) return this.#bad('message_too_large');
        this.onMessage(whole.toString('utf8'), whole.length);
      }
    }
    return true;
  }

  /** false: the other side reads too slowly; wait for the socket's "drain". */
  send(text) { return this.#socket.writable ? this.#socket.write(frame(TEXT, Buffer.from(text, 'utf8'))) : true; }

  end(code, reason) {
    this.#ended = true;
    const data = Buffer.alloc(2 + Buffer.byteLength(reason));
    data.writeUInt16BE(code, 0);
    data.write(reason, 2);
    if (this.#socket.writable) this.#socket.end(frame(CLOSE, data));
    this.#socket.resume();
    setTimeout(() => this.#socket.destroy(), CLOSE_WAIT_MS).unref();
  }
}
