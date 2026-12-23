import { DEFAULT_MAX_RESPONSE_BYTES, unixSocketJsonRequest } from '../shared/http-transport.mjs';

export class BrokerSocketClient {
  #socketPath;
  #timeoutMs;
  #maxResponseBytes;

  constructor({ socketPath, timeoutMs = 15_000, maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES }) {
    if (!socketPath || typeof socketPath !== 'string') {
      throw new Error('agent socketPath is required');
    }
    this.#socketPath = socketPath;
    this.#timeoutMs = timeoutMs;
    this.#maxResponseBytes = maxResponseBytes;
  }

  get socketPath() {
    return this.#socketPath;
  }

  // A connection accepted in the broker's start-up fence (or before it first saw the current
  // daemon process) is refused with "reconnect". Retry once, on a new connection.
  async request(method, path, body, opts = {}) {
    const res = await this.#requestOnce(method, path, body, opts);
    if (res?.status === 403 && /older than the current daemon process; reconnect/.test(String(res.json?.error ?? '')) && !opts.signal?.aborted) {
      await new Promise((r) => setTimeout(r, 50));
      return this.#requestOnce(method, path, body, opts);
    }
    return res;
  }

  #requestOnce(method, path, body, opts = {}) {
    // One connection per request: the broker's PID-reuse guard ties trust to the connection,
    // so a pooled socket refused once would stay refused.
    return unixSocketJsonRequest({
      socketPath: this.#socketPath,
      method,
      path,
      body,
      timeoutMs: opts.timeoutMs ?? this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
      signal: opts.signal,
      label: 'broker',
      timeoutMessage: 'secrets broker socket timed out',
    });
  }
}

export class InProcessBrokerClient {
  #core;

  constructor(brokerCore) {
    if (!brokerCore) throw new Error('brokerCore is required');
    this.#core = brokerCore;
  }

  async request(method, path, body) {
    return this.#core.handleAgentRequest(method, path, body);
  }
}
