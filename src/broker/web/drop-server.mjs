import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readJsonBody, sendHtmlBody, sendJsonBody } from '../../shared/http-transport.mjs';
import { decryptDropSubmission, isVaultPasswordKind } from '../drops.mjs';
import { zeroBuffer } from '../storage/vault.mjs';
import { renderDropPageHtml } from './drop-page.mjs';
import { logMetadataOnly } from '../security/fs-safe.mjs';

export const MAX_DROP_BODY_BYTES = 72 * 1024;
const CLOUDFLARE_HEADERS = ['cf-ray', 'cf-connecting-ip', 'cf-visitor', 'cf-ipcountry', 'cdn-loop'];

function securityHeaders(nonce, extra = {}) {
  return {
    'content-security-policy': [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      "base-uri 'none'",
    ].join('; '),
    'cache-control': 'no-store, no-cache, must-revalidate',
    pragma: 'no-cache',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
    'cross-origin-resource-policy': 'same-origin',
    'cross-origin-opener-policy': 'same-origin',
    ...extra,
  };
}

function sendJson(res, status, data, nonce, extraHeaders = {}) {
  sendJsonBody(res, status, securityHeaders(nonce, extraHeaders), data);
}

function sendHtml(res, status, html, nonce, method = 'GET') {
  sendHtmlBody(res, status, securityHeaders(nonce), html, { headOnly: method === 'HEAD' });
}

function readJsonDropBody(req, maxBytes = MAX_DROP_BODY_BYTES) {
  return readJsonBody(req, { maxBytes });
}

function hasCloudflareHeader(headers) {
  if (!headers || typeof headers !== 'object') return false;
  if (CLOUDFLARE_HEADERS.some((h) => headers[h] !== undefined)) return true;
  const cdnLoop = headers['cdn-loop'];
  if (typeof cdnLoop === 'string' && cdnLoop.toLowerCase().includes('cloudflare')) {
    return true;
  }
  return false;
}

export class DropServer {
  #dropStore;
  #tunnelManager;
  #audit;
  #onSubmit;
  #onThrottledAudit;
  #host;
  #port;
  #listeners = new Map();
  #acquiredDrops = new Map();
  #pendingReleaseIds = new Set();
  #lifecycleChain = Promise.resolve();
  #pendingIdleCloses = new Set();
  #idleCloseGraceMs;
  #shuttingDown = false;

  constructor({
    dropStore,
    tunnelManager = null,
    audit = null,
    onSubmit,
    onThrottledAudit = null,
    host = '127.0.0.1',
    port = 0,
    idleCloseGraceMs = 250,
  }) {
    if (!dropStore) throw new Error('dropStore is required');
    if (typeof onSubmit !== 'function') throw new Error('onSubmit handler is required');
    if (host !== '127.0.0.1') {
      throw new Error(`DropServer must bind strictly to 127.0.0.1 (got ${String(host)})`);
    }
    this.#dropStore = dropStore;
    this.#tunnelManager = tunnelManager;
    this.#audit = audit;
    this.#onSubmit = onSubmit;
    this.#onThrottledAudit = onThrottledAudit;
    this.#host = host;
    this.#port = port;
    this.#idleCloseGraceMs = Number.isInteger(idleCloseGraceMs) && idleCloseGraceMs >= 0 ? idleCloseGraceMs : 250;
  }

  get isListening() {
    for (const listener of this.#listeners.values()) {
      if (listener.server?.listening) return true;
    }
    return false;
  }

  get port() {
    if (this.#listeners.has('localhost')) {
      return this.#listeners.get('localhost').boundPort;
    }
    const first = this.#listeners.values().next().value;
    return first ? first.boundPort : null;
  }

  portForTransport(transport) {
    return this.#listeners.get(transport)?.boundPort ?? null;
  }

  #runSerialized(fn) {
    const next = this.#lifecycleChain.then(fn, fn);
    this.#lifecycleChain = next.catch(() => {});
    return next;
  }

  #loopbackHosts(boundPort) {
    if (!boundPort) return [];
    const out = [`127.0.0.1:${boundPort}`, `localhost:${boundPort}`, `[::1]:${boundPort}`];
    if (boundPort === 80 || boundPort === 443) {
      out.push('127.0.0.1', 'localhost', '[::1]');
    }
    return out;
  }

  #isAllowedHost(hostHeader, listener) {
    if (typeof hostHeader !== 'string' || !hostHeader.trim()) return false;
    const h = hostHeader.trim().toLowerCase();
    const allowed = new Set(this.#loopbackHosts(listener.boundPort));
    for (const activeHost of this.#dropStore.getActiveAllowedHosts(listener.transport)) {
      allowed.add(activeHost);
    }
    if (this.#tunnelManager?.getActiveHosts) {
      for (const tunnelHost of this.#tunnelManager.getActiveHosts(listener.transport)) {
        allowed.add(String(tunnelHost).trim().toLowerCase());
      }
    }
    return allowed.has(h);
  }

  async #ensureListenerStarted(transport) {
    const existing = this.#listeners.get(transport);
    if (existing?.server?.listening) return existing.boundPort;
    const listener = {
      transport,
      server: null,
      boundPort: null,
      inFlightSubmits: 0,
    };
    const srv = createServer((req, res) => {
      void this.#handle(req, res, listener).catch((err) => {
        if (res.headersSent || res.destroyed) return;
        const nonce = randomBytes(16).toString('hex');
        const status = err?.status ?? 500;
        if (status >= 500) logMetadataOnly('drop-server', 'handler-failed', err);
        const msg = status >= 500 ? 'internal error' : (err?.message || 'request error');
        sendJson(res, status, { ok: false, error: msg }, nonce, { connection: 'close' });
      });
    });
    srv.headersTimeout = 10_000;
    srv.requestTimeout = 30_000;
    srv.keepAliveTimeout = 2_000;

    await new Promise(/** @param {(value?: any) => void} resolveStart */ (resolveStart, rejectStart) => {
      if (this.#listeners.size > 0 && this.#port !== 0) {
        rejectStart(new Error('fixed DropServer port cannot be shared across multiple transports; configure port 0'));
        return;
      }
      srv.once('error', rejectStart);
      srv.listen(this.#port, this.#host, () => {
        const addr = srv.address();
        listener.server = srv;
        listener.boundPort = typeof addr === 'object' && addr ? addr.port : this.#port;
        this.#listeners.set(transport, listener);
        resolveStart();
      });
    });
    return listener.boundPort;
  }

  #hasAcquiredDropsForTransport(transport) {
    for (const entry of this.#acquiredDrops.values()) {
      const entryTransport = typeof entry === 'string' ? entry : entry?.transport;
      if (entryTransport === transport) return true;
    }
    return false;
  }

  async #stopListenerIfIdle(transport, { forceConnections = false } = {}) {
    const listener = this.#listeners.get(transport);
    const inFlight = listener?.inFlightSubmits ?? 0;
    if (!forceConnections && (this.#dropStore.activeCountForTransport(transport) > 0 || inFlight > 0)) {
      return false;
    }
    for (const [id, acquired] of Array.from(this.#acquiredDrops.entries())) {
      const entryTransport = typeof acquired === 'string' ? acquired : acquired?.transport;
      if (entryTransport !== transport) continue;
      this.#acquiredDrops.delete(id);
      this.#pendingReleaseIds.delete(id);
      const releaseTarget = typeof acquired === 'string' ? acquired : (acquired?.handle ?? acquired?.transport);
      try {
        await this.#tunnelManager?.release?.(releaseTarget);
      } catch {
        // Ignore tunnel teardown errors during idle close.
      }
    }
    if (
      !forceConnections &&
      (this.#dropStore.activeCountForTransport(transport) > 0 ||
        (listener?.inFlightSubmits ?? 0) > 0 ||
        this.#hasAcquiredDropsForTransport(transport))
    ) {
      return false;
    }
    if (listener?.server) {
      this.#listeners.delete(transport);
      const srv = listener.server;
      listener.server = null;
      listener.boundPort = null;
      await new Promise(/** @param {(value?: any) => void} resolveClose */ (resolveClose) => {
        let done = false;
        let forceTimer = null;
        let hardTimer = null;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(forceTimer);
          clearTimeout(hardTimer);
          resolveClose();
        };
        srv.close(finish);
        if (forceConnections) {
          srv.closeAllConnections?.();
        } else {
          srv.closeIdleConnections?.();
        }
        forceTimer = setTimeout(() => {
          srv.closeAllConnections?.();
        }, forceConnections ? 50 : this.#idleCloseGraceMs);
        forceTimer.unref?.();
        hardTimer = setTimeout(finish, forceConnections ? 300 : this.#idleCloseGraceMs + 500);
        hardTimer.unref?.();
      });
    }
    return true;
  }

  async #stopServerIfIdle({ forceConnections = false } = {}) {
    const transports = new Set(this.#listeners.keys());
    for (const acquired of this.#acquiredDrops.values()) {
      const entryTransport = typeof acquired === 'string' ? acquired : acquired?.transport;
      if (entryTransport) transports.add(entryTransport);
    }
    let allStopped = true;
    for (const transport of transports) {
      const stopped = await this.#stopListenerIfIdle(transport, { forceConnections });
      if (!stopped) allStopped = false;
    }
    if (forceConnections) {
      this.#pendingReleaseIds.clear();
    }
    return allStopped;
  }

  handleDropInactive(drop) {
    if (this.#shuttingDown || !drop) return;
    if (!drop.inactive && this.#dropStore.getById(drop.id) !== null) return;
    this.#pendingReleaseIds.add(drop.id);
    this.#scheduleReconcile();
  }

  handleTransportDied(transport, generation = null) {
    if (this.#shuttingDown) return;
    let removed = false;
    for (const [id, entry] of Array.from(this.#acquiredDrops.entries())) {
      const entryTransport = typeof entry === 'string' ? entry : entry?.transport;
      const entryGen = typeof entry === 'string' ? null : (entry?.handle?.generation ?? null);
      if (entryTransport === transport && (generation === null || entryGen === generation)) {
        this.#acquiredDrops.delete(id);
        this.#pendingReleaseIds.delete(id);
        removed = true;
      }
    }
    if (removed) {
      this.#emitThrottledAudit('drop-tunnel:died', {
        op: 'drop-tunnel',
        caller: 'tunnel-manager',
        target: String(transport || ''),
        verdict: 'died',
        detail: `tunnel exited unexpectedly (generation=${generation ?? 'unknown'})`,
      });
    }
    this.#scheduleReconcile();
  }

  #scheduleReconcile() {
    if (this.#shuttingDown) return;
    const task = this.#runSerialized(async () => {
      await this.#reconcileTransportsAndIdle();
    });
    this.#pendingIdleCloses.add(task);
    void task.finally(() => {
      this.#pendingIdleCloses.delete(task);
    });
  }

  async #reconcileTransportsAndIdle() {
    for (const id of Array.from(this.#pendingReleaseIds)) {
      this.#pendingReleaseIds.delete(id);
      if (this.#dropStore.getById(id) !== null) {
        continue;
      }
      const acquired = this.#acquiredDrops.get(id);
      if (!acquired) continue;
      const entryTransport = typeof acquired === 'string' ? acquired : acquired?.transport;
      if (entryTransport && (this.#listeners.get(entryTransport)?.inFlightSubmits ?? 0) > 0) {
        this.#pendingReleaseIds.add(id);
        continue;
      }
      this.#acquiredDrops.delete(id);
      const releaseTarget = typeof acquired === 'string' ? acquired : (acquired.handle ?? acquired.transport);
      try {
        await this.#tunnelManager?.release?.(releaseTarget);
      } catch {
        // Ignore tunnel teardown error on drop expiry/cancel.
      }
    }
    await this.#stopServerIfIdle();
  }

  async waitForIdle() {
    await this.#lifecycleChain;
    if (this.#pendingIdleCloses.size > 0) {
      await Promise.allSettled(Array.from(this.#pendingIdleCloses));
    }
  }

  async openDropTransport(dropRecord, transport) {
    return this.#runSerialized(async () => {
      const localPort = await this.#ensureListenerStarted(transport);
      const loopback = this.#loopbackHosts(localPort);
      let baseUrl = `http://127.0.0.1:${localPort}`;
      let allowedHosts = [...loopback];
      let acquiredHere = false;

      if (transport !== 'localhost') {
        if (!this.#tunnelManager || typeof this.#tunnelManager.acquire !== 'function') {
          this.#dropStore.cancel(dropRecord.id);
          await this.#stopListenerIfIdle(transport);
          const err = new Error(`transport "${transport}" is unavailable (no TunnelManager configured)`);
          err.status = 502;
          throw err;
        }
        let acquiredHandle = transport;
        try {
          const tInfo = await this.#tunnelManager.acquire(transport, localPort);
          acquiredHandle = tInfo?.handle ?? transport;
          acquiredHere = true;
          this.#acquiredDrops.set(dropRecord.id, { transport, handle: acquiredHandle });
          if (dropRecord.inactive || this.#dropStore.getById(dropRecord.id) === null) {
            this.#acquiredDrops.delete(dropRecord.id);
            await this.#tunnelManager.release?.(acquiredHandle);
            const err = new Error('drop became inactive before transport finished starting');
            err.status = 409;
            throw err;
          }
          baseUrl = tInfo.baseUrl;
          const tunnelHosts = Array.isArray(tInfo.allowedHosts) ? tInfo.allowedHosts : [];
          // Include loopback hosts alongside resolved tunnel host for local health/test calls on this dedicated transport listener.
          allowedHosts = Array.from(new Set([...tunnelHosts, ...loopback]));
        } catch (err) {
          if (acquiredHere && this.#acquiredDrops.has(dropRecord.id)) {
            this.#acquiredDrops.delete(dropRecord.id);
            try { await this.#tunnelManager.release?.(acquiredHandle); } catch { /* ignore */ }
          }
          this.#dropStore.cancel(dropRecord.id);
          await this.#reconcileTransportsAndIdle();
          const wrapped = new Error(`failed to start ${transport} drop transport: ${err?.message || String(err)}`);
          wrapped.status = err?.status ?? 502;
          throw wrapped;
        }
      }

      this.#dropStore.setAllowedHosts(dropRecord.id, allowedHosts);
      return {
        url: `${baseUrl}/d/${dropRecord.dropId}${dropRecord.fragment}`,
        baseUrl,
        allowedHosts,
      };
    });
  }

  async shutdown() {
    this.#shuttingDown = true;
    try {
      this.#dropStore.shutdown();
      for (const listener of this.#listeners.values()) {
        listener.server?.closeAllConnections?.();
      }
      await this.#runSerialized(async () => {
        await this.#stopServerIfIdle({ forceConnections: true });
        await this.#tunnelManager?.stopAll?.();
      });
    } finally {
      this.#shuttingDown = false;
    }
  }

  #emitThrottledAudit(bucketKey, entry) {
    if (typeof this.#onThrottledAudit === 'function') {
      this.#onThrottledAudit(bucketKey, entry);
      return;
    }
    try {
      this.#audit?.record(entry, { nonCritical: true });
    } catch (err) {
      // Never crash HTTP handler on non-critical audit error.
      logMetadataOnly('drop-server', 'audit-failed', err);
    }
  }

  async #handle(req, res, listener) {
    const listenerTransport = listener.transport;
    const nonce = randomBytes(16).toString('hex');
    const hostHeader = typeof req.headers.host === 'string' ? req.headers.host.trim().toLowerCase() : '';
    if (!this.#isAllowedHost(hostHeader, listener)) {
      return sendJson(res, 403, { ok: false, error: 'disallowed Host header' }, nonce, { connection: 'close' });
    }

    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const method = String(req.method || 'GET').toUpperCase();

    if (method === 'GET' && url.pathname === '/healthz') {
      return sendJson(res, 200, { ok: true }, nonce);
    }

    const getMatch = /^\/d\/([0-9a-f]{64})$/.exec(url.pathname);
    if ((method === 'GET' || method === 'HEAD') && getMatch) {
      if (listenerTransport === 'cloudflared' && !this.#dropStore.hasActiveForTransport('cloudflared')) {
        return sendJson(
          res,
          403,
          { ok: false, error: 'forbidden over Cloudflare when no cloudflared drop is active' },
          nonce,
          { connection: 'close' },
        );
      }
      if (listenerTransport !== 'cloudflared' && hasCloudflareHeader(req.headers)) {
        return sendJson(
          res,
          403,
          { ok: false, error: 'forbidden Cloudflare headers on non-cloudflared drop listener' },
          nonce,
          { connection: 'close' },
        );
      }
      return sendHtml(res, 200, renderDropPageHtml(getMatch[1], nonce), nonce, method);
    }

    const postMatch = /^\/d\/([0-9a-f]{64})\/submit$/.exec(url.pathname);
    if (method === 'POST' && postMatch) {
      const fetchSite = typeof req.headers['sec-fetch-site'] === 'string'
        ? req.headers['sec-fetch-site'].trim().toLowerCase()
        : '';
      if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
        return sendJson(res, 403, { ok: false, error: 'cross-site drop submission forbidden' }, nonce, { connection: 'close' });
      }
      const ct = typeof req.headers['content-type'] === 'string' ? req.headers['content-type'].toLowerCase() : '';
      if (!ct.startsWith('application/json')) {
        return sendJson(res, 415, { ok: false, error: 'content-type must be application/json' }, nonce, { connection: 'close' });
      }
      const rawContentLength = req.headers['content-length'];
      if (rawContentLength !== undefined) {
        const clStr = String(rawContentLength).trim();
        if (!/^\d+$/.test(clStr)) {
          return sendJson(res, 400, { ok: false, error: 'invalid content-length header' }, nonce, { connection: 'close' });
        }
        const clBytes = Number.parseInt(clStr, 10);
        if (!Number.isSafeInteger(clBytes) || clBytes > MAX_DROP_BODY_BYTES) {
          return sendJson(
            res,
            413,
            { ok: false, error: `request body exceeds ${MAX_DROP_BODY_BYTES} bytes` },
            nonce,
            { connection: 'close' },
          );
        }
      }

      let body;
      try {
        body = await readJsonDropBody(req, MAX_DROP_BODY_BYTES);
      } catch (bodyErr) {
        return sendJson(
          res,
          bodyErr?.status ?? 400,
          { ok: false, error: bodyErr?.message || 'invalid request body' },
          nonce,
          { connection: 'close' },
        );
      }
      const drop = this.#dropStore.getByDropId(postMatch[1]);
      if (!drop) {
        this.#emitThrottledAudit('drop-submit:not-found', {
          op: 'drop-submit',
          caller: 'drop-web',
          verdict: 'not_found',
        });
        return sendJson(res, 404, { ok: false, error: 'drop link not found, already used, or expired' }, nonce, { connection: 'close' });
      }

      if (drop.transport !== listenerTransport) {
        this.#emitThrottledAudit('drop-submit:wrong-listener', {
          op: 'drop-submit',
          caller: 'drop-web',
          target: drop.target,
          verdict: 'denied',
          detail: `listener=${listenerTransport} dropTransport=${drop.transport}`,
        });
        return sendJson(res, 403, { ok: false, error: 'drop cannot be submitted on this transport listener' }, nonce, { connection: 'close' });
      }
      if (!drop.allowedHosts.has(hostHeader)) {
        this.#emitThrottledAudit('drop-submit:wrong-host', {
          op: 'drop-submit',
          caller: 'drop-web',
          target: drop.target,
          verdict: 'denied',
          detail: 'host header mismatch for drop transport',
        });
        return sendJson(res, 403, { ok: false, error: 'drop cannot be submitted on this transport host' }, nonce, { connection: 'close' });
      }
      if (drop.transport !== 'cloudflared' && hasCloudflareHeader(req.headers)) {
        this.#emitThrottledAudit('drop-submit:cf-forbidden', {
          op: 'drop-submit',
          caller: 'drop-web',
          target: drop.target,
          verdict: 'denied',
          detail: 'cloudflare headers rejected for non-cloudflared drop',
        });
        return sendJson(res, 403, { ok: false, error: 'this drop cannot be submitted via Cloudflare' }, nonce, { connection: 'close' });
      }

      const backoff = this.#dropStore.checkBackoff(drop);
      if (backoff.blocked) {
        const retrySec = Math.max(1, Math.ceil(backoff.retryAfterMs / 1000));
        return sendJson(
          res,
          429,
          { ok: false, error: `too many invalid attempts; retry in ${retrySec}s`, retryAfterSeconds: retrySec },
          nonce,
          { 'retry-after': String(retrySec), connection: 'close' },
        );
      }

      if (!this.#dropStore.beginConsume(drop)) {
        return sendJson(res, 409, { ok: false, error: 'drop submission already in progress' }, nonce, { connection: 'close' });
      }

      listener.inFlightSubmits += 1;
      let submitFinished = false;
      const releaseInFlight = () => {
        if (submitFinished) return;
        submitFinished = true;
        listener.inFlightSubmits = Math.max(0, listener.inFlightSubmits - 1);
        if (drop.inactive) {
          this.handleDropInactive(drop);
        } else {
          this.#scheduleReconcile();
        }
      };
      res.once('close', releaseInFlight);
      res.once('finish', releaseInFlight);

      try {
        let decrypted;
        try {
          decrypted = decryptDropSubmission(drop, body);
        } catch (err) {
          this.#dropStore.abortConsume(drop);
          if (err?.preProofError) {
            if (backoff.malformedBlocked) {
              const malRetrySec = Math.max(1, Math.ceil(backoff.malformedRetryAfterMs / 1000));
              return sendJson(
                res,
                429,
                { ok: false, error: `too many malformed attempts; retry in ${malRetrySec}s`, retryAfterSeconds: malRetrySec },
                nonce,
                { 'retry-after': String(malRetrySec), connection: 'close' },
              );
            }
            this.#dropStore.recordMalformed(drop);
            this.#emitThrottledAudit('drop-submit:malformed', {
              op: 'drop-submit',
              caller: 'drop-web',
              target: drop.target,
              verdict: 'malformed',
              detail: err.message,
            });
            return sendJson(
              res,
              400,
              { ok: false, error: err.message },
              nonce,
              { connection: 'close' },
            );
          }
          if (err?.postAuthValidation) {
            // Proof and decryption passed: the sender holds the link and mistyped a login field.
            // Not a failed proof, so the drop is not burned; the malformed back-off limits retries.
            if (backoff.malformedBlocked) {
              const retrySec = Math.max(1, Math.ceil(backoff.malformedRetryAfterMs / 1000));
              return sendJson(
                res,
                429,
                { ok: false, error: `too many invalid attempts; retry in ${retrySec}s`, retryAfterSeconds: retrySec },
                nonce,
                { 'retry-after': String(retrySec), connection: 'close' },
              );
            }
            this.#dropStore.recordMalformed(drop);
            this.#emitThrottledAudit('drop-submit:invalid-field', {
              op: 'drop-submit',
              caller: 'drop-web',
              target: drop.target,
              verdict: 'invalid-field',
              detail: err.message,
            });
            return sendJson(res, 422, { ok: false, error: err.message }, nonce, { connection: 'close' });
          }
          if (err?.badProof) {
            // The sender has the path of the link and not its secret part, so he must not be able to end the drop or to
            // slow its owner down: only the next wrong proof has to wait.
            if (backoff.malformedBlocked) {
              const retrySec = Math.max(1, Math.ceil(backoff.malformedRetryAfterMs / 1000));
              return sendJson(
                res,
                429,
                { ok: false, error: `too many invalid attempts; retry in ${retrySec}s`, retryAfterSeconds: retrySec },
                nonce,
                { 'retry-after': String(retrySec), connection: 'close' },
              );
            }
            this.#dropStore.recordMalformed(drop);
            this.#emitThrottledAudit('drop-submit:bad-proof', {
              op: 'drop-submit',
              caller: 'drop-web',
              target: drop.target,
              verdict: 'rejected',
              detail: err.message,
            });
            return sendJson(res, 403, { ok: false, error: err.message }, nonce, { connection: 'close' });
          }
          const failRes = this.#dropStore.recordFailure(drop);
          if (failRes.burned) {
            try {
              this.#audit?.record(
                {
                  op: 'drop-burned',
                  caller: 'drop-web',
                  target: drop.target,
                  verdict: 'burned',
                  detail: `burned after ${failRes.failures} invalid attempts`,
                },
                { nonCritical: true },
              );
            } catch (err) {
              // Best-effort security audit record.
              logMetadataOnly('drop-server', 'drop-burned-audit-failed', err);
            }
            return sendJson(res, 410, { ok: false, error: 'drop invalidated after repeated failed attempts' }, nonce, { connection: 'close' });
          }
          this.#emitThrottledAudit('drop-submit:bad-content', {
            op: 'drop-submit',
            caller: 'drop-web',
            target: drop.target,
            verdict: 'rejected',
            detail: err.message,
          });
          return sendJson(
            res,
            403,
            { ok: false, error: err.message, attemptsRemaining: failRes.attemptsRemaining ?? 0 },
            nonce,
            { connection: 'close' },
          );
        }

        if (isVaultPasswordKind(drop.kind)) {
          let submitRes;
          try {
            if (drop.transport === 'tailscale' && typeof this.#tunnelManager?.verifyNotFunneled === 'function') {
              try {
                await this.#tunnelManager.verifyNotFunneled('tailscale');
              } catch (funnelErr) {
                this.#dropStore.abortConsume(drop);
                this.#emitThrottledAudit('drop-unlock:funnel-refused', {
                  op: `drop-${drop.kind}`,
                  caller: 'drop-web',
                  target: 'vault',
                  verdict: 'denied',
                  detail: funnelErr?.message || 'tailscale funnel verification failed',
                });
                return sendJson(
                  res,
                  403,
                  { ok: false, error: funnelErr?.message || 'refusing unlock: Tailscale Funnel must not be enabled' },
                  nonce,
                  { connection: 'close' },
                );
              }
            }
            if (drop.inactive) {
              return sendJson(
                res,
                410,
                { ok: false, error: 'unlock drop was cancelled or expired before completion' },
                nonce,
                { connection: 'close' },
              );
            }
            submitRes = await this.#onSubmit(drop, decrypted);
          } finally {
            zeroBuffer(decrypted.secretBuf);
            zeroBuffer(decrypted.otpBuf);
          }
          if (submitRes?.invalidPassphrase) {
            this.#dropStore.abortConsume(drop);
            const failRes = this.#dropStore.recordFailure(drop);
            if (failRes.burned) {
              try {
                this.#audit?.record(
                  {
                    op: 'drop-burned',
                    caller: 'drop-web',
                    target: drop.target,
                    verdict: 'burned',
                    detail: `${drop.kind} burned after ${failRes.failures} invalid attempts`,
                  },
                  { nonCritical: true },
                );
              } catch (err) {
                // Best-effort security audit record.
                logMetadataOnly('drop-server', 'drop-burned-audit-failed', err);
              }
              return sendJson(res, 410, { ok: false, error: 'unlock drop invalidated after repeated invalid passphrases' }, nonce, { connection: 'close' });
            }
            return sendJson(
              res,
              403,
              {
                ok: false,
                error: submitRes.json?.error || 'invalid vault passphrase',
                ...(submitRes.unverifiedBootstrap ? { unverifiedBootstrap: true } : {}),
              },
              nonce,
              { connection: 'close' },
            );
          }
          if (submitRes?.ok) {
            this.#dropStore.completeConsume(drop);
            return sendJson(res, submitRes.status ?? 200, submitRes.json ?? { ok: true, status: 'unlocked' }, nonce, { connection: 'close' });
          }
          this.#dropStore.abortConsume(drop);
          return sendJson(
            res,
            submitRes?.status ?? 500,
            submitRes?.json ?? { ok: false, error: submitRes?.error || 'unlock failed' },
            nonce,
            { connection: 'close' },
          );
        }

        // Single-use guarantee for set & once drops: verify Tailscale Funnel wasn't enabled post-creation when restricted. The drop is consumed after the consumer returns (see below).
        if (drop.forbidCloudflared && drop.transport === 'tailscale' && typeof this.#tunnelManager?.verifyNotFunneled === 'function') {
          try {
            await this.#tunnelManager.verifyNotFunneled('tailscale');
          } catch (funnelErr) {
            zeroBuffer(decrypted.secretBuf);
            zeroBuffer(decrypted.otpBuf);
            this.#dropStore.abortConsume(drop);
            this.#emitThrottledAudit('drop-submit:funnel-refused', {
              op: 'drop-submit',
              caller: 'drop-web',
              target: drop.target,
              verdict: 'denied',
              detail: funnelErr?.message || 'tailscale funnel verification failed',
            });
            return sendJson(
              res,
              403,
              { ok: false, error: funnelErr?.message || 'refusing drop submission: Tailscale Funnel must not be enabled' },
              nonce,
              { connection: 'close' },
            );
          }
        }
        if (drop.inactive) {
          zeroBuffer(decrypted.secretBuf);
          zeroBuffer(decrypted.otpBuf);
          return sendJson(
            res,
            410,
            { ok: false, error: 'drop was cancelled or expired before completion' },
            nonce,
            { connection: 'close' },
          );
        }
        // The drop stays "consuming" while the handler runs, so a second
        // request is refused. It is consumed only after the handler returns.
        // A set drop is restored for a retry only when the handler says so
        // (`retryable: true`: nothing was stored, for example a locked vault).
        // Every other outcome consumes it: success, a refusal, a throw (it is
        // not known whether a value was written) and any once drop (an action
        // may have run). A restored retry counts toward the malformed back-off.
        let submitRes;
        // From here a cancel is deferred (drops.mjs): the handler holds the value.
        drop.submitting = true;
        try {
          submitRes = await this.#onSubmit(drop, decrypted);
        } catch (err) {
          this.#dropStore.completeConsume(drop);
          throw err;
        } finally {
          zeroBuffer(decrypted.secretBuf);
          zeroBuffer(decrypted.otpBuf);
        }
        const submitStatus = submitRes?.status ?? 200;
        if (drop.kind === 'set' && submitRes?.retryable === true) {
          this.#dropStore.abortConsume(drop);
          if (!drop.inactive) this.#dropStore.recordMalformed(drop);
        } else {
          this.#dropStore.completeConsume(drop);
        }
        return sendJson(
          res,
          submitStatus,
          submitRes?.json ?? { ok: true, status: 'submitted' },
          nonce,
          { connection: 'close' },
        );
      } catch (err) {
        if (drop.consuming && !drop.inactive) {
          this.#dropStore.abortConsume(drop);
        }
        throw err;
      }
    }

    return sendJson(res, 404, { ok: false, error: 'not found' }, nonce, { connection: 'close' });
  }
}
