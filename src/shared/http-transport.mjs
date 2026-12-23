// Shared HTTP plumbing for the broker's web servers and its Unix-socket clients.
// Each caller keeps its own limits, headers and retry policy; this module only holds the
// mechanics that were copied between them.
import { request as httpRequest } from 'node:http';

export const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

function httpError(message, status) {
  const err = new Error(message);
  err.status = status;
  return err;
}

// Reads a JSON object request body of at most maxBytes. Rejects with err.status 413 (too large,
// the request is destroyed) or 400 (not JSON, or not an object). An empty body is {}.
// Callers keep their own error texts (tooLargeMessage, invalidJsonMessage). `wipe` clears the raw bytes afterwards.
export function readJsonBody(req, {
  maxBytes,
  tooLargeMessage = `request body exceeds ${maxBytes} bytes`,
  invalidJsonMessage = 'invalid JSON request body',
  wipe = false,
}) {
  if (!Number.isInteger(maxBytes) || maxBytes <= 0) throw new Error('readJsonBody needs a positive maxBytes');
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    let aborted = false;
    req.on('data', (chunk) => {
      if (aborted) return;
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        req.destroy();
        rejectBody(httpError(tooLargeMessage, 413));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (aborted) return;
      let parsed;
      const bytes = Buffer.concat(chunks, total);
      const raw = bytes.toString('utf8');
      if (wipe) for (const b of [bytes, ...chunks]) b.fill(0);
      try {
        parsed = raw.trim() ? JSON.parse(raw) : {};
      } catch {
        rejectBody(httpError(invalidJsonMessage, 400));
        return;
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        rejectBody(httpError('JSON object body required', 400));
        return;
      }
      resolveBody(parsed);
    });
    req.on('error', (err) => {
      if (!aborted) rejectBody(err);
    });
  });
}

// Writes one complete response with the given headers and an exact content-length.
// With headOnly the headers go out but the body does not (HTTP HEAD).
export function sendBody(res, status, headers, contentType, body, { headOnly = false } = {}) {
  const payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  res.writeHead(status, {
    ...headers,
    'content-type': contentType,
    'content-length': String(payload.length),
  });
  if (headOnly) res.end();
  else res.end(payload);
}

export function sendJsonBody(res, status, headers, data) {
  sendBody(res, status, headers, 'application/json; charset=utf-8', Buffer.from(JSON.stringify(data), 'utf8'));
}

export function sendHtmlBody(res, status, headers, html, opts = {}) {
  sendBody(res, status, headers, 'text/html; charset=utf-8', html, opts);
}

export class ResponseTooLargeError extends Error {
  constructor(limit, label) {
    super(`${label} response exceeds ${limit} bytes (the limit); nothing was parsed`);
    this.name = 'ResponseTooLargeError';
    this.code = 'ERESPONSETOOLARGE';
    this.limit = limit;
  }
}

// One JSON request over a Unix socket, one connection per call (no pooling). timeoutMs is
// an overall deadline for the whole exchange, not only an idle limit. Resolves with
// { status, json }. A body that is not JSON becomes { ok: false, error: <text or HTTP code> }.
// A response larger than maxResponseBytes rejects with ResponseTooLargeError: it is never cut
// and parsed in part.
/** @param {Record<string, any>} opts0 */
export function unixSocketJsonRequest({
  socketPath,
  method,
  path,
  body,
  timeoutMs = 15_000,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  signal,
  label = 'broker',
  timeoutMessage = `${label} socket request timed out`,
}) {
  const m = String(method).toUpperCase();
  const payload = body === undefined || m === 'GET' ? undefined : JSON.stringify(body);
  const headers = payload === undefined
    ? {}
    : {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(payload)),
      };
  return new Promise((resolveReq, rejectReq) => {
    let settled = false;
    let deadline = null;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      rejectReq(err);
    };
    const req = httpRequest(
      {
        socketPath,
        method: m,
        path,
        headers,
        timeout: timeoutMs,
        agent: false,
        ...(signal ? { signal } : {}),
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (chunk) => {
          if (settled) return;
          total += chunk.length;
          if (total > maxResponseBytes) {
            const err = new ResponseTooLargeError(maxResponseBytes, label);
            fail(err);
            req.destroy(err);
            return;
          }
          chunks.push(chunk);
        });
        res.on('error', fail);
        res.on('end', () => {
          if (settled) return;
          settled = true;
          clearTimeout(deadline);
          const raw = Buffer.concat(chunks, total).toString('utf8');
          let json;
          try {
            json = JSON.parse(raw);
          } catch {
            json = { ok: false, error: raw || `HTTP ${res.statusCode}` };
          }
          resolveReq({ status: res.statusCode ?? 0, json });
        });
      },
    );
    // `timeout` above is idle-only; this deadline also stops a peer that sends a byte now and then.
    deadline = setTimeout(() => req.destroy(new Error(timeoutMessage)), timeoutMs);
    deadline.unref?.();
    req.on('timeout', () => req.destroy(new Error(timeoutMessage)));
    req.on('error', fail);
    if (payload !== undefined) req.end(payload);
    else req.end();
  });
}
