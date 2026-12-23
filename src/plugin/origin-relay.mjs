import { peercredUnixSocketRequest } from '../broker/approvals.mjs';
import { processIdentity } from '../broker/security/peer-identity.mjs';

// Daemon side of the turn-origin relay (Hardening, item 2). This code runs inside the
// Angelia daemon. It answers the broker's turn-origin questions from the daemon's own
// turn-origin service, and only when the listener on that socket is this very process, by
// process identity (not by PID: a listener made by an earlier process with this PID fails).

let selfIdentity = null;
async function ownIdentity() {
  if (!selfIdentity) selfIdentity = processIdentity(process.pid).catch((err) => { selfIdentity = null; throw err; });
  return selfIdentity;
}

const KINDS = new Set(['session', 'check']);

/** @param {any} req @param {Record<string, any>} [opts1] */
export async function answerOriginRequest(req, { socketPath, request = peercredUnixSocketRequest, selfPid = process.pid, selfIdentity: givenIdentity } = {}) {
  if (!req || typeof req !== 'object' || !KINDS.has(req.kind)) {
    return { status: 400, json: { error: 'unsupported origin request' } };
  }
  if (typeof req.key !== 'string' || !req.key || typeof req.token !== 'string' || !req.token) {
    return { status: 400, json: { error: 'origin request needs key and token' } };
  }
  if (typeof socketPath !== 'string' || !socketPath.startsWith('/')) {
    return { status: 503, json: { error: 'the daemon turn-origin socket is not configured' } };
  }
  try {
    const expectedPeerIdentity = givenIdentity ?? (selfPid === process.pid ? await ownIdentity() : `none:${selfPid}`);
    const res = req.kind === 'session'
      ? await request({
          socketPath,
          method: 'GET',
          path: `/turn-origin?key=${encodeURIComponent(req.key)}`,
          token: req.token,
          expectedPeerPid: selfPid,
          expectedPeerIdentity,
        })
      : await request({
          socketPath,
          method: 'POST',
          path: '/turn-origin/check',
          token: req.token,
          body: { key: req.key, grant: req.grant, secret: req.secret },
          expectedPeerPid: selfPid,
          expectedPeerIdentity,
        });
    return { status: res.status, json: res.json && typeof res.json === 'object' ? res.json : null };
  } catch (err) {
    return { status: 502, json: { error: `turn-origin socket check failed: ${err?.message || String(err)}` } };
  }
}

// Long-polls the broker for origin questions until `signal` aborts.
/** @param {Record<string, any>} opts0 */
export async function runOriginRelayLoop({ getClient, socketPath, log = () => {}, signal, pollMs = 20_000, backoffMs = 1000 }) {
  let warned = false;
  const inFlight = new Set();
  while (!signal?.aborted) {
    try {
      const c = await getClient();
      const res = await c.request('POST', '/daemon/origin/poll', { waitMs: pollMs }, { timeoutMs: pollMs + 10_000, signal });
      if (res.status !== 200 || !Array.isArray(res.json?.requests)) {
        if (!warned) {
          warned = true;
          log(`secrets broker origin relay unavailable: ${res.json?.error || `status ${res.status}`}`);
        }
        // 403 right after a broker or daemon start is expected once; retry soon.
        await sleep(res.status === 403 ? backoffMs : backoffMs * 5, signal);
        continue;
      }
      warned = false;
      const queue = res.json.requests.slice(0, 64);
      const worker = async () => {
        for (let r = queue.shift(); r; r = queue.shift()) {
          const answer = await answerOriginRequest(r, { socketPath: typeof socketPath === 'function' ? socketPath() : socketPath });
          // A new connection for each try; a short pause lets the broker see a just-started
          // daemon process (an answer is refused on a connection older than that sighting).
          for (let attempt = 0; attempt < 3; attempt += 1) {
            if (attempt > 0) await sleep(300 * attempt, signal);
            const sent = await c.request('POST', '/daemon/origin/answer', { id: r.id, ...answer }).catch(() => null);
            if (sent && (sent.status === 200 || sent.status === 404)) break;
          }
        }
      };
      // Up to 4 workers per batch and up to 4 batches in flight (each answer starts a
      // peer-credential helper). The next poll starts at once, so one slow answer does not
      // hold back new questions.
      const batch = Promise.all(Array.from({ length: Math.min(4, queue.length) }, worker)).catch(() => {});
      inFlight.add(batch);
      void batch.finally(() => inFlight.delete(batch));
      if (inFlight.size >= 4) await Promise.race(inFlight);
    } catch (err) {
      if (signal?.aborted) break;
      if (!warned) {
        warned = true;
        log(`secrets broker origin relay error: ${err?.message || String(err)}`);
      }
      await sleep(backoffMs, signal);
    }
  }
}

function sleep(ms, signal) {
  return new Promise(/** @param {(value?: any) => void} r */ (r) => {
    const onAbort = () => { clearTimeout(t); r(); };
    const t = setTimeout(() => { signal?.removeEventListener('abort', onAbort); r(); }, ms);
    t.unref?.();
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}
