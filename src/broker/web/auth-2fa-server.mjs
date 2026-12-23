import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readJsonBody, sendHtmlBody, sendJsonBody } from '../../shared/http-transport.mjs';
import { twoFactorLockNotice } from '../approval-text.mjs';
import { logMetadataOnly } from '../security/fs-safe.mjs';

const MAX_VERIFY_BODY_BYTES = 16 * 1024;
const VERIFY_BODY_OPTS = { maxBytes: MAX_VERIFY_BODY_BYTES, tooLargeMessage: 'request body too large', invalidJsonMessage: 'invalid JSON body' };
const CLOUDFLARE_HEADERS = ['cf-ray', 'cf-connecting-ip', 'cf-visitor', 'cf-ipcountry', 'cdn-loop'];
const AUDIT_2FA_WINDOW_MS = 60_000;
const MAX_2FA_FAIL_AUDIT_PER_MIN = 20;
const MAX_GLOBAL_2FA_AUDIT_PER_MIN = 20;
const MAX_2FA_AUDIT_BUCKETS = 32;

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeInlineJson(val) {
  return JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function baseHeaders(nonce) {
  return {
    'content-security-policy': [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "connect-src 'self'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join('; '),
    'cache-control': 'no-store, no-cache, must-revalidate',
    pragma: 'no-cache',
    'referrer-policy': 'no-referrer',
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
  };
}

function sendJson(res, status, data, nonce) {
  sendJsonBody(res, status, baseHeaders(nonce), data);
}

function sendHtml(res, status, html, nonce) {
  sendHtmlBody(res, status, baseHeaders(nonce), html);
}

function render2faHtml(view, nonce, effectiveRpId = '', lang = 'en') {
  const passkeysJson = safeInlineJson(view.factors.passkeys.map((p) => p.credentialId));
  const request = view.message[lang].split('\n').map((line) => `<p dir="auto">${escapeHtml(line)}</p>`).join('\n  ');
  const expiresIso = new Date(view.expiresAt).toISOString();

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Angelia Secrets 2FA Approval</title>
<style nonce="${nonce}">
body{font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:2rem auto;padding:0 1rem;background:#111;color:#eee}
.card{border:1px solid #333;border-radius:10px;padding:1.25rem;background:#1a1a1a}
dt{color:#9aa;font-size:.85rem;margin-top:.6rem}
dd{margin:.15rem 0 0;font-family:ui-monospace,monospace;word-break:break-all}
dd code{white-space:pre-wrap;word-break:break-word}
.request p{margin:.35rem 0;word-break:break-word}
.row{display:flex;gap:.5rem;margin-top:1rem;flex-wrap:wrap}
input,button{font-size:1rem;padding:.55rem .8rem;border-radius:6px;border:1px solid #444;background:#222;color:#fff}
button{cursor:pointer;background:#2563eb;border-color:#2563eb}
button.deny{background:#7f1d1d;border-color:#991b1b}
#status{margin-top:1rem;font-weight:600}
</style>
</head>
<body>
<div class="card">
  <h2>Approve this request?</h2>
  <div class="request">
  ${request}
  </div>
  <dl>
    <dt>Action</dt><dd>${escapeHtml(view.action ?? view.kind)}</dd>
    <dt>Profile</dt><dd>${escapeHtml(view.profile)}</dd>
    <dt>Arguments</dt><dd><code>${escapeHtml(view.argsDisplay)}</code> (hash ${escapeHtml(view.argHashPrefix)})</dd>
    <dt>Required Gates</dt><dd>${escapeHtml(view.required.join(', '))}</dd>
    <dt>Expires</dt><dd>${escapeHtml(expiresIso)}</dd>
  </dl>
  <form id="totp-form" class="row">
    <input id="totp-code" type="text" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" placeholder="6-digit TOTP" autocomplete="one-time-code">
    <button type="submit">Approve with TOTP</button>
  </form>
  <div class="row">
    <button type="button" id="passkey-btn">Approve with Passkey</button>
    <button type="button" id="deny-btn" class="deny">Deny</button>
  </div>
  <div id="status"></div>
</div>
<script nonce="${nonce}">
const challenge = ${safeInlineJson(view.webauthnChallenge)};
const credentialIds = ${passkeysJson};
const rpId = ${safeInlineJson(effectiveRpId || '')};
const statusEl = document.getElementById('status');
const postUrl = ${safeInlineJson(`/2fa/${view.verifyToken}/verify`)};

function b64uToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
}

async function submitVerify(body) {
  const res = await fetch(postUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (res.ok && data.dropUrl) {
    let parsedUrl = null;
    try {
      parsedUrl = new URL(data.dropUrl);
    } catch {
      parsedUrl = null;
    }
    if (parsedUrl && (parsedUrl.protocol === 'https:' || parsedUrl.protocol === 'http:')) {
      statusEl.textContent = 'Approved. Opening one-time drop form: ';
      const link = document.createElement('a');
      link.href = parsedUrl.href;
      link.rel = 'noopener noreferrer';
      link.textContent = 'Continue to drop form';
      statusEl.appendChild(link);
      window.location.assign(parsedUrl.href);
      return;
    }
  }
  statusEl.textContent = res.ok ? ('Verdict: ' + data.status) : ('Error: ' + (data.error || res.status));
}

document.getElementById('totp-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const code = document.getElementById('totp-code').value.trim();
  await submitVerify({ kind: 'totp', code });
});

document.getElementById('deny-btn').addEventListener('click', async () => {
  await submitVerify({ decision: 'deny' });
});

document.getElementById('passkey-btn').addEventListener('click', async () => {
  if (!navigator.credentials || !credentialIds.length) {
    statusEl.textContent = 'No passkey available in this browser or enrolled on broker.';
    return;
  }
  try {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: b64uToBuf(challenge),
        ...(rpId ? { rpId } : {}),
        allowCredentials: credentialIds.map((id) => ({ type: 'public-key', id: b64uToBuf(id) })),
        userVerification: 'required',
      },
    });
    await submitVerify({
      kind: 'passkey',
      credentialId: assertion.id,
      clientDataJSON: bufToB64u(assertion.response.clientDataJSON),
      authenticatorData: bufToB64u(assertion.response.authenticatorData),
      signature: bufToB64u(assertion.response.signature),
    });
  } catch (err) {
    statusEl.textContent = 'Passkey error: ' + (err && err.message ? err.message : String(err));
  }
});
</script>
</body>
</html>`;
}

function renderEnrollPasskeyHtml(view, nonce) {
  const expiresIso = new Date(view.expiresAt).toISOString();
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Angelia Secrets Passkey Enrollment</title>
<style nonce="${nonce}">
body{font-family:system-ui,-apple-system,sans-serif;max-width:520px;margin:2rem auto;padding:0 1rem;background:#111;color:#eee}
.card{border:1px solid #333;border-radius:10px;padding:1.25rem;background:#1a1a1a}
dt{color:#9aa;font-size:.85rem;margin-top:.6rem}
dd{margin:.15rem 0 0;font-family:ui-monospace,monospace;word-break:break-all}
.row{display:flex;gap:.5rem;margin-top:1rem}
button{font-size:1rem;padding:.55rem .8rem;border-radius:6px;border:1px solid #2563eb;background:#2563eb;color:#fff;cursor:pointer}
#status{margin-top:1rem;font-weight:600}
</style>
</head>
<body>
<div class="card">
  <h2>Enroll Passkey (ES256)</h2>
  <dl>
    <dt>Label</dt><dd>${escapeHtml(view.label)}</dd>
    <dt>RP ID</dt><dd>${escapeHtml(view.rpId)}</dd>
    <dt>Origin</dt><dd>${escapeHtml(view.origin)}</dd>
    <dt>Expires</dt><dd>${escapeHtml(expiresIso)}</dd>
  </dl>
  <div class="row">
    <button type="button" id="enroll-btn">Create Passkey</button>
  </div>
  <div id="status"></div>
</div>
<script nonce="${nonce}">
const challenge = ${safeInlineJson(view.challenge)};
const userId = ${safeInlineJson(view.userId)};
const rpId = ${safeInlineJson(view.rpId)};
const userLabel = ${safeInlineJson(view.label)};
const postUrl = ${safeInlineJson(`/2fa/enroll/${view.enrollToken}/finish`)};
const statusEl = document.getElementById('status');

function b64uToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
}

document.getElementById('enroll-btn').addEventListener('click', async () => {
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function') {
    statusEl.textContent = 'WebAuthn passkey creation is unavailable in this browser.';
    return;
  }
  try {
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: b64uToBuf(challenge),
        rp: { id: rpId, name: 'Angelia Secrets' },
        user: { id: b64uToBuf(userId), name: userLabel, displayName: userLabel },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { userVerification: 'required' },
        attestation: 'none',
      },
    });
    const authData = cred.response.getAuthenticatorData();
    const res = await fetch(postUrl, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        credentialId: cred.id,
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        authenticatorData: bufToB64u(authData),
      }),
    });
    const data = await res.json();
    statusEl.textContent = res.ok ? 'Not added yet. Compare this id with the one in the terminal, and answer there:' : ('Error: ' + (data.error || res.status));
    if (res.ok) {
      document.getElementById('enroll-btn').disabled = true;
      const id = document.createElement('dd');
      id.textContent = data.credentialId;
      statusEl.appendChild(id);
    }
  } catch (err) {
    statusEl.textContent = 'Passkey enrollment error: ' + (err && err.message ? err.message : String(err));
  }
});
</script>
</body>
</html>`;
}

export class Auth2faServer {
  #approvalEngine;
  #twoFactorStore;
  #audit;
  #host;
  #port;
  #rpId;
  #origin;
  #onSecurityAlert;
  #onApproved;
  #guard = null;
  #auditBuckets = new Map();
  #globalAuditTimestamps = [];
  #server = null;
  #boundPort = null;

  constructor({
    approvalEngine,
    twoFactorStore = null,
    audit = null,
    host = '127.0.0.1',
    port = 0,
    rpId,
    origin,
    onSecurityAlert = null,
    onApproved = null,
  }) {
    if (!approvalEngine) throw new Error('approvalEngine is required');
    if (host !== '127.0.0.1') {
      throw new Error(`Auth2faServer must bind strictly to 127.0.0.1 (got ${String(host)})`);
    }
    this.#approvalEngine = approvalEngine;
    this.#twoFactorStore = twoFactorStore ?? approvalEngine.twoFactorStore ?? null;
    this.#audit = audit;
    this.#host = host;
    this.#port = port;
    this.#rpId = rpId ?? null;
    this.#origin = origin ?? null;
    this.#onSecurityAlert = onSecurityAlert;
    this.#onApproved = onApproved;
  }

  setOnApproved(fn) {
    this.#onApproved = typeof fn === 'function' ? fn : null;
  }

  /** `fn` gives why no answer may count now (the port is open to the internet), or null. Asked before each one. */
  setGuard(fn) {
    this.#guard = typeof fn === 'function' ? fn : null;
  }

  #recordThrottled2faAudit(bucketKey, entry) {
    if (!this.#audit) return;
    const t = Date.now();
    this.#globalAuditTimestamps = this.#globalAuditTimestamps.filter(
      (ts) => t - ts < AUDIT_2FA_WINDOW_MS,
    );
    if (!this.#auditBuckets.has(bucketKey) && this.#auditBuckets.size >= MAX_2FA_AUDIT_BUCKETS) {
      const oldestKey = this.#auditBuckets.keys().next().value;
      if (oldestKey !== undefined) this.#auditBuckets.delete(oldestKey);
    }
    let state = this.#auditBuckets.get(bucketKey);
    if (!state) {
      state = { timestamps: [], suppressed: 0 };
      this.#auditBuckets.set(bucketKey, state);
    }
    state.timestamps = state.timestamps.filter((ts) => t - ts < AUDIT_2FA_WINDOW_MS);
    if (
      state.timestamps.length >= MAX_2FA_FAIL_AUDIT_PER_MIN ||
      this.#globalAuditTimestamps.length >= MAX_GLOBAL_2FA_AUDIT_PER_MIN
    ) {
      state.suppressed += 1;
      return;
    }
    if (state.suppressed > 0) {
      const suppressed = state.suppressed;
      state.suppressed = 0;
      try {
        this.#audit.record(
          {
            op: '2fa-audit-summary',
            caller: 'tailnet-2fa',
            verdict: 'suppressed',
            detail: `suppressed ${suppressed} repeated rejected 2FA requests (${bucketKey})`,
          },
          { nonCritical: true },
        );
      } catch (err) {
        // Never crash 2FA route on audit write failure.
        logMetadataOnly('auth-2fa-server', '2fa-audit-summary-audit-failed', err);
      }
    }
    state.timestamps.push(t);
    this.#globalAuditTimestamps.push(t);
    try {
      this.#audit.record(entry, { nonCritical: true });
    } catch (err) {
      // Never crash 2FA route on audit write failure.
      logMetadataOnly('auth-2fa-server', 'audit-failed', err);
    }
  }

  get baseUrl() {
    if (this.#origin) return this.#origin;
    if (this.#boundPort !== null) return `http://127.0.0.1:${this.#boundPort}`;
    return `http://127.0.0.1:${this.#port}`;
  }

  get effectiveOrigin() {
    return this.#origin ?? `http://127.0.0.1:${this.#boundPort ?? this.#port}`;
  }

  get effectiveRpId() {
    if (this.#rpId) return this.#rpId;
    try {
      const rawHost = new URL(this.effectiveOrigin).hostname;
      return rawHost === '127.0.0.1' ? 'localhost' : rawHost;
    } catch {
      return 'localhost';
    }
  }

  /** @param {Record<string, any>} [opts0] */
  updateConfig({ origin, rpId } = {}) {
    this.#origin = origin ?? null;
    this.#rpId = rpId ?? null;
  }

  get port() {
    return this.#boundPort;
  }

  #isAllowedHost(hostHeader) {
    if (typeof hostHeader !== 'string' || !hostHeader.trim()) return false;
    const h = hostHeader.trim().toLowerCase();
    const p = this.#boundPort;
    const allowed = new Set([
      `127.0.0.1:${p}`,
      `localhost:${p}`,
      `[::1]:${p}`,
      ...(p === 80 || p === 443 ? ['127.0.0.1', 'localhost', '[::1]'] : []),
    ]);
    if (this.#origin) {
      try {
        const u = new URL(this.#origin);
        allowed.add(u.host.toLowerCase());
        allowed.add(`${u.hostname.toLowerCase()}:${p}`);
      } catch {
        // ignore invalid origin
      }
    }
    if (this.#rpId) {
      allowed.add(this.#rpId.toLowerCase());
      allowed.add(`${this.#rpId.toLowerCase()}:${p}`);
    }
    const pendingHosts = this.#twoFactorStore?.getPendingPasskeyHosts?.();
    if (pendingHosts) {
      for (const ph of pendingHosts) {
        allowed.add(ph);
        if (!ph.includes(':')) {
          allowed.add(`${ph}:${p}`);
        }
      }
    }
    return allowed.has(h);
  }

  async start() {
    if (this.#server) return this.baseUrl;
    this.#server = createServer((req, res) => {
      void this.#handle(req, res).catch((err) => {
        const nonce = randomBytes(16).toString('hex');
        const status = Number.isInteger(err?.status) && err.status >= 400 && err.status < 500 ? err.status : 500;
        if (status === 500) logMetadataOnly('auth-2fa-server', 'handler-failed', err);
        // Never echo an internal error message to the client.
        sendJson(res, status, { error: status < 500 && err?.message ? err.message : 'internal error' }, nonce);
      });
    });
    await new Promise(/** @param {(value?: any) => void} resolveStart */ (resolveStart, rejectStart) => {
      this.#server.once('error', rejectStart);
      this.#server.listen(this.#port, this.#host, () => {
        const addr = this.#server.address();
        this.#boundPort = typeof addr === 'object' && addr ? addr.port : this.#port;
        resolveStart();
      });
    });
    return this.baseUrl;
  }

  async stop() {
    if (!this.#server) return;
    const srv = this.#server;
    this.#server = null;
    this.#boundPort = null;
    await new Promise(/** @param {(value?: any) => void} r */ (r) => {
      srv.close(() => r());
      srv.closeAllConnections?.();
    });
  }

  async #handle(req, res) {
    const nonce = randomBytes(16).toString('hex');
    if (!this.#isAllowedHost(req.headers.host)) {
      return sendJson(res, 403, { error: 'disallowed Host header' }, nonce);
    }
    for (const h of CLOUDFLARE_HEADERS) {
      if (req.headers[h] !== undefined) {
        return sendJson(res, 403, { error: 'ask-2fa is forbidden over Cloudflare tunnels; use Tailscale or loopback' }, nonce);
      }
    }

    // Tailscale sets this on a request from the internet, and removes one that the client sent.
    if (req.headers['tailscale-funnel-request'] !== undefined) {
      return sendJson(res, 403, { error: 'ask-2fa is forbidden over Tailscale Funnel; turn Funnel off for this port' }, nonce);
    }

    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/healthz') {
      return sendJson(res, 200, { ok: true }, nonce);
    }

    const getMatch = /^\/2fa\/([0-9a-f]{64})$/.exec(url.pathname);
    if (req.method === 'GET' && getMatch) {
      const view = this.#approvalEngine.get2faChallengeViewByToken(getMatch[1]);
      if (!view) {
        return sendHtml(res, 404, '<!doctype html><html><body>Challenge not found or expired.</body></html>', nonce);
      }
      return sendHtml(res, 200, render2faHtml(view, nonce, this.effectiveRpId, /^he\b/i.test(String(req.headers['accept-language'] ?? '')) ? 'he' : 'en'), nonce);
    }

    const getEnrollMatch = /^\/2fa\/enroll\/([0-9a-f]{64})$/.exec(url.pathname);
    if (req.method === 'GET' && getEnrollMatch) {
      const view = this.#twoFactorStore?.getPasskeyEnrollmentView?.(getEnrollMatch[1]) ?? null;
      if (!view) {
        return sendHtml(res, 404, '<!doctype html><html><body>This link has expired or was used already. If you did not use it, answer no in the terminal.</body></html>', nonce);
      }
      return sendHtml(res, 200, renderEnrollPasskeyHtml(view, nonce), nonce);
    }

    const postEnrollMatch = /^\/2fa\/enroll\/([0-9a-f]{64})\/finish$/.exec(url.pathname);
    if (req.method === 'POST' && postEnrollMatch) {
      const ct = String(req.headers['content-type'] ?? '');
      if (!ct.toLowerCase().startsWith('application/json')) {
        return sendJson(res, 415, { error: 'content-type must be application/json' }, nonce);
      }
      if (!this.#twoFactorStore) {
        return sendJson(res, 501, { error: '2FA store unavailable' }, nonce);
      }
      const body = await readJsonBody(req, VERIFY_BODY_OPTS);
      const closed = this.#twoFactorStore.getPasskeyEnrollmentView(postEnrollMatch[1]) ? await this.#guard?.() : null;
      if (closed) return sendJson(res, 403, { error: closed }, nonce);
      try {
        const resEnroll = this.#twoFactorStore.completePasskeyEnrollment(postEnrollMatch[1], {
          credentialId: body.credentialId,
          clientDataJSON: body.clientDataJSON,
          authenticatorData: body.authenticatorData,
        });
        try {
          this.#audit?.record({
            op: 'admin-2fa-enroll-passkey',
            caller: 'tailnet-2fa',
            target: resEnroll.credentialId,
            verdict: 'waiting',
            detail: 'waits for the admin at the terminal',
          });
        } catch (err) {
          // Best-effort post-enrollment audit.
          logMetadataOnly('auth-2fa-server', 'admin-2fa-enroll-passkey-audit-failed', err);
        }
        return sendJson(res, 200, resEnroll, nonce);
      } catch (err) {
        this.#recordThrottled2faAudit('enroll-rejected', {
          op: '2fa-enroll-passkey',
          caller: 'tailnet-2fa',
          target: postEnrollMatch[1].slice(0, 12),
          verdict: 'rejected',
          detail: err.message,
        });
        return sendJson(res, 400, { error: err.message }, nonce);
      }
    }

    const postMatch = /^\/2fa\/([0-9a-f]{64})\/verify$/.exec(url.pathname);
    if (req.method === 'POST' && postMatch) {
      const ct = String(req.headers['content-type'] ?? '');
      if (!ct.toLowerCase().startsWith('application/json')) {
        return sendJson(res, 415, { error: 'content-type must be application/json' }, nonce);
      }
      const body = await readJsonBody(req, VERIFY_BODY_OPTS);
      const expectedOrigin = this.effectiveOrigin;
      const expectedRpId = this.effectiveRpId;

      const preView = this.#approvalEngine.get2faChallengeViewByToken(postMatch[1]);
      if (
        preView &&
        (preView.kind === 'once-drop' || preView.kind === 'set-overwrite' || preView.kind === 'set-create') &&
        preView.required.includes('ask') &&
        !preView.satisfied.includes('ask') &&
        body.decision !== 'deny'
      ) {
        return sendJson(
          res,
          409,
          { error: 'Complete chat /secret approve <code> first, then verify 2FA here to open the one-time drop form.' },
          nonce,
        );
      }

      const closed = preView && body.decision !== 'deny' ? await this.#guard?.() : null;
      if (closed) return sendJson(res, 403, { error: closed }, nonce);

      const result = this.#approvalEngine.verify2faByToken(postMatch[1], {
        decision: body.decision,
        kind: body.kind,
        code: body.code,
        credentialId: body.credentialId,
        clientDataJSON: body.clientDataJSON,
        authenticatorData: body.authenticatorData,
        signature: body.signature,
        expectedOrigin,
        expectedRpId,
      });

      const auditEntry = {
        op: 'approval-2fa',
        caller: 'tailnet-2fa',
        target: result.approval?.target ?? postMatch[1].slice(0, 12),
        approval: result.factor ?? (body.decision === 'deny' ? 'deny' : (typeof body.kind === 'string' ? body.kind : 'unknown')),
        verdict: result.ok ? result.status : 'rejected',
        ...(result.ok ? {} : { detail: result.reason }),
      };
      if (result.ok || result.alertOwner) {
        try {
          this.#audit?.record(auditEntry);
        } catch (err) {
          // Do not fail completed/lockout 2FA response if audit fails.
          logMetadataOnly('auth-2fa-server', 'audit-failed', err);
        }
      } else {
        const bucket = result.status === 404 ? 'verify-unknown' : `verify-rejected:${result.status}`;
        this.#recordThrottled2faAudit(bucket, auditEntry);
      }

      if (result.alertOwner && typeof this.#onSecurityAlert === 'function') {
        void Promise.resolve(
          this.#onSecurityAlert({
            type: '2fa-lockout',
            ...twoFactorLockNotice(result.alertOwner),
          }),
        ).catch((err) => logMetadataOnly('auth-2fa-server', 'security-alert-failed', err));
      }

      if (!result.ok) {
        return sendJson(res, result.status, { error: result.reason }, nonce);
      }
      let extra = null;
      if (result.status === 'approved' && typeof this.#onApproved === 'function') {
        try {
          extra = await this.#onApproved(result.approval);
        } catch (err) {
          // A deliberate 4xx (vault locked, approval gone) tells the owner why; anything else is fixed text.
          if (Number.isInteger(err?.status) && err.status >= 400 && err.status < 500 && err.message) {
            return sendJson(res, err.status, { error: err.message }, nonce);
          }
          logMetadataOnly('auth-2fa-server', 'on-approved-failed', err);
          return sendJson(res, 502, { error: 'failed to open drop after 2FA approval' }, nonce);
        }
      }
      return sendJson(
        res,
        200,
        {
          ok: true,
          status: result.status,
          approval: result.approval,
          ...(extra && typeof extra === 'object' ? extra : {}),
        },
        nonce,
      );
    }

    return sendJson(res, 404, { error: 'not found' }, nonce);
  }
}
