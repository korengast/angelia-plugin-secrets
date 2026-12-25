import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { spawn } from 'node:child_process';
import { createServer, request as httpRequest } from 'node:http';
import { mkdtempSync, renameSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ApprovalEngine,
  TwoFactorStore,
  base32Decode,
  computeTotp,
  formatApprovalArgsDisplay,
  parseAttestedCoseEs256ToPem,
  parseSystemdUnitProperties,
  peercredUnixSocketRequest,
  verifyOwnerTurn,
} from '../src/broker/approvals.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { answerOriginRequest } from '../src/plugin/origin-relay.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';

function makeTempDir(prefix = 'secrets-t23-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

function buildWebAuthnAssertion({
  privateKey,
  challenge,
  origin,
  rpId,
  flags = 0x05, // UP (0x01) | UV (0x04)
  signCount = 1,
  crossOrigin,
}) {
  const clientDataBuf = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge,
    origin,
    ...(crossOrigin !== undefined ? { crossOrigin } : {}),
  }), 'utf8');

  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
  const flagsAndCount = Buffer.alloc(5);
  flagsAndCount[0] = flags;
  flagsAndCount.writeUInt32BE(signCount, 1);
  const authDataBuf = Buffer.concat([rpIdHash, flagsAndCount]);

  const clientDataHash = createHash('sha256').update(clientDataBuf).digest();
  const signedPayload = Buffer.concat([authDataBuf, clientDataHash]);
  const signature = cryptoSign('sha256', signedPayload, privateKey);

  return {
    clientDataJSON: clientDataBuf.toString('base64url'),
    authenticatorData: authDataBuf.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

test('routine ask enforces 80-bit codes, server-side lockout, lossless display, caps, policy re-check, and single-use binding', () => {
  let nowMs = 1_700_000_000_000;
  const alerts = [];
  const engine = new ApprovalEngine({ now: () => nowMs, onSecurityAlert: (a) => alerts.push(a) });

  // : lossless argument display shows full args <= 1024 chars without truncation, and rejects >1024 or bidi/U+2028.
  const longButReviewable = engine.createPending({
    kind: 'action',
    action: 'sync-crm',
    profile: 'ops',
    chatKey: 'whatsapp:10000000002',
    args: ['--pad=' + 'x'.repeat(120), '--to=attacker@evil.example'],
    scriptHash: 'aaaa'.repeat(16),
    required: ['ask'],
    ttlMs: 60_000,
  });
  const longNotice = engine.renderNotice(longButReviewable.id);
  assert.equal(longNotice.includes('[2]=\u2068`"--to=attacker@evil.example"`\u2069'), true);
  assert.throws(
    () => engine.createPending({
      kind: 'action',
      action: 'sync-crm',
      profile: 'ops',
      chatKey: 'whatsapp:10000000001',
      args: ['--pad=' + 'x'.repeat(1020), '--to=attacker@evil.example'],
      scriptHash: 'aaaa'.repeat(16),
      required: ['ask'],
    }),
    /exceed approval display limit/,
  );
  assert.throws(
    () => formatApprovalArgsDisplay(['--pad=' + 'x'.repeat(1020)]),
    /exceed approval display limit/,
  );
  assert.throws(
    () => formatApprovalArgsDisplay(['hello\u202Eworld']),
    /forbidden control or invisible\/bidi/,
  );
  assert.throws(
    () => formatApprovalArgsDisplay(['hello\u2028line']),
    /forbidden control or invisible\/bidi/,
  );
  assert.equal(formatApprovalArgsDisplay(['--a=1', '--b=two']), '(2 args) [1]=\u2068"--a=1"\u2069 [2]=\u2068"--b=two"\u2069');

  const pending = engine.createPending({
    kind: 'action',
    action: 'sync-crm',
    profile: 'ops',
    chatKey: 'whatsapp:10000000001',
    args: ['--dry-run'],
    scriptHash: 'aaaa'.repeat(16),
    required: ['ask'],
    ttlMs: 60_000,
  });

  // Dedupe: identical request reuses open pending approval without generating a new id.
  const dup = engine.createPending({
    kind: 'action',
    action: 'sync-crm',
    profile: 'ops',
    chatKey: 'whatsapp:10000000001',
    args: ['--dry-run'],
    scriptHash: 'aaaa'.repeat(16),
    required: ['ask'],
  });
  assert.equal(dup.id, pending.id);
  assert.equal(dup.reused, true);

  const notice = engine.renderNotice(pending.id);
  assert.equal(notice.includes('/secret approve '), true);
  assert.equal(notice.includes('[1]=\u2068`"--dry-run"`\u2069'), true);
  const code = /\/secret approve ([A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4})/.exec(notice)[1];

  // Global ask throttle (10 failures -> 429) alerts at 5 and 10 WITHOUT locking unrelated open approvals!
  let lockNowMs = nowMs;
  const lockedEngine = new ApprovalEngine({ now: () => lockNowMs, onSecurityAlert: (a) => alerts.push(a) });
  const toLock = lockedEngine.createPending({
    kind: 'action',
    action: 'sync-crm',
    profile: 'ops',
    chatKey: 'whatsapp:10000000001',
    args: ['--dry-run'],
    scriptHash: 'aaaa'.repeat(16),
    required: ['ask'],
    ttlMs: 900_000,
  });
  const lockedCode = /\/secret approve ([A-Z2-7-]{19})/.exec(lockedEngine.renderNotice(toLock.id))[1];
  for (let i = 0; i < 10; i++) {
    const bad = lockedEngine.decideAskByCode({
      code: `BAD0-0000-0000-000${i}`,
      decision: 'approve',
      ownerId: 'whatsapp:10000000001',
    });
    assert.equal(bad.ok, false);
    assert.equal(bad.status, i < 9 ? 404 : 429);
  }
  assert.equal(alerts.length >= 2, true);
  assert.equal(lockedEngine.getPending(toLock.id).status, 'pending');
  const blockedRealCode = lockedEngine.decideAskByCode({
    code: lockedCode,
    decision: 'approve',
    ownerId: 'whatsapp:10000000001',
  });
  assert.equal(blockedRealCode.status, 429);
  lockNowMs += 300_001;
  const recoveredCode = lockedEngine.decideAskByCode({
    code: lockedCode,
    decision: 'approve',
    ownerId: 'whatsapp:10000000001',
  });
  assert.equal(recoveredCode.ok, true);
  assert.equal(recoveredCode.status, 'approved');

  const validOwner = engine.decideAskByCode({
    code,
    decision: 'approve',
    ownerId: 'whatsapp:10000000001',
  });
  assert.equal(validOwner.ok, true);
  assert.equal(validOwner.status, 'approved');

  // tightened policy gates fail consumeApproval.
  assert.throws(
    () => engine.consumeApproval(pending.id, {
      action: 'sync-crm',
      target: 'sync-crm',
      profile: 'ops',
      argHash: pending.argHash,
      scriptHash: pending.scriptHash,
      requiredGates: ['ask-2fa'],
    }),
    /gates no longer match/,
  );

  // Mismatched action/profile/args/hash fail closed without consuming.
  assert.throws(
    () => engine.consumeApproval(pending.id, { action: 'other', target: 'other', profile: 'ops', argHash: pending.argHash, scriptHash: pending.scriptHash }),
    /binding mismatch/,
  );

  // L-8 / L4 / mismatched chatKey (including empty vs non-empty) fails closed without consuming.
  assert.throws(
    () => engine.consumeApproval(pending.id, {
      action: 'sync-crm',
      target: 'sync-crm',
      profile: 'ops',
      chatKey: 'whatsapp:10000000099',
      argHash: pending.argHash,
      scriptHash: pending.scriptHash,
    }),
    /chatKey binding mismatch/,
  );
  assert.throws(
    () => engine.consumeApproval(pending.id, {
      action: 'sync-crm',
      target: 'sync-crm',
      profile: 'ops',
      chatKey: '',
      argHash: pending.argHash,
      scriptHash: pending.scriptHash,
    }),
    /chatKey binding mismatch/,
  );
  const emptyChatPending = engine.createPending({
    kind: 'action',
    action: 'sync-crm',
    profile: 'ops',
    chatKey: '',
    args: [],
    scriptHash: pending.scriptHash,
    required: ['ask'],
  });
  const emptyChatCode = /\/secret approve ([A-Z2-7-]+)/.exec(engine.renderNotice(emptyChatPending.id))[1];
  assert.equal(engine.decideAskByCode({ code: emptyChatCode, decision: 'approve', ownerId: 'whatsapp:10000000001' }).ok, true);
  assert.throws(
    () => engine.consumeApproval(emptyChatPending.id, {
      action: 'sync-crm',
      target: 'sync-crm',
      profile: 'ops',
      chatKey: 'whatsapp:10000000001',
      argHash: emptyChatPending.argHash,
      scriptHash: emptyChatPending.scriptHash,
    }),
    /chatKey binding mismatch/,
  );

  const consumed = engine.consumeApproval(pending.id, {
    action: 'sync-crm',
    target: 'sync-crm',
    profile: 'ops',
    argHash: pending.argHash,
    scriptHash: pending.scriptHash,
    requiredGates: ['ask'],
  });
  assert.equal(consumed.status, 'consumed');
  assert.throws(
    () => engine.consumeApproval(pending.id, { action: 'sync-crm', target: 'sync-crm', profile: 'ops', argHash: pending.argHash, scriptHash: pending.scriptHash }),
    /already been consumed/,
  );

  // Rate limit on distinct approval creations (max 5 in window, ).
  const engineRate = new ApprovalEngine({ now: () => nowMs });
  for (let i = 0; i < 5; i++) {
    engineRate.createPending({
      kind: 'action',
      action: 'sync-crm',
      profile: 'ops',
      chatKey: 'whatsapp:10000000001',
      args: [`--n=${i}`],
      scriptHash: 'aaaa'.repeat(16),
      required: ['ask'],
    });
  }
  assert.throws(
    () => engineRate.createPending({
      kind: 'action',
      action: 'sync-crm',
      profile: 'ops',
      chatKey: 'whatsapp:10000000001',
      args: ['--n=5'],
      scriptHash: 'aaaa'.repeat(16),
      required: ['ask'],
    }),
    /rate limit exceeded/,
  );
});

test('ask-2fa enforces verifyToken separation, persistent global lockout, Host/XSS checks, WebAuthn ES256, and composable [owner-turn, ask-2fa]', async () => {
  const dir = makeTempDir();
  let nowMs = 1_700_000_010_000;
  try {
    const storePath = join(dir, '2fa.json');
    const store = new TwoFactorStore(storePath, { now: () => nowMs });
    const totpSetup = store.beginTotpEnrollment({ label: 'phone-totp' });
    const secretBuf = base32Decode(totpSetup.secretBase32);
    const step = Math.floor(nowMs / 1000 / 30);
    const firstCode = computeTotp(secretBuf, step);
    store.confirmTotpEnrollment({ enrollmentId: totpSetup.enrollmentId, code: firstCode });

    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
    // credential id with HTML/script breakout chars must be safely escaped in inline <script>.
    const credId = 'cred-</script><script>alert(1)</script>';

    const engine = new ApprovalEngine({ twoFactorStore: store, now: () => nowMs });
    const audit = new AuditLogger(join(dir, 'audit.jsonl'), { now: () => nowMs });
    const securityAlerts = [];
    const server = new Auth2faServer({
      approvalEngine: engine,
      audit,
      host: '127.0.0.1',
      port: 0,
      onSecurityAlert: (a) => securityAlerts.push(a),
    });
    const baseUrl = await server.start();
    const rpId = 'localhost';
    store.registerPasskey({ credentialId: credId, publicKeyPem, rpId, signCount: 0, label: 'touchid' });

    try {
      // 1. Composable [owner-turn, ask-2fa]
      const pending = engine.createPending({
        kind: 'action',
        action: 'bank-login',
        profile: 'assistant',
        chatKey: 'whatsapp:10000000001',
        args: ['--prod'],
        scriptHash: 'cccc'.repeat(16),
        required: ['owner-turn', 'ask-2fa'],
      });
      const afterTurn = engine.satisfyOwnerTurn(pending.id);
      assert.equal(afterTurn.status, 'pending');

      // approvalId CANNOT access the 2FA server!
      const byApprovalId = await fetch(`${baseUrl}/2fa/${pending.id}`);
      assert.equal(byApprovalId.status, 404);
      const verifyById = await fetch(`${baseUrl}/2fa/${pending.id}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'totp', code: firstCode }),
      });
      assert.equal(verifyById.status, 404);

      // Extract the 64-hex verifyToken from owner notice.
      const notice = engine.renderNotice(pending.id, { base2faUrl: baseUrl });
      const tokenMatch = /\/2fa\/([0-9a-f]{64})/.exec(notice);
      assert.ok(tokenMatch);
      const verifyToken = tokenMatch[1];

      // DNS rebinding Host header is rejected (using raw http.request because WHATWG fetch strips Host).
      const badHostStatus = await new Promise((resolveHost, rejectHost) => {
        const req = httpRequest(
          { host: '127.0.0.1', port: server.port, path: `/2fa/${verifyToken}`, method: 'GET', headers: { host: 'evil.example' } },
          (res) => {
            res.resume();
            resolveHost(res.statusCode);
          },
        );
        req.on('error', rejectHost);
        req.end();
      });
      assert.equal(badHostStatus, 403);

      // GET /2fa/<verifyToken> returns nonce-CSP HTML with escaped credential ID and sanitized args.
      const getRes = await fetch(`${baseUrl}/2fa/${verifyToken}`);
      assert.equal(getRes.status, 200);
      assert.equal(getRes.headers.get('cache-control').includes('no-store'), true);
      assert.equal(getRes.headers.get('x-frame-options'), 'DENY');
      const html = await getRes.text();
      assert.equal(html.includes('bank-login'), true);
      assert.equal(html.includes('--prod'), true);
      assert.equal(html.includes('</script><script>alert(1)'), false);
      assert.equal(html.includes('\\u003c/script\\u003e'), true);

      // Cloudflare header is rejected with 403.
      const cfRes = await fetch(`${baseUrl}/2fa/${verifyToken}`, { headers: { 'cf-ray': '12345' } });
      assert.equal(cfRes.status, 403);

      // Next TOTP step succeeds and completes composable approval!
      nowMs += 30_000;
      const nextCode = computeTotp(secretBuf, Math.floor(nowMs / 1000 / 30));
      const okTotpRes = await fetch(`${baseUrl}/2fa/${verifyToken}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'totp', code: nextCode }),
      });
      assert.equal(okTotpRes.status, 200);
      assert.equal((await okTotpRes.json()).status, 'approved');

      const done = engine.consumeApproval(pending.id, {
        action: 'bank-login',
        target: 'bank-login',
        profile: 'assistant',
        argHash: pending.argHash,
        scriptHash: pending.scriptHash,
      });
      assert.equal(done.status, 'consumed');

      // 2. WebAuthn Passkey verification + security checks.
      const pWeb = engine.createPending({
        kind: 'action',
        action: 'bank-login',
        profile: 'assistant',
        chatKey: 'whatsapp:10000000001',
        args: ['--passkey'],
        scriptHash: 'cccc'.repeat(16),
        required: ['ask-2fa'],
      });
      const webToken = /\/2fa\/([0-9a-f]{64})/.exec(engine.renderNotice(pWeb.id, { base2faUrl: baseUrl }))[1];
      const view = engine.get2faChallengeViewByToken(webToken);

      // : WebAuthn crossOrigin: true is rejected.
      const crossOriginPass = buildWebAuthnAssertion({
        privateKey,
        challenge: view.webauthnChallenge,
        origin: baseUrl,
        rpId,
        flags: 0x05,
        signCount: 4,
        crossOrigin: true,
      });
      const crossResp = await fetch(`${baseUrl}/2fa/${webToken}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'passkey', credentialId: credId, ...crossOriginPass }),
      });
      assert.equal(crossResp.status, 401);

      const validPass = buildWebAuthnAssertion({
        privateKey,
        challenge: view.webauthnChallenge,
        origin: baseUrl,
        rpId,
        flags: 0x05,
        signCount: 5,
      });
      const okPassResp = await fetch(`${baseUrl}/2fa/${webToken}/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'passkey', credentialId: credId, ...validPass }),
      });
      assert.equal(okPassResp.status, 200);

      // 5 failed TOTP guesses ACROSS 5 SEPARATE CHALLENGES / PROFILES trigger persistent global lockout!
      // Need a fresh challenge because pWeb was just approved/used; also re-reset lockout from crossOrigin test above.
      store.resetLockout();
      for (let i = 0; i < 5; i++) {
        const ch = engine.createPending({
          kind: 'action',
          action: 'bank-login',
          profile: `brute-${i}`,
          chatKey: `whatsapp:1000000000${i + 1}`,
          args: [`--brute=${i}`],
          scriptHash: 'cccc'.repeat(16),
          required: ['ask-2fa'],
        });
        const tok = /\/2fa\/([0-9a-f]{64})/.exec(engine.renderNotice(ch.id, { base2faUrl: baseUrl }))[1];
        const guess = await fetch(`${baseUrl}/2fa/${tok}/verify`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'totp', code: '000000' }),
        });
        assert.equal(guess.status, i < 4 ? 401 : 429);
      }
      assert.equal(store.isLockedOut(), true);
      assert.equal(securityAlerts.length, 1);

      // Reloading store from disk preserves global lockout and blocks even a VALID TOTP on a 6th challenge!
      const reloadedStore = new TwoFactorStore(storePath, { now: () => nowMs });
      reloadedStore.load();
      assert.equal(reloadedStore.isLockedOut(), true);
      nowMs += 30_000;
      const validFutureCode = computeTotp(secretBuf, Math.floor(nowMs / 1000 / 30));
      const blockedCheck = reloadedStore.verifyFactor({ kind: 'totp', code: validFutureCode });
      assert.equal(blockedCheck.ok, false);
      assert.equal(blockedCheck.status, 429);

      // Admin resetLockout clears the lock and valid TOTP works again!
      reloadedStore.resetLockout();
      store.resetLockout();
      assert.equal(reloadedStore.verifyFactor({ kind: 'totp', code: validFutureCode }).ok, true);

      // : End-to-end WebAuthn passkey registration page + COSE ES256 finish + assertion verify, plus 2FA audit flood rate limit.
      const floodAudit = new AuditLogger(join(dir, 'flood-audit.jsonl'), { now: () => nowMs, maxBytes: 4096, maxArchives: 2 });
      const enrollServer = new Auth2faServer({
        approvalEngine: engine,
        twoFactorStore: store,
        audit: floodAudit,
        host: '127.0.0.1',
        port: 0,
      });
      await enrollServer.start();
      try {
        // : 40 unknown-token POST /verify requests stay capped at <= 20 audit rows and never lock archives.
        const floodUrl = `http://127.0.0.1:${enrollServer.port}`;
        for (let i = 0; i < 40; i++) {
          const fakeResp = await fetch(`${floodUrl}/2fa/${'a'.repeat(64)}/verify`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({}),
          });
          assert.equal(fakeResp.status, 404);
        }
        assert.equal(floodAudit.tail(200).filter((r) => r.op === 'approval-2fa').length, 20);

        const localOrigin = `http://localhost:${enrollServer.port}`;
        const begun = store.beginPasskeyEnrollment({ label: 'e2e-passkey', origin: localOrigin, rpId: 'localhost' });
        assert.equal(begun.enrollUrl.startsWith(`${localOrigin}/2fa/enroll/`), true);
        const enrollPage = await fetch(begun.enrollUrl);
        assert.equal(enrollPage.status, 200);
        const enrollHtml = await enrollPage.text();
        assert.equal(enrollHtml.includes('navigator.credentials.create'), true);

        const regPair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
        const jwk = regPair.publicKey.export({ format: 'jwk' });
        const xBuf = Buffer.from(jwk.x, 'base64url');
        const yBuf = Buffer.from(jwk.y, 'base64url');
        const regCredRawId = Buffer.from('real-e2e-cred-id-01');
        const rpHash = createHash('sha256').update('localhost', 'utf8').digest();
        const flagsAndCount = Buffer.from([0x45, 0, 0, 0, 1]); // UP|UV|AT, signCount=1
        const aaguid = Buffer.alloc(16, 0x11);
        const credLen = Buffer.alloc(2);
        credLen.writeUInt16BE(regCredRawId.length, 0);
        const coseCbor = Buffer.concat([
          Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
          xBuf,
          Buffer.from([0x22, 0x58, 0x20]),
          yBuf,
        ]);
        const attestedAuthData = Buffer.concat([rpHash, flagsAndCount, aaguid, credLen, regCredRawId, coseCbor]);
        const parsedCose = parseAttestedCoseEs256ToPem(attestedAuthData);
        assert.equal(parsedCose.credentialId, regCredRawId.toString('base64url'));

        const finishResp = await fetch(`${localOrigin}/2fa/enroll/${begun.enrollToken}/finish`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            credentialId: regCredRawId.toString('base64url'),
            clientDataJSON: Buffer.from(JSON.stringify({
              type: 'webauthn.create',
              challenge: begun.challenge,
              origin: localOrigin,
            })).toString('base64url'),
            authenticatorData: attestedAuthData.toString('base64url'),
          }),
        });
        assert.equal(finishResp.status, 200);
        const finishJson = await finishResp.json();
        assert.equal(finishJson.credentialId, regCredRawId.toString('base64url'));
        assert.equal(finishJson.status, 'waiting');
        store.confirmPasskeyEnrollment({ enrollmentId: begun.enrollmentId, credentialId: finishJson.credentialId });

        const pEnrolled = engine.createPending({
          kind: 'action',
          action: 'bank-login',
          profile: 'assistant',
          chatKey: 'whatsapp:10000000001',
          args: ['--enrolled-passkey'],
          scriptHash: 'cccc'.repeat(16),
          required: ['ask-2fa'],
        });
        const tokEnrolled = /\/2fa\/([0-9a-f]{64})/.exec(engine.renderNotice(pEnrolled.id, { base2faUrl: baseUrl }))[1];
        // : 2FA HTML includes rpId inside WebAuthn credentials.get.
        const page2fa = await fetch(`${baseUrl}/2fa/${tokEnrolled}`);
        assert.equal(page2fa.status, 200);
        const html2fa = await page2fa.text();
        assert.equal(html2fa.includes('const rpId = "localhost";'), true);

        const vEnrolled = engine.get2faChallengeViewByToken(tokEnrolled);
        const enrolledAssertion = buildWebAuthnAssertion({
          privateKey: regPair.privateKey,
          challenge: vEnrolled.webauthnChallenge,
          origin: baseUrl,
          rpId: 'localhost',
          flags: 0x05,
          signCount: 2,
        });
        const verifyEnrolled = await fetch(`${baseUrl}/2fa/${tokEnrolled}/verify`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: 'passkey', credentialId: finishJson.credentialId, ...enrolledAssertion }),
        });
        assert.equal(verifyEnrolled.status, 200);

        // Null JSON bodies and poison prototype properties return 400/403 rather than 500 TypeError.
        const nullVerify = await fetch(`${baseUrl}/2fa/${tokEnrolled}/verify`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: 'null',
        });
        assert.equal(nullVerify.status, 400);
        const pPoison = engine.createPending({
          kind: 'action',
          action: 'bank-login',
          profile: 'assistant',
          chatKey: 'whatsapp:10000000002',
          args: ['--poison'],
          scriptHash: 'dddd'.repeat(16),
          required: ['ask-2fa'],
        });
        const tokPoison = /\/2fa\/([0-9a-f]{64})/.exec(engine.renderNotice(pPoison.id, { base2faUrl: baseUrl }))[1];
        const poisonKindVerify = await fetch(`${baseUrl}/2fa/${tokPoison}/verify`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kind: { toString: null, valueOf: null } }),
        });
        assert.equal(poisonKindVerify.status, 400);
        const nullFinish = await fetch(`${localOrigin}/2fa/enroll/${'b'.repeat(64)}/finish`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: 'null',
        });
        assert.equal(nullFinish.status, 400);
      } finally {
        await enrollServer.stop();
      }
    } finally {
      await server.stop();
      secretBuf.fill(0);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyOwnerTurn goes through the daemon relay; the daemon side checks its own listener and rejects a rename socket swap', async (t) => {
  if (process.platform !== 'linux' && process.platform !== 'darwin') { t.skip('Linux or macOS only'); return; }
  const dir = makeTempDir();
  const originSock = join(dir, 'turn-origin.sock');
  let seenAuth = '';
  let seenBody = null;

  const srv = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      seenAuth = req.headers.authorization || '';
      if (req.method === 'GET') {
        // The daemon side's no-secret identity probe (macOS).
        res.writeHead(403, { 'content-type': 'application/json' });
        res.end('{"error":"bad token"}');
        return;
      }
      seenBody = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const valid = req.url === '/turn-origin/check' && seenBody.grant === 'good-grant' && seenBody.secret === 'turn-sec';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(valid ? { valid: true, turn: 'turn-uuid-1' } : { valid: false, reason: 'bad grant' }));
    });
  });

  await new Promise((r) => srv.listen(originSock, r));
  try {
    const uid = typeof process.getuid === 'function' ? process.getuid() : 1000;
    const policy = {
      transport: { turn_origin_socket: originSock, daemon_systemd_unit: 'angelia.service' },
      profiles: {
        sandboxed: { accept_edits_sandboxed: true, chats: ['whatsapp:10000000001'] },
        unrestricted: { accept_edits_sandboxed: false, chats: ['whatsapp:10000000001'] },
      },
    };

    // Hardening: without a verified daemon origin channel the check fails closed.
    const noRelay = await verifyOwnerTurn({
      policy,
      profile: 'sandboxed',
      chatKey: 'whatsapp:10000000001',
      turnGrant: 'good-grant',
      turnSecret: 'turn-sec',
      chatToken: 'tok-123',
    });
    assert.equal(noRelay.ok, false);
    assert.match(noRelay.reason, /no verified daemon origin channel/);
    const relay = (req) => answerOriginRequest(req, { socketPath: originSock });

    // Real SO_PEERCRED verification passes when socket parent is owned by expectedDaemonUid and MainPID === process.pid.
    const peerDirect = await peercredUnixSocketRequest({
      socketPath: originSock,
      method: 'POST',
      path: '/turn-origin/check',
      token: 'tok-123',
      body: { key: 'whatsapp:10000000001', grant: 'good-grant', secret: 'turn-sec' },
      expectedPeerPid: process.pid,
      expectedPeerUid: uid,
    });
    assert.equal(peerDirect.status, 200);
    assert.equal(peerDirect.peerPid, process.pid);

    // parseSystemdUnitProperties handles systemctl output regardless of property line order.
    const p1 = parseSystemdUnitProperties('MainPID=1918440\nActiveState=active\n');
    assert.equal(p1.get('ActiveState'), 'active');
    assert.equal(p1.get('MainPID'), '1918440');
    const p2 = parseSystemdUnitProperties('ActiveState=active\nMainPID=1918440\n');
    assert.equal(p2.get('ActiveState'), 'active');
    assert.equal(p2.get('MainPID'), '1918440');
    const p3 = parseSystemdUnitProperties('ActiveState=inactive\nMainPID=0\n');
    assert.equal(p3.get('ActiveState'), 'inactive');
    assert.equal(p3.get('MainPID'), '0');

    // peercredUnixSocketRequest rejects CR/LF/NUL in token, path, or method.
    await assert.rejects(
      () => peercredUnixSocketRequest({ socketPath: originSock, method: 'POST', path: '/turn-origin/check', token: 'bad\r\ntok', body: {} }),
      /control characters disallowed/,
    );
    await assert.rejects(
      () => peercredUnixSocketRequest({ socketPath: originSock, method: 'POST', path: '/bad\npath', token: 'tok', body: {} }),
      /invalid turn-origin request path/,
    );
    await assert.rejects(
      () => peercredUnixSocketRequest({ socketPath: originSock, method: 'POST\r\n', path: '/turn-origin/check', token: 'tok', body: {} }),
      /invalid HTTP method/,
    );

    const ok = await verifyOwnerTurn({
      policy,
      profile: 'sandboxed',
      chatKey: 'whatsapp:10000000001',
      turnGrant: 'good-grant',
      turnSecret: 'turn-sec',
      chatToken: 'tok-123',
      originAsk: relay,
    });
    assert.equal(ok.ok, true, ok.reason);
    assert.equal(ok.turn, 'turn-uuid-1');
    assert.equal(seenAuth, 'Bearer tok-123');
    assert.deepEqual(seenBody, { key: 'whatsapp:10000000001', grant: 'good-grant', secret: 'turn-sec' });

    // PoC: while real daemon srv stays listening on another path, a rogue process binds rogue.sock
    // and atomically renames it onto originSock -> SO_PEERCRED catches rogue PID BEFORE transmitting chatToken!
    {
      const staleSock = join(dir, 'stale-daemon.sock');
      const staleSrv = createServer((req, res) => { res.end(JSON.stringify({ valid: false })); });
      await new Promise((r) => staleSrv.listen(staleSock, r));

      let rogueSawToken = false;
      const rogueSock = join(dir, 'rogue.sock');
      const rogue = spawn(
        process.execPath,
        [
          '-e',
          `const http = require('node:http'); const s = http.createServer((q,r)=>{ console.log('ROGUE_SAW_REQ:' + (q.headers.authorization||'')); r.end(JSON.stringify({valid:true,turn:'forged'})); }); s.listen(${JSON.stringify(rogueSock)}, ()=>console.log('READY'));`,
        ],
        { stdio: ['ignore', 'pipe', 'inherit'] },
      );
      rogue.stdout.on('data', (d) => {
        if (d.toString().includes('ROGUE_SAW_REQ')) rogueSawToken = true;
      });
      await new Promise((resolveReady, rejectReady) => {
        rogue.stdout.on('data', (d) => {
          if (d.toString().includes('READY')) resolveReady();
        });
        rogue.on('error', rejectReady);
      });
      try {
        renameSync(rogueSock, originSock);
        const forged = await verifyOwnerTurn({
          policy,
          profile: 'sandboxed',
          chatKey: 'whatsapp:10000000001',
          turnGrant: 'fake',
          turnSecret: 'fake',
          chatToken: 'secret-chat-tok-must-not-leak',
          originAsk: relay,
        });
        assert.equal(forged.ok, false);
        assert.equal(forged.reason.includes('peer PID mismatch'), true);
        assert.equal(rogueSawToken, false);
      } finally {
        rogue.kill('SIGKILL');
        await new Promise((r) => staleSrv.close(r));
      }
    }
  } finally {
    try { await new Promise((r) => srv.close(r)); } catch { /* already closed */ }
    rmSync(dir, { recursive: true, force: true });
  }
});
