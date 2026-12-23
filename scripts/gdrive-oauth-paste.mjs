#!/usr/bin/env node
// Phone-friendly Google OAuth for the live Drive check.
//
// Step A (start): writes a pending PKCE verifier + state (0600) and prints a consent URL
// whose redirect is http://127.0.0.1:<port>. On a phone the redirect page fails to load;
// the human copies the full address-bar URL (it carries a one-time code) and pastes it back.
// Step B (finish): reads that pasted URL from STDIN (never argv), checks state, exchanges the
// code with the PKCE verifier, and writes an authorized_user credentials file (0600).
// The default scope reaches only files that this app opened or made. `--scope drive` reaches the whole Drive.
// It never prints the code, the client secret, or any token.
//
//   node scripts/gdrive-oauth-paste.mjs start  --client <client.json> --state-dir <dir> [--scope drive.file|drive]
//   node scripts/gdrive-oauth-paste.mjs finish --client <client.json> --state-dir <dir> --out <creds.json>   < pasted-url
import { createHash, randomBytes } from 'node:crypto';
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, unlinkSync, writeSync, constants } from 'node:fs';
import { join } from 'node:path';

const SCOPES = { drive: 'https://www.googleapis.com/auth/drive', 'drive.file': 'https://www.googleapis.com/auth/drive.file' };
const REDIRECT = 'http://127.0.0.1:53682/';

function parseArgs(argv) {
  const out = { cmd: argv[0], scope: 'drive.file' };
  for (let i = 1; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--client') out.client = argv[++i];
    else if (k === '--state-dir') out.stateDir = argv[++i];
    else if (k === '--out') out.out = argv[++i];
    else if (k === '--scope') out.scope = argv[++i];
    else throw new Error(`unknown argument: ${k}`);
  }
  if (!['start', 'finish'].includes(out.cmd)) throw new Error('first argument must be start or finish');
  if (!out.client || !out.stateDir) throw new Error('--client and --state-dir are required');
  if (!SCOPES[out.scope]) throw new Error('--scope must be drive or drive.file');
  return out;
}

function writePrivate(path, text) {
  if (existsSync(path)) unlinkSync(path);
  const fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try { writeSync(fd, text); } finally { closeSync(fd); }
}

function loadClient(path) {
  const j = JSON.parse(readFileSync(path, 'utf8'));
  const c = j.installed ?? j;
  if (!c.client_id || !c.client_secret) throw new Error('client file lacks client_id/client_secret');
  return c;
}

const b64url = (buf) => buf.toString('base64url');

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function main() {
  const a = parseArgs(process.argv.slice(2));
  const client = loadClient(a.client);
  mkdirSync(a.stateDir, { recursive: true, mode: 0o700 });
  const pendingPath = join(a.stateDir, 'oauth-pending.json');

  if (a.cmd === 'start') {
    const verifier = b64url(randomBytes(48));
    const state = b64url(randomBytes(16));
    writePrivate(pendingPath, JSON.stringify({ verifier, state, scope: a.scope, created: Date.now() }));
    const u = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    u.search = new URLSearchParams({
      client_id: client.client_id,
      redirect_uri: REDIRECT,
      response_type: 'code',
      scope: SCOPES[a.scope],
      access_type: 'offline',
      prompt: 'consent',
      state,
      code_challenge: b64url(createHash('sha256').update(verifier).digest()),
      code_challenge_method: 'S256',
    }).toString();
    process.stdout.write(`${u.toString()}\n`);
    return;
  }

  if (!a.out) throw new Error('--out is required for finish');
  const pending = JSON.parse(readFileSync(pendingPath, 'utf8'));
  if (Date.now() - pending.created > 60 * 60 * 1000) throw new Error('pending consent is older than 1 hour; run start again');
  const pasted = await readStdin();
  let back;
  try { back = new URL(pasted); } catch { throw new Error('stdin is not a URL'); }
  if (back.searchParams.get('error')) throw new Error(`consent returned error: ${back.searchParams.get('error')}`);
  if (back.searchParams.get('state') !== pending.state) throw new Error('state mismatch; use the URL from the latest start');
  const code = back.searchParams.get('code');
  if (!code) throw new Error('no code in the pasted URL');

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      code,
      client_id: client.client_id,
      client_secret: client.client_secret,
      redirect_uri: REDIRECT,
      grant_type: 'authorization_code',
      code_verifier: pending.verifier,
    }),
  });
  /** @type {any} */
  const tok = await res.json().catch(() => ({}));
  if (!res.ok || !tok.refresh_token) {
    throw new Error(`token exchange failed (HTTP ${res.status}): ${tok.error || 'no refresh_token'}`);
  }
  writePrivate(a.out, JSON.stringify({
    type: 'authorized_user',
    client_id: client.client_id,
    client_secret: client.client_secret,
    refresh_token: tok.refresh_token,
  }));
  unlinkSync(pendingPath);
  process.stdout.write(`ok: credentials written (0600), scope=${tok.scope}\n`);
}

main().catch((err) => {
  process.stderr.write(`gdrive-oauth-paste: ${err.message}\n`);
  process.exit(1);
});
