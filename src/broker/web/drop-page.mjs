function safeInlineJson(val) {
  return JSON.stringify(val)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Static nonce-CSP HTML page rendered for GET /d/<dropId>.
 * Never depends on server-side drop state so link-preview fetches are non-consuming and leak zero secret names.
 */
export function renderDropPageHtml(dropId, nonce) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Angelia Encrypted Secret Drop</title>
<style nonce="${nonce}">
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,sans-serif;max-width:540px;margin:2rem auto;padding:0 1rem;background:#111;color:#eee}
.card{border:1px solid #2e2e2e;border-radius:10px;padding:1.25rem;background:#181818}
h2{margin:0 0 .5rem;font-size:1.25rem}
.muted{color:#a1a1aa;font-size:.9rem;margin:0 0 1rem}
label{display:block;font-size:.9rem;color:#d4d4d8;margin:.85rem 0 .3rem}
textarea,input{width:100%;font-size:1rem;padding:.6rem .75rem;border-radius:6px;border:1px solid #3f3f46;background:#222;color:#fff;font-family:ui-monospace,monospace}
textarea{min-height:110px;resize:vertical}
input[type=password]{font-family:inherit}
button{margin-top:1rem;width:100%;font-size:1rem;font-weight:600;padding:.65rem 1rem;border-radius:6px;border:0;background:#2563eb;color:#fff;cursor:pointer}
button:disabled{opacity:.55;cursor:not-allowed}
.hidden{display:none}
#status{margin-top:1rem;font-weight:600;word-break:break-word}
</style>
</head>
<body>
<div class="card">
  <h2 id="title">Encrypted One-Time Secret Drop</h2>
  <p id="subtitle" class="muted">Client-side P-256 ECDH + AES-256-GCM encryption in your browser.</p>
  <form id="drop-form" autocomplete="off">
    <div id="login-top" class="hidden">
      <label for="username-input">Username</label>
      <input id="username-input" name="angelia-drop-field-a" type="text" maxlength="512" autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore autocapitalize="off" spellcheck="false" placeholder="Login name or email">
      <label for="url-input">URL (optional)</label>
      <input id="url-input" type="text" maxlength="2048" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="https://example.com/login">
    </div>
    <label for="secret-input" id="secret-label">Secret value</label>
    <input id="passphrase-input" name="angelia-drop-field-b" class="hidden" type="password" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore spellcheck="false" placeholder="Enter vault passphrase">
    <textarea id="secret-input" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Paste secret value here"></textarea>
    <div id="login-otp" class="hidden">
      <label for="otp-input">TOTP seed (optional)</label>
      <input id="otp-input" name="angelia-drop-field-c" type="password" maxlength="1024" autocomplete="new-password" data-1p-ignore data-lpignore="true" data-bwignore spellcheck="false" placeholder="otpauth://totp/... or base32 seed">
    </div>
    <div id="notes-wrap" class="hidden">
      <label for="notes-input">Notes (optional)</label>
      <input id="notes-input" type="text" maxlength="1024" autocomplete="off" placeholder="Optional non-secret description">
    </div>
    <button id="submit-btn" type="submit">Encrypt &amp; Submit</button>
  </form>
  <div id="status"></div>
</div>
<script nonce="${nonce}">
const DROP_ID = ${safeInlineJson(dropId)};
const PROTOCOL_PREFIX = 'angelia-secrets-drop-v1:';
const rawHash = location.hash.startsWith('#') ? location.hash.slice(1) : location.hash;
const params = new URLSearchParams(rawHash);
if (rawHash && history && typeof history.replaceState === 'function') {
  history.replaceState(null, '', location.pathname);
}
const serverPubB64u = params.get('k') || '';
const submitTokenB64u = params.get('t') || '';
const dropKind = params.get('m') || '';
const dropTarget = params.get('l') || '';
const dropForm = params.get('f') || '';

const titleEl = document.getElementById('title');
const subtitleEl = document.getElementById('subtitle');
const secretLabelEl = document.getElementById('secret-label');
const secretTextarea = document.getElementById('secret-input');
const passphraseInput = document.getElementById('passphrase-input');
const notesWrap = document.getElementById('notes-wrap');
const notesInput = document.getElementById('notes-input');
const submitBtn = document.getElementById('submit-btn');
const statusEl = document.getElementById('status');
const formEl = document.getElementById('drop-form');
const loginTopEl = document.getElementById('login-top');
const loginOtpEl = document.getElementById('login-otp');
const usernameInput = document.getElementById('username-input');
const urlInput = document.getElementById('url-input');
const otpInput = document.getElementById('otp-input');

const isAutoUnlock = dropKind === 'auto-unlock';
const isUnlock = dropKind === 'unlock' || isAutoUnlock;
const isSet = dropKind === 'set';
const isLogin = isSet && dropForm === 'login';

if (!serverPubB64u || !submitTokenB64u || !dropKind || !dropTarget) {
  statusEl.textContent = 'Missing encryption fragment in link. Re-open the complete link from your DM or terminal.';
  submitBtn.disabled = true;
} else if (isUnlock) {
  titleEl.textContent = isAutoUnlock ? 'Turn On Auto-Unlock' : 'Unlock Secrets Vault';
  subtitleEl.textContent = isAutoUnlock
    ? 'This stores the vault password in the Keychain of your Mac, so the vault opens by itself after a restart. Every program of your Mac user can then read it.'
    : 'Encrypted in your browser; the URL fragment never leaves this device.';
  secretLabelEl.textContent = 'Vault passphrase';
  secretLabelEl.setAttribute('for', 'passphrase-input');
  secretTextarea.classList.add('hidden');
  passphraseInput.classList.remove('hidden');
} else if (isLogin) {
  titleEl.textContent = 'Set Login: ' + dropTarget;
  secretLabelEl.textContent = 'Password';
  secretLabelEl.setAttribute('for', 'passphrase-input');
  secretTextarea.classList.add('hidden');
  passphraseInput.classList.remove('hidden');
  passphraseInput.placeholder = 'Password';
  loginTopEl.classList.remove('hidden');
  loginOtpEl.classList.remove('hidden');
  notesWrap.classList.remove('hidden');
} else if (isSet) {
  titleEl.textContent = 'Set Secret: ' + dropTarget;
  secretLabelEl.textContent = 'Secret value for ' + dropTarget;
  notesWrap.classList.remove('hidden');
} else {
  titleEl.textContent = 'One-Time Secret for ' + dropTarget;
  secretLabelEl.textContent = 'One-time value (' + dropTarget + ')';
}

function b64uToBytes(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
}

function concatBytes() {
  let total = 0;
  for (let i = 0; i < arguments.length; i++) total += arguments[i].length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < arguments.length; i++) {
    out.set(arguments[i], offset);
    offset += arguments[i].length;
  }
  return out;
}

// Same rules as the broker, checked here first so a typing error costs no attempt and no retyping.
function checkLoginFields() {
  const urlVal = urlInput.value.trim();
  if (urlVal) {
    let u = null;
    try { u = new URL(urlVal); } catch { u = null; }
    if (!u || (u.protocol !== 'https:' && u.protocol !== 'http:')) return 'URL must be a full http:// or https:// address.';
  }
  const otpVal = otpInput.value.trim();
  if (otpVal) {
    if (/^otpauth:/i.test(otpVal)) {
      if (!/^otpauth:\\/\\/totp\\//i.test(otpVal)) return 'TOTP URI must start with otpauth://totp/.';
    } else {
      const seed = otpVal.replace(/[\\s-]+/g, '').toUpperCase().replace(/=+$/, '');
      if (!/^[A-Z2-7]{16,}$/.test(seed)) return 'TOTP seed must be base32 (A-Z, 2-7), at least 16 characters.';
    }
  }
  return '';
}

function clearInputs() {
  secretTextarea.value = '';
  passphraseInput.value = '';
  notesInput.value = '';
  usernameInput.value = '';
  urlInput.value = '';
  otpInput.value = '';
}

formEl.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!window.crypto || !window.crypto.subtle) {
    statusEl.textContent = 'Error: WebCrypto requires an HTTPS or localhost origin.';
    return;
  }
  const activeInput = (isUnlock || isLogin) ? passphraseInput : secretTextarea;
  const secretValue = activeInput.value;
  if (!secretValue) {
    statusEl.textContent = 'Please enter a value before submitting.';
    return;
  }
  const notesValue = isSet ? notesInput.value : '';
  if (isLogin) {
    const loginErr = checkLoginFields();
    if (loginErr) {
      statusEl.textContent = 'Error: ' + loginErr;
      return;
    }
  }
  submitBtn.disabled = true;
  statusEl.textContent = 'Encrypting...';

  try {
    const enc = new TextEncoder();
    const serverPubBytes = b64uToBytes(serverPubB64u);
    const submitTokenBytes = b64uToBytes(submitTokenB64u);

    const clientKp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const clientPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', clientKp.publicKey));
    const importedServerPub = await crypto.subtle.importKey('raw', serverPubBytes, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: importedServerPub }, clientKp.privateKey, 256);

    const salt = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const info = concatBytes(enc.encode(PROTOCOL_PREFIX + DROP_ID + ':'), clientPubRaw, serverPubBytes);
    const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );

    const payloadObj = notesValue ? { v: 1, secret: secretValue, notes: notesValue } : { v: 1, secret: secretValue };
    if (isLogin) {
      if (usernameInput.value) payloadObj.userName = usernameInput.value;
      if (urlInput.value) payloadObj.url = urlInput.value;
      if (otpInput.value) payloadObj.otp = otpInput.value;
    }
    const plaintext = enc.encode(JSON.stringify(payloadObj));
    const aad = enc.encode(PROTOCOL_PREFIX + DROP_ID + ':' + dropKind + (dropForm ? '+' + dropForm : '') + ':' + dropTarget);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, aesKey, plaintext),
    );
    plaintext.fill(0);
    if (ciphertext.length > 49152) {
      statusEl.textContent = 'Error: encrypted secret exceeds maximum size limit (48 KiB).';
      submitBtn.disabled = false;
      return;
    }

    const transcript = concatBytes(enc.encode(DROP_ID), clientPubRaw, salt, iv, ciphertext);
    const hmacKey = await crypto.subtle.importKey('raw', submitTokenBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const proof = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, transcript));

    const res = await fetch('/d/' + DROP_ID + '/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        clientPub: bytesToB64u(clientPubRaw),
        salt: bytesToB64u(salt),
        iv: bytesToB64u(iv),
        ciphertext: bytesToB64u(ciphertext),
        proof: bytesToB64u(proof),
      }),
    });
    const data = await res.json();
    // 422: a login field the broker refused; keep the typed values so only that field needs fixing.
    if (res.status === 422 || res.status === 429) {
      statusEl.textContent = 'Error: ' + (data.error || 'invalid field') + '. Fix it and submit again.';
      submitBtn.disabled = false;
      return;
    }
    clearInputs();
    if (res.ok && data.ok) {
      statusEl.textContent = 'Success: ' + (data.status || 'submitted') + '. You can close this page.';
    } else {
      statusEl.textContent = 'Error: ' + (data.error || ('HTTP ' + res.status));
      if (res.status === 403 || res.status === 429) submitBtn.disabled = false;
    }
  } catch (err) {
    clearInputs();
    statusEl.textContent = 'Error: ' + (err && err.message ? err.message : String(err));
    submitBtn.disabled = false;
  }
});
</script>
</body>
</html>`;
}
