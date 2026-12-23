// @ts-nocheck: these two functions run in the page (DOM types), not in Node.
// They run in an isolated world: they see the page's DOM and storage, but the page's scripts
// cannot see them, their arguments, or replace a built-in that they use. Each function is
// self-contained, because only its source text goes to the browser. Results hold fixed codes and
// booleans, and the page's address for the check in Node; never page text.

/**
 * Titles and headings that ask a person for one more proof. Each part names the act ("enter the code"), because
 * a signed-in page can have a heading such as "Security check" or "Two-factor authentication" too.
 */
export const EXTRA_STEP = [
  "(verify|confirm|make sure|check)( that)? (it.?s|it is)( really)? you\\b",
  '(verify|confirm) your identity',
  '^(?!.*\\bhow to\\b).*\\b(enter|type|sent you|send you|get)\\b.{0,30}\\b(verification|security|one.?time|authentication|login|sign.?in|[4-8].?digit) (pass)?code',
  '^(?!.*\\bhow to\\b).*\\b(enter|type) (the|your)( (backup|recovery|access|sms))? (pass)?code\\b',
  '\\bcode (we|was) (just )?sent',
  '^(your )?(verification|one.?time) (pass)?code\\W*$',
  '(authentication|verification) (is )?required',
  'open (your|the) ([a-z]+ )?authenticator',
  '^(please )?check your phone\\W*$',
  'approve (the |this |your )?(sign|log).?in',
  'unusual (sign|log).?in(?!.{0,20}\\b(alerts?|notifications?|settings)\\b)',
  '(not|are you) a robot|(are you|you are|you.?re)( a)? human',
  '\\u05e7\\u05d5\\u05d3 \\u05d0\\u05d9\\u05de\\u05d5\\u05ea|\\u05d0\\u05d9\\u05de\\u05d5\\u05ea \\u05d6\\u05d4\\u05d5\\u05ea|\\u05e7\\u05d5\\u05d3 \\u05d7\\u05d3.?\\u05e4\\u05e2\\u05de\\u05d9',
].join('|');

/**
 * A: { op: 'look' | 'fill' | 'submit' | 'focus', expect: {protocol, hostname, port, pathname?, href?},
 *      selectors, fields: { user?, password?, code? } }
 * 'look' gives the address to Node, which decides if this is the approved page (one rule, not copied
 * here). The fill then wants exactly that address (expect.href).
 * The page check and the fill are one synchronous call, so no navigation can happen between them.
 */
export function pageLogin(A) {
  'use strict';
  const guard = () => {
    if (window.top !== window) return 'not_top_frame';
    if (location.protocol !== A.expect.protocol) return 'wrong_scheme';
    if (location.hostname !== A.expect.hostname) return 'wrong_host';
    if (location.port !== A.expect.port) return 'wrong_port';
    if (A.expect.pathname !== undefined && location.pathname !== A.expect.pathname) return 'wrong_path';
    if (A.expect.href !== undefined && location.href !== A.expect.href) return 'wrong_page';
    return '';
  };
  const here = A.op === 'look' ? (window.top === window ? '' : 'not_top_frame') : guard();
  const world = globalThis;
  if (here) return { error: here };

  const all = (root, sel, acc = []) => {
    for (const e of root.querySelectorAll(sel)) acc.push(e);
    for (const e of root.querySelectorAll('*')) if (e.shadowRoot) all(e.shadowRoot, sel, acc);
    return acc;
  };
  const visible = (e) => {
    if (!e.getClientRects().length) return false;
    const s = getComputedStyle(e);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };
  const TEXTY = ['text', 'email', 'tel', 'number', ''];
  const type = (e) => (e.getAttribute('type') || 'text').toLowerCase();
  const attr = (e, n) => (e.getAttribute(n) || '').toLowerCase();
  const usable = (e) => e instanceof HTMLInputElement && visible(e) && !e.disabled && !e.readOnly;

  let named;
  try {
    named = {};
    for (const k of Object.keys(A.selectors)) named[k] = all(document, A.selectors[k]).filter(visible);
  } catch {
    return { error: 'bad_selector' };
  }
  const list = all(document, 'input').filter(usable);
  const texty = list.filter((e) => TEXTY.includes(type(e)));

  // The one-time code: one box, or a row of one-character boxes.
  const marked = (e) => attr(e, 'autocomplete').includes('one-time-code')
    || /(^|[^a-z])(otp|totp|2fa|mfa)([^a-z]|$)|one.?time|(verification|auth(entication|enticator)?|security|sms).?code/.test(`${attr(e, 'name')} ${attr(e, 'id')}`);
  const row = texty.filter((e) => e.getAttribute('maxlength') === '1');
  const shortNumber = (e) => /^(numeric|decimal)$/.test(attr(e, 'inputmode')) || type(e) === 'number' || type(e) === 'tel'
    || (Number(e.getAttribute('maxlength')) >= 6 && Number(e.getAttribute('maxlength')) <= 8);
  let codes = named.code ? named.code.slice(0, 1) : [];
  let maybe = false;
  if (!A.selectors.code) {
    const one = texty.find(marked);
    if (row.length >= 6 && row.length <= 10) codes = row;
    else if (one) codes = [one];
    else if (texty.length === 1 && shortNumber(texty[0]) && !list.some((e) => type(e) === 'password')) {
      codes = [texty[0]];
      maybe = true;
    }
  }
  const strong = codes.length > 0 && !maybe;

  const pass = A.selectors.password ? named.password[0] : list.find((e) => type(e) === 'password');
  let user = null;
  if (A.selectors.user) user = named.user[0];
  else {
    const free = texty.filter((e) => !(strong && codes.includes(e)));
    if (pass) {
      const i = list.indexOf(pass);
      user = free.filter((e) => list.indexOf(e) < i).pop();
    } else {
      // A text box alone can be a search box on a page that still loads its login form. It counts only
      // when it says that it is for a user name; with another name, the entry needs a selector.
      const says = (e) => `${attr(e, 'name')} ${attr(e, 'id')}`;
      const search = (e) => /search|query/.test(`${says(e)} ${attr(e, 'role')} ${attr(e, 'autocomplete')}`) || e.closest('search, [role=search]');
      user = free.find((e) => /username|email/.test(attr(e, 'autocomplete'))) || free.find((e) => type(e) === 'email' && !search(e))
        || free.find((e) => /user|log.?in|log.?on|sign.?in|e.?mail|account|identifier|member|customer/.test(says(e)) && !search(e)) || null;
    }
  }

  if (A.op === 'look') {
    // A step that only a person can do: a CAPTCHA that is on the page, or a title that asks for one more proof.
    // A guess from the outside of the page. It is used only where the login would else count as done or as refused.
    const big = (e) => { const b = e.getBoundingClientRect(); return visible(e) && b.width >= 150 && b.height >= 40; };
    const CAPTCHA = /recaptcha\/(api2|enterprise)\/(anchor|bframe)|hcaptcha\.com|challenges\.cloudflare\.com|arkoselabs\.com|funcaptcha\.com|captcha-delivery\.com/;
    const captcha = all(document, 'iframe').some((e) => CAPTCHA.test(e.src) && !/size=invisible/.test(e.src) && big(e))
      || all(document, '.cf-turnstile, .g-recaptcha, .h-captcha').some((e) => attr(e, 'data-size') !== 'invisible' && big(e));
    const proof = new RegExp(A.extraStep, 'i');
    const asks = [document.title, ...all(document, 'h1, h2, [role=heading]').filter(visible).slice(0, 20).map((e) => e.textContent)].some((t) => proof.test(String(t).replace(/\s+/g, ' ').trim().slice(0, 200)));
    return {
      href: location.href, user: Boolean(user), userMarked: Boolean(user) && attr(user, 'autocomplete').includes('username'), userEmpty: Boolean(user) && !user.value, password: Boolean(pass), code: strong, maybeCode: maybe, extraStep: captcha || asks,
      success: Boolean(A.selectors.success) && named.success.length > 0,
    };
  }

  if (A.op === 'fill') {
    const f = A.fields;
    // All targets are checked before the first value goes in.
    if (f.password !== undefined && !pass) return { error: 'login_form_not_found' };
    if (f.user !== undefined && !user) return { error: 'login_form_not_found' };
    if (f.code !== undefined && !codes.length) return { error: 'login_form_not_found' };
    if (f.password !== undefined && !(pass instanceof HTMLInputElement && type(pass) === 'password')) return { error: 'password_target_not_password' };
    if (f.user !== undefined && !(user instanceof HTMLInputElement && TEXTY.includes(type(user)))) return { error: 'user_target_not_text' };
    if (f.code !== undefined && !codes.every((e) => e instanceof HTMLInputElement && [...TEXTY, 'password'].includes(type(e)))) return { error: 'code_target_not_text' };
    const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    const put = (e, v, secret) => {
      // An earlier field's event handler runs page code; check the page and the box again.
      const now = guard();
      if (now) return now;
      e.focus();
      if (guard()) return guard();
      if (secret && type(e) !== 'password') return 'password_target_not_password';
      setValue.call(e, v);
      world.lastInput = e;
      e.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertText' }));
      e.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
      return '';
    };
    const jobs = [];
    if (f.user !== undefined) jobs.push([user, f.user, false]);
    if (f.password !== undefined) jobs.push([pass, f.password, true]);
    if (f.code !== undefined) {
      if (codes.length > 1) codes.slice(0, f.code.length).forEach((e, i) => jobs.push([e, f.code[i], false]));
      else jobs.push([codes[0], f.code, false]);
    }
    for (const job of jobs) {
      const error = put(...job);
      if (error) return { error };
    }
    return { ok: true };
  }

  const last = world.lastInput && world.lastInput.isConnected ? world.lastInput : null;
  if (A.op === 'focus') {
    if (!last) return { error: 'login_form_not_found' };
    last.focus();
    return { ok: true };
  }
  // submit: the named button, or the first submit button of the form of the last filled box.
  let button = null;
  if (A.selectors.submit) {
    button = named.submit[0];
    if (!button) return { state: 'missing' };
  } else if (last && last.form) {
    button = [...last.form.elements, ...last.form.querySelectorAll('input[type=image]')]
      .find((e) => (e instanceof HTMLButtonElement || e instanceof HTMLInputElement) && /^(submit|image)$/.test(e.type) && visible(e));
  }
  if (!button && last && !last.form && !A.selectors.submit) {
    // No form: the only button in the smallest part of the page that holds the box and a button.
    // More than one button (show password, other ways to sign in): press Enter, do not guess.
    for (let part = last.parentNode; part && !button; part = part.parentNode || part.host) {
      const near = [...(part.querySelectorAll?.('button, [role=button], input[type=submit], input[type=button]') || [])].filter(visible);
      if (near.length > 1) break;
      button = near[0] || null;
    }
  }
  if (!button) return { state: 'enter' };
  if (button.disabled || button.getAttribute('aria-disabled') === 'true') return { state: 'disabled' };
  // After this call returns: a click that navigates would drop the answer.
  setTimeout(() => { if (!guard()) button.click(); }, 0);
  return { state: 'clicked' };
}

/**
 * Looks for the password in everything that page scripts of this frame's origin can read.
 * S: { needles, byteNeedles, maxBytes, maxMs, origin }. With `origin`, another page here is 'incomplete'. Answer: 'clean' | 'found' | 'incomplete'.
 */
export async function pageScan(S) {
  'use strict';
  const FOUND = new Error('found');
  const INCOMPLETE = new Error('incomplete');
  if (S.origin && location.origin !== S.origin) return 'incomplete';
  const end = Date.now() + S.maxMs;
  let left = S.maxBytes;
  const spend = (n) => {
    left -= n;
    if (left < 0 || Date.now() > end) throw INCOMPLETE;
  };
  const text = (s) => {
    if (typeof s !== 'string' || !s) return;
    spend(s.length);
    if (S.needles.some((n) => s.includes(n))) throw FOUND;
    if (s.includes('%')) {
      // "%7e" and "%7E" are the same byte: compare the decoded form too.
      const plain = s.replace(/(?:%[0-9a-f]{2})+/gi, (m) => { try { return decodeURIComponent(m); } catch { return m; } });
      if (S.needles.some((n) => plain.includes(n))) throw FOUND;
    }
  };
  const bytes = (buf) => {
    const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    spend(b.length);
    const parts = [];
    for (let i = 0; i < b.length; i += 32768) parts.push(String.fromCharCode(...b.subarray(i, i + 32768)));
    const s = parts.join('');
    if (S.byteNeedles.some((n) => s.includes(n))) throw FOUND;
  };
  const blob = async (b) => {
    if (b.size > left) throw INCOMPLETE;
    text(b.type);
    bytes(await b.arrayBuffer());
  };
  const seen = new Set();
  const value = async (v) => {
    if (typeof v === 'string') return text(v);
    if (v === null || typeof v !== 'object') return typeof v === 'number' || typeof v === 'bigint' ? text(String(v)) : undefined;
    if (seen.has(v)) return undefined;
    seen.add(v);
    spend(8);
    if (v instanceof Blob) {
      if (v instanceof File) text(v.name);
      return blob(v);
    }
    if (v instanceof ArrayBuffer || (globalThis.SharedArrayBuffer && v instanceof SharedArrayBuffer)) return bytes(v);
    if (ArrayBuffer.isView(v)) return bytes(new Uint8Array(v.buffer, v.byteOffset, v.byteLength));
    if (v instanceof CryptoKey) return v.extractable && v.type === 'secret' ? bytes(await crypto.subtle.exportKey('raw', v)) : undefined;
    if (v instanceof Map) {
      for (const [k, x] of v) { await value(k); await value(x); }
      return undefined;
    }
    if (v instanceof Set) {
      for (const x of v) await value(x);
      return undefined;
    }
    if (v instanceof RegExp) return text(v.source);
    if (v instanceof Error) { text(v.message); text(v.stack); }
    // A password kept as an array of characters or of character codes.
    if (Array.isArray(v) && v.length && v.every((x) => typeof x === 'string' && x.length === 1)) text(v.join(''));
    if (Array.isArray(v) && v.length && v.every((x) => Number.isInteger(x) && x >= 0 && x < 256)) bytes(Uint8Array.from(v));
    for (const k of Object.keys(v)) { text(k); await value(v[k]); }
    return undefined;
  };
  const done = (req) => new Promise((ok, no) => {
    req.onsuccess = () => ok(req.result);
    req.onerror = () => no(new Error('busy'));
    req.onblocked = () => no(new Error('busy'));
  });
  // An origin without storage (a sandboxed frame, a data: page) throws SecurityError. The page's
  // own scripts get the same error, so there is nothing to read.
  const allowed = async (open) => {
    try { return await open(); } catch (e) { if (e && e.name === 'SecurityError') return null; throw e; }
  };

  const dom = async () => {
    text(location.href);
    text(document.referrer);
    text(document.title);
    text(window.name);
    await value(history.state);
    for (const e of performance.getEntries()) text(e.name);
    const root = (r) => {
      text(r === document ? document.documentElement?.outerHTML : r.innerHTML);
      text(r === document ? document.documentElement?.textContent : r.textContent);
      if (r === document) text(document.body?.innerText);
      for (const e of r.querySelectorAll('*')) {
        if ('value' in e) text(typeof e.value === 'string' ? e.value : '');
        if (e.shadowRoot) root(e.shadowRoot);
      }
    };
    root(document);
  };
  const webStorage = async () => {
    for (const get of [() => localStorage, () => sessionStorage]) {
      const s = await allowed(get);
      if (!s) continue;
      for (let i = 0; i < s.length; i++) { const k = s.key(i); text(k); text(s.getItem(k)); }
    }
  };
  const idb = async () => {
    const dbs = await allowed(() => indexedDB.databases());
    for (const { name } of dbs || []) {
      text(name);
      const req = indexedDB.open(name);
      // The database went away after the listing: do not make a new one.
      req.onupgradeneeded = () => req.transaction.abort();
      const db = await done(req);
      db.onversionchange = () => db.close();
      try {
        for (const store of db.objectStoreNames) {
          text(store);
          const os = db.transaction(store, 'readonly').objectStore(store);
          const [keys, values] = await Promise.all([done(os.getAllKeys()), done(os.getAll())]);
          await value(keys);
          await value(values);
        }
      } finally {
        db.close();
      }
    }
  };
  const cacheStorage = async () => {
    const names = globalThis.caches ? await allowed(() => caches.keys()) : null;
    for (const name of names || []) {
      text(name);
      const c = await caches.open(name);
      for (const req of await c.keys()) {
        text(req.url);
        for (const [k, v] of req.headers) { text(k); text(v); }
        const res = await c.match(req, { ignoreVary: true });
        if (!res) continue;
        text(res.url);
        for (const [k, v] of res.headers) { text(k); text(v); }
        await blob(await res.blob());
      }
    }
  };
  const files = async () => {
    const top = navigator.storage?.getDirectory ? await allowed(() => navigator.storage.getDirectory()) : null;
    const walk = async (d) => {
      for await (const [name, h] of d.entries()) {
        text(name);
        spend(8);
        if (h.kind === 'directory') await walk(h);
        else await blob(await h.getFile());
      }
    };
    if (top) await walk(top);
    // Extra storage buckets hold their own copies of all of the above. Rare: refuse, do not guess.
    const buckets = navigator.storageBuckets ? await allowed(() => navigator.storageBuckets.keys()) : null;
    if (buckets && buckets.length) throw INCOMPLETE;
  };
  let timer;
  try {
    const work = (async () => {
      await dom();
      await webStorage();
      await idb();
      await cacheStorage();
      await files();
    })();
    await Promise.race([work, new Promise((_, no) => { timer = setTimeout(() => no(INCOMPLETE), S.maxMs); })]);
    return 'clean';
  } catch (e) {
    // Anything else can be the site at work on its storage: worth another try.
    return e === FOUND ? 'found' : e === INCOMPLETE ? 'incomplete' : 'busy';
  } finally {
    clearTimeout(timer);
  }
}
