// After the login and before anybody else may use the browser: is the password in anything that a
// script on these sites can read? Found, or not able to finish the check: the caller closes the browser.
import { createHash } from 'node:crypto';
import { CdpError } from './chrome.mjs';
import { LoginError } from './request.mjs';
import { pageScan } from './page-scripts.mjs';

/** The password in base64 as it shows inside a longer base64 text: one form for each of the 3 offsets. */
function base64Forms(bytes) {
  const out = [];
  for (let k = 0; k < 3; k++) {
    const all = Buffer.concat([Buffer.alloc(k), bytes]).toString('base64').replace(/=+$/, '');
    const part = all.slice(Math.ceil((k * 4) / 3), Math.floor(((k + bytes.length) * 4) / 3));
    if (part.length >= 6) out.push(part, part.replaceAll('+', '-').replaceAll('/', '_'));
  }
  return out;
}

/** The forms of the password that the check looks for. Another encoding, a split or a cipher passes. */
export function passwordNeedles(password) {
  const utf8 = Buffer.from(password, 'utf8');
  const utf16 = Buffer.from(password, 'utf16le');
  // btoa() in a page reads each character as one byte.
  // eslint-disable-next-line no-control-regex
  const latin1 = /^[\0-\xff]*$/.test(password) ? Buffer.from(password, 'latin1') : utf8;
  const url = encodeURIComponent(password);
  const html = password.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  const hashes = ['md5', 'sha1', 'sha256', 'sha512'].flatMap((a) => {
    const h = createHash(a).update(utf8).digest();
    return [h.toString('hex'), h.toString('hex').toUpperCase(), h.toString('base64').replace(/=+$/, '')];
  });
  const needles = [...new Set([
    password, url, url.replaceAll('%20', '+'), encodeURI(password),
    JSON.stringify(password).slice(1, -1), html, html.replaceAll('"', '&quot;'),
    utf8.toString('hex'), utf8.toString('hex').toUpperCase(), latin1.toString('hex'), ...base64Forms(utf8), ...base64Forms(utf16), ...base64Forms(latin1), ...hashes,
  ])];
  // For binary data (files, cached bodies): the same as bytes, one character for each byte.
  const byteNeedles = [...new Set([...needles.map((n) => Buffer.from(n, 'utf8').toString('latin1')), utf16.toString('latin1'), latin1.toString('latin1')])];
  return { needles, byteNeedles };
}

export function textHasPassword(text, { needles }) {
  if (typeof text !== 'string') return false;
  let plain = text;
  try { plain = decodeURIComponent(text); } catch { /* not URL-encoded */ }
  return needles.some((n) => text.includes(n) || plain.includes(n));
}

/**
 * Follows every write to localStorage and sessionStorage during the login. sessionStorage of an
 * earlier page on another site can not be read at the end, but it is still in this tab.
 */
export class StorageWatch {
  #has;
  #exposed = new Set();
  constructor(needles) { this.#has = (s) => textHasPassword(s, needles); }
  event({ method, params: p }) {
    if (!method.startsWith('DOMStorage.')) return;
    const area = JSON.stringify([p.storageId?.storageKey ?? p.storageId?.securityOrigin ?? '', p.storageId?.isLocalStorage === true]);
    const item = `${area} ${p.key}`;
    if (method === 'DOMStorage.domStorageItemsCleared') {
      for (const k of this.#exposed) if (k.startsWith(`${area} `)) this.#exposed.delete(k);
    } else if (method === 'DOMStorage.domStorageItemRemoved') {
      this.#exposed.delete(item);
    } else if (this.#has(p.key) || this.#has(p.newValue)) {
      this.#exposed.add(item);
    } else {
      this.#exposed.delete(item);
    }
  }
  get exposed() { return this.#exposed.size > 0; }
}

const judge = (answer) => {
  if (answer === 'found') throw new LoginError('password_exposed');
  if (answer === 'busy') throw new CdpError(); // checked again from the start, at most 3 times
  if (answer !== 'clean') throw new LoginError('check_incomplete');
};

/**
 * Throws `password_exposed` or `check_incomplete`; returns when everything was read and is clean.
 * @param {any} page the LoginPage after the login @param {any} needles @param {{ maxBytes?: number, maxMs?: number }} [limits]
 */
export async function checkPasswordGone(page, needles, { maxBytes = 64 * 1024 * 1024, maxMs = 10_000 } = {}) {
  const scan = { ...needles, maxBytes, maxMs };
  for (let tries = 1; ; tries++) {
    try {
      await checkOnce(page, needles, scan);
      return;
    } catch (err) {
      if (err instanceof LoginError && ['password_exposed', 'browser_closed'].includes(err.code)) throw err;
      // The page moved on in the middle: check all of it again, from the start.
      if (!(err instanceof CdpError) || tries === 3) throw new LoginError('check_incomplete');
      await page.settle({ quietMs: 500, loadMs: 5000 });
    }
  }
}

/** The part of the check that needs nothing in a page process. */
export async function checkFromOutside(page, needles) {
  if (page.storageWatch.exposed) judge('found');
  const { cookies } = await page.cdp.send('Storage.getCookies');
  if (cookies.some((c) => textHasPassword(c.name, needles) || textHasPassword(c.value, needles))) judge('found');
  const history = await page.send('Page.getNavigationHistory');
  if (history.entries.some((e) => textHasPassword(e.url, needles) || textHasPassword(e.title, needles))) judge('found');
}

async function checkOnce(page, needles, scan) {
  await checkFromOutside(page, needles);
  await page.eachFrame(async (call) => judge(await call(pageScan, scan, scan.maxMs + 5000)));

  // localStorage, databases, caches and files of every other site that the login passed through.
  const now = new URL(page.url).origin;
  for (const origin of page.origins) if (origin !== now) judge(await scanEmptyPageOn(page, origin, scan));
  if (page.storageWatch.exposed) judge('found');
}

/** Opens an empty page of our own on `origin` (no request leaves the browser) and scans from there. */
async function scanEmptyPageOn(page, origin, scan) {
  const tab = await page.openHelperTab();
  const off = tab.on((m) => {
    if (m.method !== 'Fetch.requestPaused') return;
    const { requestId, resourceType } = m.params;
    const answer = resourceType === 'Document'
      ? tab.send('Fetch.fulfillRequest', {
        requestId,
        responseCode: 200,
        responseHeaders: [{ name: 'content-type', value: 'text/html' }, { name: 'cache-control', value: 'no-store' }],
        body: Buffer.from('<!doctype html><title>check</title>').toString('base64'),
      })
      : tab.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' });
    answer.catch(() => {}); // a lost page: the scan below fails and says so
  });
  try {
    await tab.send('Network.enable');
    await tab.send('Network.setBypassServiceWorker', { bypass: true });
    await tab.send('Fetch.enable', { patterns: [{ urlPattern: '*' }] });
    const url = `${origin}/`;
    const nav = await tab.send('Page.navigate', { url });
    if (nav.errorText) throw new LoginError('check_incomplete');
    await tab.waitForUrl(url);
    return await tab.call(pageScan, { ...scan, origin }, scan.maxMs + 5000);
  } finally {
    off();
    await tab.close();
  }
}
