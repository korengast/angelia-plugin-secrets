// The 2FA page and its factors: what the page says, who may add a factor, and what wrong answers lock.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { ApprovalEngine, TwoFactorStore, base32Decode, computeTotp } from '../src/broker/approvals.mjs';
import { Auth2faServer } from '../src/broker/web/auth-2fa-server.mjs';
import { makeTempDir } from './helpers/index.mjs';

const T0 = 1_700_000_010_000;
const MIN = 60_000;

/** A store with one TOTP factor, the engine and the page. `clock.ms` moves all three. */
async function setup(t, { server = {} } = {}) {
  const dir = makeTempDir(t);
  const clock = { ms: T0 };
  const now = () => clock.ms;
  const path = join(dir, '2fa.json');
  const store = new TwoFactorStore(path, { now });
  store.load();
  const begun = store.beginTotpEnrollment({ label: 'phone' });
  const seed = base32Decode(begun.secretBase32);
  const code = () => computeTotp(seed, Math.floor(clock.ms / 30_000));
  store.confirmTotpEnrollment({ enrollmentId: begun.enrollmentId, code: code() });
  clock.ms += 30_000;
  const engine = new ApprovalEngine({ twoFactorStore: store, now });
  const web = new Auth2faServer({ approvalEngine: engine, twoFactorStore: store, port: 0, ...server });
  const base = await web.start();
  t.after(() => web.stop());
  let n = 0;
  const h = { dir, path, clock, now, store, engine, web, base, code };
  /** A new request, each from another profile, so the limit for requests does not count. */
  h.ask = (o = {}) => {
    const p = engine.createPending({ action: 'web-login', profile: `p${n++}`, chatKey: 'whatsapp:10000000009', args: ['auto'], required: ['ask-2fa'], ...o });
    const token = /\/2fa\/([0-9a-f]{64})/.exec(engine.renderNotice(p.id, { base2faUrl: base }))[1];
    return { id: p.id, url: `${base}/2fa/${token}` };
  };
  h.post = async (url, body) => {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, json: await r.json() };
  };
  h.totp = (req, value) => h.post(`${req.url}/verify`, { kind: 'totp', code: value });
  return h;
}

test('the 2FA page says what the message says: the site, the entry, the page and what the yes opens', async (t) => {
  const h = await setup(t);
  const login = (host, title) => h.ask({
    view: { type: 'login', host, entries: [{ title, user: '', group: '', site: '' }], args: [], scope: { type: 'once' },
      page: { address: `${host}/login`, isNew: true, hosts: ['evil.example'], moreHosts: 0, unread: false, hidden: 0, fragment: '' } },
    required: ['ask', 'ask-2fa'],
  });
  const bank = login('hb2.bankleumi.co.il', 'Bank <b>');
  const other = login('site.example', 'Site');
  const page = async (req, lang) => (await fetch(req.url, { headers: { 'accept-language': lang } })).text();
  const html = await page(bank, 'en-US');
  for (const there of ['wants to log in to Leumi', 'Bank &lt;b&gt;', 'New page: ⁨`hb2.bankleumi.co.il/login`', 'sends to another host: ⁨`evil.example`', 'Your yes: for one login only']) assert.ok(html.includes(there), there);
  assert.doesNotMatch(html, /\/secret approve|<b>/, 'not the code for the chat, and no markup from the vault');
  assert.match(await page(other, 'en'), /wants to log in to ⁨site\.example/);
  assert.match(await page(bank, 'he-IL,he;q=0.9'), /מבקש להיכנס ללאומי/);
});
