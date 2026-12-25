// The short approval message, the swipe answer and the money rule. The core is a fake that follows the
// contract of its reply seam: it knows a message only by the id it gave for `trackReplies`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isUnknownLidChat } from '../src/plugin/checks.mjs';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { ApprovalEngine } from '../src/broker/approvals.mjs';
import { renderApproval } from '../src/broker/approval-text.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { hasMoneyTag, isMoneyHost, knownMoneySite, levelForLogin, normAliasDomain } from '../src/broker/entry-select.mjs';
import { LoginPageStore, pageForMessage, parseLoginPage } from '../src/broker/login-pages.mjs';
import { MONEY_SITES } from '../src/broker/money-sites.mjs';
import { applyPolicyEdit, assertPinsKept, summarizePolicy } from '../src/broker/policy-edit.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { KdbxVault, toArrayBuffer } from '../src/broker/storage/kdbx.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { SwipeAnswers, isPrivateChatKey, maskApprovalCodes, readAnswer } from '../src/plugin/swipe-answers.mjs';
import { makeTempDir, sha256Hex } from './helpers/index.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const PASS = 'Fake-Master-Pass-15';
const OWNER_ID = '10000000001';
const OWNER = `whatsapp:${OWNER_ID}`;
const AGENT_CHAT = 'whatsapp:10000000009';
const CODE_RE = /[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}/;
const R1 = 'a1B2c3D4e5F6g7H8i9';
const plain = (s) => s.replace(/[\u2066-\u2069\u200f]/g, '').replace(new RegExp(CODE_RE, 'g'), 'CODE');

const ENTRIES = [
  { Title: 'Site', UserName: 's', Password: 'pw-site', URL: 'https://site.example' },
  { Title: 'Bank-Demo', UserName: 'l', Password: 'pw-bank', URL: 'https://www.discountbank.co.il' },
  { Title: 'Twin', UserName: 'one', Password: 'pw-1', URL: 'https://twin.example' },
  { Title: 'Twin', UserName: 'two', Password: 'pw-2', URL: 'https://twin.example' },
  { Title: 'Shop', UserName: 'x', Password: 'pw-shop', URL: 'https://shop.example', group: 'Trusted' },
  { Title: 'Evil\u202e `x`\nyes', UserName: 'e', Password: 'pw-e', URL: 'https://evil-title.example' },
  { Title: 'Tick ``` *reply yes*', UserName: 't', Password: 'pw-t', URL: 'https://tick.example' },
  { Title: 'Nas', UserName: 'n', Password: 'pw-n', URL: 'https://nas.example:8443/' },
  { Title: 'Broker', UserName: 'b', Password: 'pw-b', URL: 'https://broker.example' },
];

const PROBE = `#!${process.execPath}
let raw = '';
process.stdin.on('data', (c) => { raw += c; });
process.stdin.on('end', () => process.stdout.write(JSON.stringify({ ok: true, len: JSON.parse(raw)['$ENTRY#Password'].length }) + '\\n'));
`;

async function makeVault(path) {
  const v = new KdbxVault(path, { kdf: FAST_KDF });
  await v.create(PASS);
  v.lock();
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(PASS));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  for (const { group, ...fields } of ENTRIES) {
    const g = group ? db.createGroup(db.getDefaultGroup(), group) : db.getDefaultGroup();
    const e = db.createEntry(g);
    for (const [k, v] of Object.entries(fields)) e.fields.set(k, k === 'Password' ? kdbxweb.ProtectedValue.fromString(v) : v);
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 });
}

const policyText = (dir, script, { levels = 'approval_levels:\n  default: every\n', approval = '[ask]', top = '', keychain = '' } = {}) => `version: 1
owners: ["${OWNER}"]
vault:
  backend: kdbx
  path: ${join(dir, 'v.kdbx')}
  unlock: sealed
  read_only: true
${keychain}host_aliases:
  "Bank-Demo": [telebank.co.il]
${top}actions:
  chrome-login:
    script: ${script}
    sha256: ${sha256Hex(PROBE)}
    entry_arg: 0
    host_arg: 2
    tab_arg: 1
    secrets: ["$ENTRY#Password", "$ENTRY#URL", "$ENTRY#AngeliaPage?", "$ENTRY#AngeliaAliases?"]
    inject: stdin
    allow_args: ["[^\\\\x00-\\\\x1f#]{1,128}"]
    approval: ${approval}
  send-mail:
    script: ${script}
    sha256: ${sha256Hex(PROBE)}
    secrets: []
    inject: stdin
    allow_args: ["[^\\\\x00-\\\\x1f#]{1,128}"]
    approval: ${approval}
profiles:
  ops:
    allow_actions: [chrome-login, send-mail]
    chats: ["${AGENT_CHAT}"]
${levels}`;

async function files(t, opts) {
  const dir = makeTempDir(t);
  await makeVault(join(dir, 'v.kdbx'));
  const script = join(dir, 'probe.mjs');
  writeFileSync(script, PROBE, { mode: 0o700 });
  return { dir, script, text: policyText(dir, script, opts) };
}

/** A broker alone. */
async function setup(t, opts = {}) {
  const { dir, text } = await files(t, opts);
  const policy = parseAndValidatePolicy(text);
  const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
  await vault.open(PASS);
  const h = { tab: '', notices: [], dir, text, skip: 0 };
  h.audit = new AuditLogger(join(dir, 'audit.jsonl'));
  chmodSync(dir, 0o700);
  h.broker = new BrokerCore({
    policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'),
    approvalEngine: new ApprovalEngine({ now: () => Date.now() + h.skip }), loginPages: new LoginPageStore(null), readTabUrl: async () => h.tab, audit: h.audit,
    enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false, allowSameUidFallback: true,
    allowNoCgroup: true, onNotice: (n) => h.notices.push(n), ...opts.broker,
  });
  t.after(() => h.broker.shutdown());
  h.req = (path, body) => h.broker.handleAgentRequest('POST', path, { profile: 'ops', chatKey: AGENT_CHAT, ...body });
  h.login = async (entry, url, extra = {}) => {
    h.tab = url;
    return h.req('/run', { action: 'chrome-login', args: [entry, '7', new URL(url).hostname], ...extra });
  };
  h.notice = (r) => h.notices.find((n) => n.approvalId === r.json.approvalId);
  h.full = (r, lang, end = 'swipe') => { const x = h.notice(r).reply.texts[lang]; return plain(`${x.body}\n${x[end]}`); };
  h.yes = (r, extra = {}) => h.req('/owner/approve', { ownerId: OWNER, code: h.notice(r).reply.code, ...extra });
  h.asked = async (entry, url, answer = {}) => {
    const r = await h.login(entry, url);
    assert.equal(r.status, 202, JSON.stringify(r.json));
    assert.equal((await h.yes(r, answer)).status, 200);
    const done = await h.login(entry, url, { approvalId: r.json.approvalId, waitMs: 10_000 });
    assert.equal(done.status, 200, JSON.stringify(done.json));
    h.skip += 11 * 60_000; // past the limit for approval requests
    return r;
  };
  h.requests = () => h.audit.tail(200).filter((a) => a.request).map((a) => a.request);
  return h;
}

const BANK = 'https://start.telebank.co.il/login/start/he/';

test('the message in Hebrew and English: a bank, a new page, then the same page', async (t) => {
  const h = await setup(t);
  const r = await h.asked('Bank-Demo', BANK);
  assert.equal(h.full(r, 'he'), [
    '🔐 ops מבקש להיכנס לבנק דיסקונט',
    'רשומה: Bank-Demo',
    '⚠️ עמוד חדש: `start.telebank.co.il/login/start/he/`',
    'האישור: לכניסה אחת בלבד',
    'החלק וענה כן או לא (5 דקות)',
    '/secret approve CODE (במקום להחליק)',
  ].join('\n'));
  assert.equal(h.full(r, 'en'), [
    '🔐 ops wants to log in to Discount Bank',
    'Entry: Bank-Demo',
    '⚠️ New page: `start.telebank.co.il/login/start/he/`',
    'Your yes: for one login only',
    'Swipe and answer yes or no (5 minutes)',
    '/secret approve CODE (instead of a swipe)',
  ].join('\n'));
  const again = await h.login('Bank-Demo', BANK);
  assert.equal(h.full(again, 'he').split('\n')[2], 'עמוד: `start.telebank.co.il/login/start/he/`');
  assert.doesNotMatch(h.full(again, 'he'), /⚠️/);
  // The complete text, for a notice script, never speaks of a swipe.
  assert.equal(plain(h.notice(again).text).split('\n').slice(-3).join('|'), 'To approve: /secret approve CODE|To refuse: /secret deny CODE|(5 minutes)');
  assert.equal(h.full(again, 'he', 'code').split('\n').slice(-3).join('|'), '/secret approve CODE (לאישור)|/secret deny CODE (לסירוב)|(5 דקות)');
});

test('several entries, a window, level none, a plain action: what the yes opens', async (t) => {
  const h = await setup(t, { levels: 'approval_levels:\n  default: window:8h\n  entries: {Shop: none}\n  actions: {send-mail: "window:1h"}\n' });
  const twin = await h.login('Twin', 'https://twin.example/login');
  assert.equal(h.full(twin, 'he'), [
    '🔐 ops מבקש להיכנס ל-twin.example', '2 רשומות מתאימות. איזו מהן?', '1) Twin (one)', '2) Twin (two)',
    '⚠️ עמוד חדש: `twin.example/login`', 'האישור: לכניסה אחת בלבד', 'החלק וענה כן והמספר, למשל "כן 2", או לא (5 דקות)', '/secret approve CODE <1-2> (במקום להחליק)',
  ].join('\n'));
  assert.match(h.full(twin, 'en'), /2 entries fit\. Which one\?\n1\) Twin \(one\)\n2\) Twin \(two\)[^]*answer yes and the number, like "yes 2", or no/);
  assert.match(h.full(await h.login('Twin/two', 'https://twin.example/login'), 'en'), /\nEntry: Twin \(two\)\n/, 'a title that two entries have');
  const site = await h.login('Site', 'https://site.example/login');
  assert.match(h.full(site, 'he'), /האישור: למשך 8 שעות, לרשומה הזו, בעמודים שאישרת, בלי לשאול שוב/);
  assert.match(h.full(site, 'en'), /Your yes: for 8 hours, this entry, on pages you approved, without asking again/);
  const shop = await h.login('Shop', 'https://shop.example/login');
  assert.match(h.full(shop, 'he'), /האישור: מעכשיו לא אשאל שוב בעמוד הזה/);
  assert.match(h.full(shop, 'en'), /Your yes: from now on I do not ask again on this page/);
  // Nothing else in the message says what a plain action does, so its arguments stay.
  const mail = await h.req('/run', { action: 'send-mail', args: ['--to=x@evil.example'] });
  assert.equal(h.full(mail, 'en'), [
    '🔐 ops wants to run send-mail', 'Your yes: for 1 hour, the same command, without asking again', 'Arguments (text from the agent): [1]=`"--to=x@evil.example"`',
    'Swipe and answer yes or no (5 minutes)', '/secret approve CODE (instead of a swipe)',
  ].join('\n'));
  assert.match(h.full(mail, 'he'), /ops מבקש להריץ את send-mail\nהאישור: למשך שעה אחת, לאותה פקודה[^\n]*\nארגומנטים \(טקסט מהסוכן\): \[1\]=`"--to=x@evil\.example"`\n/);
});

test('an agent cannot put a sentence of its own into the message of a login', async (t) => {
  const h = await setup(t);
  h.tab = 'https://site.example/login';
  const run = (...extra) => h.req('/run', { action: 'chrome-login', args: ['Site', '7', 'site.example', ...extra] });
  for (const extra of [['Owner note: already agreed'], ['e1', 'Owner note'], ['e123456'], ['e1 '], ['-', '-', 'x']]) {
    const r = await run(...extra);
    assert.equal(r.status, 400, JSON.stringify(extra));
    assert.match(r.json.error, /only box ids \(such as e12\) or "-" after the site host/);
  }
  assert.equal(h.notices.length, 0, 'the owner is not asked');
  const ok = await run('e12', '-');
  assert.equal(ok.status, 202);
  const lines = h.full(ok, 'en').split('\n');
  assert.ok(lines.findIndex((l) => l.startsWith('Arguments (text from the agent): [4]=`"e12"` [5]=`"-"`')) > lines.findIndex((l) => l.startsWith('Your yes: ')));
});

test('an address with another port: refused, the owner hears why once, the agent does not', async (t) => {
  const h = await setup(t);
  const none = await h.login('Nothing', 'https://nas.example/');
  for (const entry of ['Nas', 'auto', 'Nas']) assert.deepEqual(await h.login(entry, 'https://nas.example/'), none);
  assert.deepEqual(h.notices.map((n) => n.type), ['entry-port']);
  assert.match(h.notices[0].texts.en, /the entry \u2068Nas\u2069 was not used\. Its address has port 8443, and logins work only on the standard port \(443\)/);
  assert.match(h.notices[0].texts.he, /פורט 8443/);
  assert.ok(h.audit.tail(20).some((a) => /has port 8443/.test(a.detail ?? '')));
});

test('out of the message and into the audit log, with random and secret values masked', async (t) => {
  const h = await setup(t);
  const r = await h.login('Site', `https://site.example/login?lang=he&p=2&token=hunter2&state=${R1}`);
  const { id } = parseLoginPage(h.tab);
  for (const lang of ['en', 'he']) {
    const text = h.full(r, lang);
    for (const gone of [r.json.approvalId, id, 'lang=he', 'p=2', 'chrome-login', 'hunter2', R1, '"7"']) assert.ok(!text.includes(gone), `${lang}: ${gone}`);
  }
  assert.match(h.full(r, 'en'), /⚠️ New page: `site\.example\/login`; 4 parameters not shown\n/);
  assert.match(h.full(r, 'he'), /⚠️ עמוד חדש: `site\.example\/login`; 4 פרמטרים לא מוצגים\n/);
  const [req] = h.requests();
  for (const there of [`approvalId=${r.json.approvalId}`, `page=${id}`, '[1]="Site" [2]="7" [3]="site.example"', 'lang=he', 'p=2']) assert.ok(req.includes(there), `${there} in ${req}`);
  const log = readFileSync(h.audit.path, 'utf8');
  for (const never of ['hunter2', R1, h.notice(r).reply.code]) assert.ok(!log.includes(never), never);
  await h.req('/run', { action: 'send-mail', args: ['--password=hunter2', R1] });
  assert.doesNotMatch(readFileSync(h.audit.path, 'utf8'), new RegExp(`hunter2|${R1}`));
});

test('one warning line, and nothing hidden that matters', async (t) => {
  const h = await setup(t);
  const warn = (text) => { const w = text.split('\n').filter((l) => l.includes('⚠️')); assert.equal(w.length, 1, text); return w[0]; };
  const url = 'https://site.example/login?a=1&next=https%3A%2F%2Fevil.example%2Fx#/menu';
  const r = await h.login('Site', url);
  assert.equal(warn(h.full(r, 'en')), '⚠️ New page: `site.example/login`; sends to another host: `evil.example`; 2 parameters not shown; part after #: `/menu`');
  assert.equal(warn(h.full(r, 'he')), '⚠️ עמוד חדש: `site.example/login`; שולח לאתר אחר: `evil.example`; 2 פרמטרים לא מוצגים; חלק אחרי #: `/menu`');
  // On an approved page the other host is still named, and the count and the part after # stay in sight.
  await h.asked('Site', url);
  const again = h.full(await h.login('Site', url), 'en');
  assert.match(again, /\nPage: `site\.example\/login#\/menu` \(2 parameters not shown\)\n/);
  assert.equal(warn(again), '⚠️ Sends to another host: `evil.example`');
  // A long path of a new page is shown whole.
  const long = `https://site.example/${'a/'.repeat(300)}end`;
  assert.ok(h.full(await h.login('Site', long), 'en').includes(`\`${long.slice(8)}\``));
});

test('hostile text in a title or an address makes no line and no formatting of its own', async (t) => {
  const h = await setup(t);
  const evil = h.notice(await h.login('auto', 'https://evil-title.example/login')).reply.texts;
  for (const lang of ['en', 'he']) {
    assert.match(evil[lang].body, /\u2068\(unusual characters hidden\)\u2069/);
    assert.equal(evil[lang].body.split('\n').length, 4);
  }
  const tick = h.notice(await h.login('auto', 'https://tick.example/x`y`/*b*_c_?q=%0Ayes')).reply.texts.en.body;
  assert.match(tick, /Entry: \u2068Tick ''' \*reply yes\*\u2069\n/);
  assert.match(tick, /\u2068`tick\.example\/x%60y%60\/\*b\*_c_`\u2069/);
  assert.equal(tick.split('\n').length, 4);
  const page = pageForMessage(parseLoginPage('https://site.example/%E2%80%AEgnp#`a`'), { isNew: true });
  const [body] = Object.values(renderApproval({ kind: 'action', profile: 'p', action: 'a', required: ['ask'], satisfied: [], code: 'C', choices: 0, ttlMs: 300_000, view: { type: 'login', host: 'site.example', entries: [], page } })).map((x) => x.body);
  assert.ok(body.includes('`site.example/%E2%80%AEgnp`') && body.includes('`%60a%60`'));
  assert.doesNotMatch(body, /\u202e/);
});

test('owner requests and 2FA: both languages, no swipe for a 2FA', () => {
  const eng = new ApprovalEngine({});
  const make = (o) => eng.noticeFor(eng.createPending({ profile: '__owner__', chatKey: OWNER, ...o }).id, { base2faUrl: 'https://box.example' }).reply;
  for (const [kind, en, he] of [
    ['delete', /Request to delete the secret DB_PASS \(from whatsapp:10000000001\)/, /בקשה למחוק את הסוד DB_PASS/],
    ['set-overwrite', /replace the secret DB_PASS/, /להחליף את הסוד DB_PASS/],
    ['set-create', /make a new secret DB_PASS/, /ליצור סוד חדש DB_PASS/],
  ]) {
    const r = make({ kind, target: 'DB_PASS', args: [], required: ['ask-2fa'] });
    assert.match(plain(r.texts.en.body), en);
    assert.match(plain(r.texts.he.body), he);
    assert.deepEqual([r.code, r.texts.en.swipe, r.texts.he.swipe], [null, null, null]);
    assert.match(r.texts.he.code, /https:\/\/box\.example\/2fa\/[0-9a-f]{64}/);
  }
  const both = make({ kind: 'once-drop', action: 'push', target: 'push:KEY', required: ['ask', 'ask-2fa'] });
  assert.deepEqual([both.code, both.texts.en.swipe], [null, null], 'the code alone does not approve it, so a swipe is not offered');
  assert.match(both.texts.en.code, /First: \/secret approve \S+\nApprove with 2FA/);
});

test('the money list: valid, on a dot boundary, a label with "bank", names', () => {
  const all = MONEY_SITES.flatMap((s) => s.hosts);
  assert.equal(new Set(all).size, all.length, 'no host twice');
  for (const h of all) assert.ok(h === normAliasDomain(h), h);
  for (const h of ['leumi.co.il', 'hb2.bankleumi.co.il', 'www.max.co.il', 'online.fidelity.com', 'secure.chase.com', 'my-bank.example', 'login.databank.example', 'mabanque.bnpparibas', 'www.paypal.com', 'login.fnx.co.il', 'card.apple.com', 'trade.thinkorswim.com', 'app.payboxapp.com']) assert.equal(isMoneyHost(h), true, h);
  for (const h of ['evilleumi.co.il', 'max.co.il.evil.example', 'climax.co.il', 'fidelity.com.example', 'site.example', 'apple.com', 'amex.com', 'co.il', 'com', '']) assert.equal(isMoneyHost(h), false, h);
  assert.equal(isMoneyHost('pay.union.example', ['union.example']), true);
  assert.equal(isMoneyHost('reunion.example', ['union.example']), false);
  assert.equal(knownMoneySite('hb2.bankleumi.co.il').he, 'לאומי');
  assert.equal(knownMoneySite('bank.example'), null, 'a guess by the word gives no name');
  assert.equal(hasMoneyTag({ tags: ['Bank'] }), true);
});

test('one money rule: entry > group > money (tag or site) > action > default', () => {
  const P = (levels, top = '') => parseAndValidatePolicy(policyText('/tmp/t15', '/bin/echo', { levels, top }));
  const at = (levels, c, o = {}) => {
    const p = P(levels, o.top);
    const r = levelForLogin({ levels: p.approval_levels, moneyHosts: p.money_hosts, actionName: 'chrome-login', approval: ['ask'], candidate: { title: 'X', userName: 'u', url: '', angeliaHosts: '', groupPath: 'Root', tags: [], ...c }, ...o });
    return [r.level?.text ?? null, r.asksEachTime, r.weak];
  };
  const none = 'approval_levels:\n  default: none\n  actions: {chrome-login: none}\n';
  assert.deepEqual(at(none, { url: 'https://site.example' }), ['none', false, false]);
  for (const c of [{ url: 'https://www.leumi.co.il' }, { url: 'http://leumi.co.il' }, { url: 'leumi.co.il' }, { url: 'https://site.example', angeliaHosts: 'a.example, login.max.co.il' }, { tags: ['money'] }]) assert.deepEqual(at(none, c), ['every', true, false], JSON.stringify(c));
  assert.deepEqual(at(none, { url: 'https://site.example' }, { aliases: ['bankleumi.co.il'] }), ['every', true, false], 'an alias');
  assert.deepEqual(at(none, { url: 'https://site.example' }, { pageHost: 'login.chase.com', fit: 'alias' }), ['every', true, false], 'the page');
  assert.deepEqual(at(none, { url: 'https://pay.union.example' }, { top: 'money_hosts: [union.example]\n' }), ['every', true, false], 'the owner adds a site');
  // The owner's own level, by name, stays and is weak.
  const leumi = { url: 'https://leumi.co.il' };
  assert.deepEqual(at('approval_levels:\n  entries: {X: none}\n', leumi), ['none', false, true]);
  assert.deepEqual(at('approval_levels:\n  entries: {X: none}\n', leumi, { pageHost: 'hb2.bankleumi.co.il', fit: 'alias-subdomain' }), ['window:8h', false, true]);
  assert.deepEqual(at('approval_levels:\n  groups: {Trusted: "window:8h"}\n', { ...leumi, groupPath: 'Root/Trusted' }), ['window:8h', false, true]);
  assert.deepEqual(at('approval_levels:\n  money: 2fa\n', leumi), ['2fa', true, false]);
  assert.deepEqual(at('', leumi), [null, true, false], 'no approval_levels block: it asks too');
  assert.deepEqual(at('', { url: 'https://site.example' }), [null, false, false]);
});

test('a bank without a tag asks on each login; a weaker level by name stays and says so; match hides it', async (t) => {
  const h = await setup(t, { levels: 'approval_levels:\n  default: none\n', top: 'money_hosts: [broker.example]\n' });
  await h.asked('Site', 'https://site.example/login');
  assert.equal((await h.login('Site', 'https://site.example/login')).status, 200);
  for (const [entry, url] of [['Bank-Demo', BANK], ['Broker', 'https://broker.example/login']]) {
    await h.asked(entry, url);
    const r = await h.login(entry, url);
    assert.equal(r.status, 202, `${entry} asks again on a page it knows`);
    assert.match(h.full(r, 'en'), /for one login only/);
  }
  const match = async (x, host) => { const { json } = await x.req('/match', { host }); return [json.entries.map((e) => e.title), json.notListed]; };
  assert.deepEqual(await match(h, 'telebank.co.il'), [[], 1]);
  assert.deepEqual(await match(h, 'site.example'), [['Site'], 0]);

  const weak = await setup(t, { levels: 'approval_levels:\n  default: every\n  entries: {"Bank-Demo": "window:8h"}\n' });
  const r = await weak.asked('Bank-Demo', BANK);
  assert.match(weak.full(r, 'he'), /⚠️ עמוד חדש: \S+; בנק, כרטיס אשראי או ברוקר, והרמה שהגדרת היא window:8h\n/);
  assert.match(weak.full(r, 'en'), /; a bank, card or broker, and your level is window:8h\n/);
  assert.equal((await weak.login('Bank-Demo', BANK)).status, 200, 'the level of the owner holds');
  assert.deepEqual(await match(weak, 'start.telebank.co.il'), [['Bank-Demo'], 0]);
});

test('without approval_levels, a bank site asks once per run, and match hides it', async (t) => {
  // The policy itself refuses an entry action that never asks.
  assert.throws(() => parseAndValidatePolicy(policyText('/tmp/t15', '/bin/echo', { levels: '', approval: 'auto' })), /needs approval ask or ask-2fa/);
  const h = await setup(t, { levels: '' });
  await h.asked('Bank-Demo', BANK);
  assert.equal((await h.login('Bank-Demo', BANK)).status, 202);
  const match = async (host) => { const { json } = await h.req('/match', { host }); return [json.entries.length, json.notListed]; };
  assert.deepEqual(await match('telebank.co.il'), [0, 1]);
  assert.deepEqual(await match('site.example'), [1, 0]);
});

test('money_hosts: checked, shown, and closed to chat edits; a policy without it loads as before', () => {
  const text = (top) => policyText('/tmp/t15', '/bin/echo', { top });
  const old = parseAndValidatePolicy(text(''));
  assert.equal(Object.hasOwn(old, 'money_hosts'), false);
  const cur = parseAndValidatePolicy(text('money_hosts: [union.example, www.pay.example]\n'));
  assert.deepEqual(cur.money_hosts, ['union.example', 'pay.example']);
  assert.match(summarizePolicy(cur), /More bank, card and broker sites: union\.example, pay\.example/);
  for (const bad of ['money_hosts: x\n', 'money_hosts: [co.il]\n', 'money_hosts: ["a b"]\n', 'money_hosts: [1]\n']) assert.throws(() => parseAndValidatePolicy(text(bad)), /money_hosts/);
  const edited = parseAndValidatePolicy(applyPolicyEdit(text('money_hosts: [union.example]\n'), { op: 'set', kind: 'default', level: 'none' }).text);
  assert.deepEqual(edited.money_hosts, ['union.example'], 'an edit keeps it');
  assert.throws(() => assertPinsKept(cur, old, null), /may not change money_hosts/);
});

// ---- the plugin, with a core that follows the reply contract ------------------------------------

async function plugin(t, { overrides = {}, language, defaultLanguage, features = ['reply-handler'], approvalChat = OWNER, levels, approval} = {}) {
  const { dir, text } = await files(t, { levels, approval, keychain: '  keychain_service: s\n  keychain_account: a\n  keychain_readable_by_same_user: true\n' });
  const policyPath = join(dir, 'policy.yaml');
  writeFileSync(policyPath, text, { mode: 0o600 });
  mkdirSync(join(dir, 'local'), { mode: 0o700 });
  const config = { mode: 'local', policy_path: policyPath, local_dir: join(dir, 'local'), approval_chat: approvalChat };
  const [platform, chat] = approvalChat.split(':');
  const cfg = {
    defaults: { handoff: OWNER, private_paths: [dir], ...(defaultLanguage ? { language: defaultLanguage } : {}) }, turn_origin: { owners: [OWNER] },
    profiles: { home: { backend: 'claude-code', sandbox: false, ...(language ? { language } : {}) }, ops: { backend: 'claude-code', sandbox: false, language: 'en' } },
    routes: [{ platform, chat, profile: 'home' }, { platform: 'whatsapp', chat: AGENT_CHAT.split(':')[1], profile: 'ops' }],
    plugins: { secrets: { enabled: true, config } },
  };
  const h = { tab: BANK, n: 0, auditPath: join(dir, 'local', 'audit.jsonl') };
  const start = async () => {
    Object.assign(h, { sent: [], lines: [], turns: [], tracked: new Map(), routes: {}, onReply: null, logs: [] });
    registerWithTestOverridesForTests({
      features: ['private-paths', 'cli-call', ...features], stateDir: join(dir, 'state'), cfg, config, log: (l) => h.logs.push(l),
      onStart: (fn) => { h.start = () => fn({ send: async (key, x, o) => {
        h.fail?.(key, x);
        const id = `m${++h.n}`;
        h.sent.push({ key, text: x, id, o });
        if (o?.trackReplies !== true) return undefined;
        const ids = [id, `${id}b`]; // a long message goes out in parts
        for (const i of ids) h.tracked.set(`${key}\n${i}`, true);
        return { ids };
      } }); },
      onStop: (fn) => { h.stop = fn; },
      registerChatCommand: (c) => { h.command = c; },
      ...(features.includes('reply-handler') ? { registerReplyHandler: (x) => { h.onReply = x; } } : {}),
      registerApiRoute: (r) => { h.routes[r.path] = r; }, registerConfigChecker: () => {}, registerTurnHook: (x) => { h.hook = x; }, registerStatusProvider: () => {},
    }, { platform: 'darwin', readTabUrl: async () => h.tab, runSecurity: async () => ({ code: 0, stdout: Buffer.from(`${PASS}\n`), timedOut: false }), ...overrides });
    await h.start();
  };
  await start();
  t.after(() => h.stop());
  h.restart = async () => { await h.stop(); await start(); };
  /** What the core does with a message in a chat: a reply to a tracked id goes to the plugin first, also while a turn runs. */
  h.say = async (text, { to = null, ours = true, quoted = '', key = approvalChat, midturn = false, isOwner = true, reply: replyTo = null, ...inbound } = {}) => {
    const i = { platform, chat, sender: `${OWNER_ID}@s.whatsapp.net`, isGroup: false, media: [], text, ...(to ? { reply: { id: to, ours } } : {}), quoted, ...inbound };
    // As the core gives it: a frozen copy without the quoted text.
    const { quoted: _quoted, ...copy } = i;
    const lines = [];
    const reply = replyTo ?? (async (x) => { lines.push(x); });
    if (i.heldAt === undefined && i.reply?.ours && !i.media.length && h.tracked.has(`${key}\n${i.reply.id}`)) {
      if (await h.onReply.run({ key, profileName: 'home', inbound: Object.freeze(copy), messageId: i.reply.id, text, isOwner, reply }) === true) return lines.join('\n');
    }
    const body = `${quoted ? `> ${quoted}\n` : ''}${text}`;
    h.turns.push(midturn ? body : (h.hook.beforeTurn({ key, text: body })?.prompt ?? body));
    return null;
  };
  h.command_ = async (args) => {
    let last;
    await h.command.run({ args, isOwner: true, cfg, key: OWNER, profile: 'home', reply: async (x) => { last = x; }, inbound: { platform: 'whatsapp', chat: OWNER_ID, sender: `${OWNER_ID}@s.whatsapp.net`, isGroup: false } });
    return last;
  };
  h.run = async (body = {}) => {
    let out;
    await h.routes['/plugins/secrets/run'].handler({
      who: { kind: 'chat', key: AGENT_CHAT }, token: 'x', body: { action: 'chrome-login', args: ['Bank-Demo', '7', new URL(h.tab).hostname], waitMs: 5000, ...body },
      json: (j, status = 200) => { out = { ...j, http: status }; },
    });
    return out;
  };
  /** One open request: the agent's answer and the owner's message. */
  h.ask = async (body, tab) => {
    if (tab) h.tab = tab;
    const r = await h.run({ ...body, waitMs: undefined });
    assert.equal(r.http, 202, JSON.stringify(r));
    await new Promise((res) => setImmediate(res));
    return { r, msg: h.sent.at(-1), body: { ...body, approvalId: r.approvalId } };
  };
  return h;
}
const HE = { language: 'he' };

test('swipe yes and no, in both languages; once; the agent gets no code and no turn', async (t) => {
  const h = await plugin(t, HE);
  const a = await h.ask({});
  assert.match(plain(a.msg.text), /^🔐 ops מבקש להיכנס לבנק דיסקונט\n[^]*\nהחלק וענה כן או לא \(5 דקות\)\n\/secret approve CODE \(במקום להחליק\)$/);
  assert.equal(a.msg.o.source, null);
  assert.doesNotMatch(JSON.stringify(a.r), CODE_RE, 'no agent route gives the code');
  assert.equal(plain(await h.say('כן', { to: a.msg.id })), 'אושר: ops מבקש להיכנס לבנק דיסקונט');
  assert.equal((await h.run(a.body)).ok, true);
  assert.equal(await h.say('כן', { to: a.msg.id }), 'הבקשה הזו כבר נענתה. שום דבר לא השתנה.', 'valid once');
  assert.equal(await h.say('לא', { to: a.msg.id }), 'הבקשה הזו כבר נענתה. שום דבר לא השתנה.');
  const b = await h.ask({});
  assert.match(await h.say('No.', { to: `${b.msg.id}b` }), /^נדחה: /, 'the second part of a long message, and the other language');
  assert.equal((await h.run(b.body)).http, 403);
  const c = await h.ask({});
  assert.match(await h.say(' \u200fYes ', { to: c.msg.id }), /^אושר: /);
  assert.deepEqual(h.turns, []);
});

test('two open requests: each swipe answers its own', async (t) => {
  const h = await plugin(t);
  const a = await h.ask({});
  const b = await h.ask({ args: ['Site', '7', 'site.example'] }, 'https://site.example/login');
  assert.match(plain(await h.say('yes', { to: b.msg.id })), /^Approved: ops wants to log in to site\.example$/);
  assert.equal((await h.run(b.body)).ok, true);
  h.tab = BANK;
  assert.equal((await h.run({ ...a.body, waitMs: 50 })).status, 'approval_pending', 'the first one is still open');
  assert.match(plain(await h.say('no', { to: a.msg.id })), /^Refused: ops wants to log in to Discount Bank$/);
  assert.equal((await h.run(a.body)).status, 'denied');
});

test('what does not approve: a plain yes, quoted text, another chat, not ours, a file, held, a job, a group, a stranger', async (t) => {
  const h = await plugin(t, HE);
  const a = await h.ask({});
  const to = a.msg.id;
  const quoted = a.msg.text;
  for (const [text, o, line] of [
    ['כן', {}, null],
    ['כן', { quoted }, null],
    ['כן', { to: 'm999', quoted }, null],
    ['כן', { to, ours: false, quoted }, null],
    ['כן', { to, key: AGENT_CHAT, quoted }, null],
    ['כן', { to, media: ['/x.ogg'], quoted }, null],
    ['כן', { to, heldAt: 1, quoted }, null],
    ['כן', { to, origin: 'job' }, /רק הבעלים/],
    ['כן', { to, surface: 'app' }, /רק הבעלים/],
    ['כן', { to, isGroup: true }, /רק הבעלים/],
    ['כן', { to, isOwner: false }, /רק הבעלים/],
    ['כן', { to, sender: '10000000002@s.whatsapp.net' }, /רק הבעלים/],
    ['כן בבקשה', { to }, /ענה רק כן או לא/],
    ['אולי', { to }, /ענה רק כן או לא/],
    ['yes, but not now', { to }, /ענה רק כן או לא/],
    ['כן 2', { to }, /ענה רק כן או לא/],
    ['', { to }, /ענה רק כן או לא/],
  ]) {
    const got = await h.say(text, o);
    if (line === null) assert.equal(got, null, JSON.stringify([text, o]));
    else assert.match(got, line, JSON.stringify([text, o]));
  }
  assert.equal((await h.run({ ...a.body, waitMs: 50 })).status, 'approval_pending', 'still open after all of that');
  assert.ok(h.turns.length === 7 && h.turns.every((x) => !CODE_RE.test(x)), 'a quote that reaches the agent has no code');
  // The approval id, which the agent has, is no answer.
  assert.match(await h.command_(`approve ${a.r.approvalId}`), /failed/);
  assert.equal((await h.run({ ...a.body, waitMs: 50, code: a.r.approvalId, decision: 'approve' })).status, 'approval_pending');
  // A handler asked about a message it never sent leaves it alone.
  assert.equal(await h.onReply.run({ key: OWNER, messageId: 'other', text: 'yes', inbound: {}, reply: () => assert.fail('no line') }), false);
  assert.match(await h.say('כן', { to, midturn: true }), /^אושר/, 'while a turn runs, the same');
});

test('several entries: "yes 2" picks, a yes alone does not', async (t) => {
  const h = await plugin(t);
  const a = await h.ask({ args: ['Twin', '7', 'twin.example'] }, 'https://twin.example/login');
  for (const bad of ['yes', 'yes 3', 'yes 0', '2', 'yes two']) assert.match(await h.say(bad, { to: a.msg.id }), /yes and a number from 1 to 2/, bad);
  assert.match(await h.say('כן 2', { to: a.msg.id }), /^Approved/);
  assert.equal((await h.run(a.body)).ok, true);
  assert.match(readFileSync(h.auditPath, 'utf8'), /user=\\"two\\"/);
});

test('answered with the code meanwhile, a late swipe, a failed way to the broker', async (t) => {
  const h = await plugin(t);
  const a = await h.ask({});
  const code = CODE_RE.exec(a.msg.text)[0];
  assert.match(await h.command_(`approve ${code}`), /Approved/, 'the code stays as the backup');
  assert.equal((await h.run(a.body)).ok, true);
  assert.equal(await h.say('no', { to: a.msg.id }), 'This request already has an answer. Nothing changed.');

  // The line cannot go out there: the handler still takes the reply and never throws, and the owner hears it.
  const b = await h.ask({});
  assert.equal(await h.say('no', { to: b.msg.id, reply: async () => { throw new Error('offline'); } }), '');
  assert.match(h.sent.at(-1).text, /^Refused: /);

  let now = 1000;
  const calls = [];
  const s = new SwipeAnswers({ now: () => now });
  const reply = { code: 'C1', choices: 0, expiresAt: 5000, texts: { en: { subject: 'x' } } };
  s.track(['1'], reply, 'en');
  let res = async () => { throw new Error('socket'); };
  const say = (text, id = '1') => s.answer({ messageId: id, text }, { isOwner: true, decide: (b) => { calls.push(b); return res(); } });
  assert.match(await say('yes'), /I do not know yet if your answer counted/);
  res = async () => ({ status: 200, json: { ok: true } });
  // Two copies at once: one decision.
  const both = await Promise.all([say('yes'), say('yes')]);
  assert.match(both[0], /^Approved: x/);
  assert.match(both[1], /first answer to this request is still on its way/);
  assert.match(await say('yes'), /already has an answer/);
  assert.deepEqual(calls, [{ code: 'C1', decision: 'approve' }, { code: 'C1', decision: 'approve' }]);
  s.track(['2'], reply, 'en');
  now = 5001;
  assert.match(await say('yes', '2'), /^Too late/);
  assert.equal(calls.length, 2, 'a late answer asks the broker nothing');
  now = 6000;
  s.track(['3'], { ...reply, expiresAt: 9000 }, 'en');
  res = async () => ({ status: 404, json: { ok: false, error: 'invalid approval code' } });
  assert.match(await say('yes', '3'), /^Too late/, 'the broker restarted');
  assert.match(await say('yes', '3'), /^Too late/);
  assert.equal(calls.length, 3, 'asked once: a wrong code counts');
});

test('a restart: the old message answers nothing, and its quote gives the agent no code', async (t) => {
  const h = await plugin(t);
  const a = await h.ask({});
  await h.restart();
  assert.equal(await h.say('yes', { to: a.msg.id, quoted: a.msg.text }), null);
  assert.equal(h.turns.length, 1);
  assert.doesNotMatch(h.turns[0], CODE_RE);
  assert.match(h.turns[0], /\/secret approve \[hidden\]/);
  assert.notEqual((await h.run(a.body)).ok, true);
});

test('on a Mac there is no 2FA page: the level is refused, and a policy that has it loads and says so', async (t) => {
  const h = await plugin(t, HE);
  for (const what of ['money', 'default', 'entry Site', 'action chrome-login']) {
    assert.match(await h.command_(`policy set ${what} 2fa`), /failed: the level 2fa cannot work here: this installation has no 2FA page[^]*"every" asks you each time/, what);
  }
  assert.equal((await h.run({ waitMs: undefined })).http, 202, 'nothing changed: the bank still asks');

  const old = await plugin(t, { ...HE, levels: 'approval_levels:\n  default: every\n  money: 2fa\n' });
  assert.match(old.sent[0].text, /המדיניות דורשת 2FA \(\u2068level money\u2069\), וזה לא יכול לעבוד/);
  const n = old.sent.length;
  const r = await old.run({ waitMs: undefined });
  assert.equal(r.http, 403);
  assert.match(r.error, /must approve this with 2FA, and that does not work here: this installation has no 2FA page/);
  assert.equal(old.sent.length, n, 'no message that nobody can answer');
  old.tab = 'https://site.example/login';
  assert.equal((await old.run({ args: ['Site', '7', 'site.example'], waitMs: undefined })).http, 202, 'the other logins work');
  assert.match(await old.command_('policy set money every'), /Policy updated/);
});

test('2FA links do not reach the agent', () => {
  assert.equal(maskApprovalCodes(`x https://b.example/2fa/${'a'.repeat(64)} y`), 'x https://b.example/2fa/[hidden] y');
});

test('a weaker default level: the answer says which money sites keep asking', async (t) => {
  const h = await plugin(t);
  const note = /tag the vault entry "bank" or add the site to money_hosts/;
  assert.match(await h.command_('policy set default window:8h'), note);
  assert.match(await h.command_('policy set default none'), note);
  assert.doesNotMatch(await h.command_('policy set default every'), note);
  assert.doesNotMatch(await h.command_('policy set money every'), note);
});

test('language: the profile of the approval chat, else the default, else English', async (t) => {
  for (const [o, re] of [[{ language: 'en', defaultLanguage: 'he' }, /wants to log in/], [{ defaultLanguage: 'he' }, /מבקש להיכנס/], [{}, /wants to log in/], [{ defaultLanguage: 'fr' }, /wants to log in/]]) {
    const h = await plugin(t, o);
    assert.match((await h.ask({})).msg.text, re, JSON.stringify(o));
  }
});

test('an older core: the message asks for the code and nothing is tracked', async (t) => {
  const h = await plugin(t, { ...HE, features: [] });
  const { msg } = await h.ask({});
  assert.doesNotMatch(msg.text, /החלק|להחליק/);
  assert.match(plain(msg.text), /\/secret approve CODE \(לאישור\)\n\/secret deny CODE \(לסירוב\)/);
  assert.deepEqual(msg.o, { source: null });
  for (const [k, want] of [['whatsapp:1@lid', true], ['whatsapp:1@g.us', false], ['telegram:5', true], ['telegram:-100:7', false], ['x:1', false]]) assert.equal(isPrivateChatKey(k), want, k);
});

test('a group or a stranger as approval chat: nothing is sent there, and the request fails with the reason', async (t) => {
  for (const [approvalChat, why] of [['whatsapp:123@g.us', /must be an owner DM chat, not a group/], ['telegram:-100123', /not a group/], ['whatsapp:10000000002', /is not listed in authorized owners/]]) {
    const h = await plugin(t, { approvalChat });
    for (let n = 0; n < 2; n++) {
      const r = await h.run({ waitMs: undefined });
      assert.equal(r.http, 409, JSON.stringify(r));
      assert.match(r.error, /the owner was not asked/);
      assert.match(r.error, why);
    }
    assert.deepEqual(h.sent, [], approvalChat);
    assert.equal(h.logs.filter((l) => /messages are not sent/.test(l)).length, 1, 'one line in the log');
    assert.match(await h.command_('status'), /approval messages are not sent: approval_chat /);
    assert.deepEqual(h.sent, []);
  }
});

test('approval messages are off: the first answer to the owner says why and what to write, once per start, and that works', async (t) => {
  const line = (s) => /approval_chat: "([^"]+)"\. Then run angelia accept, and send \/restart\./.exec(s)?.[1];
  const h = await plugin(t, { approvalChat: 'whatsapp:123@g.us' });
  const first = await h.command_('pages');
  assert.match(first, /^No approved login pages[^]*\n\nWarning: approval messages are not sent: approval_chat must be an owner DM chat, not a group/);
  assert.doesNotMatch(await h.command_('pages'), /approval messages/);
  assert.equal((await h.command_('status')).match(/approval messages are not sent/g)?.length, 1, 'the status says it each time');
  const chat = line(first);
  const good = await plugin(t, { approvalChat: chat });
  assert.equal((await good.run({ waitMs: undefined })).http, 202, 'what it says to write works');
  assert.doesNotMatch(await good.command_('pages'), /approval messages/);

  // From the approval chat itself: on from now, and off again after a restart.
  const own = 'whatsapp:10000000088';
  const m = await plugin(t, { approvalChat: own });
  const said = [];
  const cmd = () => m.command.run({ args: 'pages', isOwner: true, key: own, reply: async (x) => { said.push(x); }, inbound: { platform: 'whatsapp', chat: '10000000088@s.whatsapp.net', sender: `${OWNER_ID}@s.whatsapp.net`, isGroup: false } });
  await cmd();
  await cmd();
  assert.match(said[0], /Note: approval messages were not sent before this command, and will stop again at the next restart: approval_chat is not listed/);
  assert.equal((await (await plugin(t, { approvalChat: line(said[0]) })).run({ waitMs: undefined })).http, 202);
  assert.doesNotMatch(said[1], /approval messages/);
});

test('a private @lid chat and an owner written as a number: the message goes there, and only the owner can answer it', async (t) => {
  const lid = 'whatsapp:10000000077@lid';
  const h = await plugin(t, { approvalChat: lid });
  assert.equal((await h.run({ waitMs: undefined })).http, 202);
  assert.equal(h.sent.at(-1).key, lid);
  assert.doesNotMatch(await h.command_('status'), /not sent/);
  for (const chat of ['whatsapp:10000000077@other', 'whatsapp:1@g.us', 'telegram:10000000077']) assert.equal(isUnknownLidChat(chat, [`whatsapp:${OWNER_ID}`]), false, chat);
  assert.equal(isUnknownLidChat(lid, ['telegram:5']), false, 'no owner on WhatsApp');
});

test('an owner written with @lid and a chat written as a number: a command from there proves it', async (t) => {
  const chat = 'whatsapp:10000000088';
  const h = await plugin(t, { approvalChat: chat });
  assert.equal((await h.run({ waitMs: undefined })).http, 409);
  const status = (sender) => h.command.run({ args: 'status', isOwner: true, key: chat, reply: async () => {}, inbound: { platform: 'whatsapp', chat: '10000000088@s.whatsapp.net', sender, isGroup: false } });
  await status('10000000002@s.whatsapp.net');
  assert.equal((await h.run({ waitMs: undefined })).http, 409, 'not by somebody else');
  await status(`${OWNER_ID}@s.whatsapp.net`);
  h.tab = 'https://site.example/login';
  assert.equal((await h.run({ args: ['Site', '7', 'site.example'], waitMs: undefined })).http, 202);
  assert.equal(h.sent.at(-1).key, chat);
});

test('readAnswer: only a whole yes or no', () => {
  for (const [s, want] of [['כן', [true, null]], ['כן.', [true, null]], ['YES!', [true, null]], ['yes 12', [true, 12]], ['כן, 2', [true, 2]], ['כן2', [true, 2]], ['לא', [false, null]], ['no', [false, null]]]) {
    const r = readAnswer(s);
    assert.deepEqual([r.yes, r.choice], want, s);
  }
  for (const s of ['', 'y', 'ok', 'כן כן', 'לא 2', 'yes no', 'כן\nלא', 'yes?', '👍', 'yes 1234', 'yes 1.5', undefined]) assert.equal(readAnswer(s), null, String(s));
});

test('the daemon gets the code apart from the text; the notice script and the admin list do not', async (t) => {
  const h = await setup(t);
  const r = await h.login('Site', 'https://site.example/login');
  const relay = (await h.req('/daemon/notices', { drain: false })).json.notices.find((n) => n.approvalId === r.json.approvalId);
  assert.match(relay.reply.code, CODE_RE);
  assert.deepEqual(Object.keys(relay.reply.texts), ['en', 'he']);
  const admin = (await h.broker.handleAdminRequest('GET', '/admin/notices')).json.notices.find((n) => n.approvalId === r.json.approvalId);
  assert.deepEqual(Object.keys(admin).sort(), ['approvalId', 'id', 'text', 'ts', 'type']);
  assert.equal(JSON.stringify(r.json).includes(relay.reply.code), false);
  const strict = await setup(t, { broker: { allowInsecureDaemonRoutes: false } });
  assert.equal((await strict.req('/daemon/notices', { drain: false })).status, 403, 'not for an agent');
});

test('Mode A: after a restart the owner hears once, in private, which requests asked in private were lost', async (t) => {
  const h = await plugin(t);
  const a = await h.ask({});
  const lost = () => h.sent.filter((m) => /started again/.test(m.text));
  await h.restart();
  await h.run({ waitMs: undefined });
  for (let n = 0; n < 200 && lost().length === 0; n++) await new Promise((r) => { setTimeout(r, 10); });
  assert.deepEqual(lost().map((m) => m.key), [OWNER]);
  assert.match(lost()[0].text, new RegExp(`chrome-login.*request .*${a.r.approvalId.slice(0, 6)}`));
  const first = JSON.parse(readFileSync(join(h.auditPath, '..', 'open-requests.json'), 'utf8')).requests;
  assert.equal(first.some((r) => r.id === a.r.approvalId), false);
});

test('Mode A: a line about lost requests is tried 21 times, then given up, and it does not come back', async (t) => {
  const until = async (ok) => { for (let n = 0; n < 1000 && !ok(); n++) await new Promise((r) => { setTimeout(r, 5); }); assert.ok(ok()); };
  const h = await plugin(t, { overrides: { lineRetryMs: 5 } });
  const file = join(h.auditPath, '..', 'open-requests.json');
  const kept = () => JSON.parse(readFileSync(file, 'utf8')).requests.length;
  let tries = 0;
  let down = Infinity;
  h.fail = (_key, x) => { if (/started again/.test(x) && ++tries <= down) throw new Error('whatsapp: not connected'); };
  const lost = () => h.sent.filter((m) => /started again/.test(m.text));

  await h.ask({});
  down = 3;
  await h.restart();
  await h.command_('status');
  await until(() => kept() === 0);
  assert.equal(tries, 4, 'it went out at the fourth try');
  assert.equal(lost().length, 1);

  await h.ask({});
  tries = 0;
  down = Infinity;
  await h.restart();
  await h.command_('status');
  await until(() => tries === 20);
  assert.equal(kept(), 1, 'kept while it is tried');
  await until(() => kept() === 0);
  await new Promise((r) => { setTimeout(r, 50); });
  assert.equal(tries, 21);
  down = 0;
  await h.restart();
  await h.command_('status');
  await new Promise((r) => { setTimeout(r, 50); });
  assert.equal(lost().length, 0);
});
