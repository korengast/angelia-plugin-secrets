// Entry selection and approval levels for entry-parametric actions.
//
// Host rules are the same as examples/actions/chrome_login.py (`host_allowed`), so the broker can
// refuse a wrong host BEFORE the owner is asked; the pinned script still checks again.

import { MONEY_SITES } from './money-sites.mjs';
import { matchesPublicSuffix, parsePublicSuffixes, readPublicSuffixText } from './public-suffix.mjs';

const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export const PUBLIC_2LD = new Set([
  'co.il', 'org.il', 'net.il', 'ac.il', 'gov.il', 'muni.il', 'k12.il', 'idf.il', 'org.uk',
  'co.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.nz', 'co.za', 'com.br',
  'co.jp', 'com.cn', 'com.tr', 'co.in', 'github.io', 'herokuapp.com', 'vercel.app',
  'netlify.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com', 'blogspot.com',
  'appspot.com', 'azurewebsites.net', 'cloudfront.net', 's3.amazonaws.com',
]);

// Added by hand to the Public Suffix List: hosts where anybody can get a subdomain, so an entry stored
// on one of them fits only that exact host. chrome_login.py holds the same two lists (a test compares).
export const SHARED_HOSTING = new Set([
  'netlify.com', 'bandcamp.com', 'zendesk.com', 'freshdesk.com', 'atlassian.net', 'statuspage.io',
  'my.site.com', 'my.salesforce.com', 'nip.io', 'sslip.io', 'pythonanywhere.com',
  'wordpress.com', 'wpcomstaging.com', 'wpengine.com', 'wpenginepowered.com', 'pantheonsite.io',
  'kinsta.cloud', 'tumblr.com', 'substack.com', 'medium.com', 'ghost.io', 'bearblog.dev', 'hatenablog.com',
  'hatenablog.jp', 'livejournal.com', 'wixsite.com', 'wixstudio.com', 'wixstudio.io', 'editorx.io',
  'weebly.com', 'weeblysite.com', 'square.site', 'squarespace.com', 'webflow.io', 'framer.app',
  'framer.website', 'framer.ai', 'carrd.co', 'strikingly.com', 'mystrikingly.com', 'jimdosite.com',
  'jimdofree.com', 'site123.me', 'notion.site', 'super.site', 'softr.app', 'bubbleapps.io', 'glide.page',
  'durable.co', 'myshopify.com', 'bigcartel.com', 'ecwid.com', 'gumroad.com', 'itch.io', 'neocities.org',
  'surge.sh', 'tilda.ws', 'gitlab.io', 'bitbucket.io', 'codeberg.page', 'githubusercontent.com',
  'githubpreview.dev', 'github.dev', 'gitbook.io', 'readthedocs.io', 'readthedocs.org', 'sourceforge.net',
  'sourceforge.io', 'codepen.io', 'codepen.app', 'csb.app', 'stackblitz.io', 'webcontainer.io', 'jsfiddle.net',
  'glitch.me', 'repl.co', 'replit.app', 'replit.dev', 'lovable.app', 'bolt.host', 'v0.app', 'claude.app',
  'claudeusercontent.com', 'hf.space', 'streamlit.app', 'gradio.live', 'figma.site', 'canva.site',
  'sites.google.com', 'googleusercontent.com', 'withgoogle.com', 'translate.goog', 'run.app',
  'cloudfunctions.net', 'firebaseio.com', 'codespot.com', 'googlecode.com', 'googleapis.com', 'cloud.goog',
  'cloudworkstations.dev', 'trycloudflare.com', 'r2.dev', 'cloudflare.net', 'cdn.cloudflare.net', 'vercel.dev',
  'now.sh', 'fly.dev', 'onrender.com', 'railway.app', 'deno.dev', 'deno.net', 'edgecompute.app', 'ngrok.io',
  'ngrok.app', 'ngrok.dev', 'ngrok-free.app', 'ngrok-free.dev', 'loca.lt', 'lhr.life', 'serveo.net',
  'devtunnels.ms', 'ts.net', 'amplifyapp.com', 'elasticbeanstalk.com', 'awsapprunner.com', 'lightsail.aws',
  'on.aws', 'awsapps.com', 'azurestaticapps.net', 'azurecontainerapps.io', 'azure-api.net', 'azureedge.net',
  'azurefd.net', 'cloudapp.net', 'cloudapp.azure.com', 'windows.net', 'trafficmanager.net', 'sharepoint.com',
  'ondigitalocean.app', 'digitaloceanspaces.com', 'linodeusercontent.com', 'linodeobjects.com',
  'backblazeb2.com', 'herokussl.com', 'cloudaccess.net', 'dreamhosters.com', 'altervista.org',
  'alwaysdata.net', '000webhostapp.com', 'infinityfreeapp.com', 'hostingersite.com', 'plesk.page',
  'duckdns.org', 'dynu.net', 'dyndns.org', 'no-ip.org', 'ddns.net', 'hopto.org', 'zapto.org', 'sytes.net',
  'eu.org', 'myqnapcloud.com', 'synology.me', 'quickconnect.to', 'co.com', 'uk.com', 'us.com', 'eu.com',
  'de.com', 'br.com', 'cn.com', 'za.com', 'ru.com', 'sa.com', 'jpn.com', 'mex.com', 'gr.com', 'com.de',
  'com.se', 'gb.net', 'uk.net', 'hu.net', 'jp.net', 'se.net', 'in.net', 'ae.org', 'us.org', 'me.uk', 'ltd.uk',
  'plc.uk', 'nhs.uk', 'police.uk', 'web.id', 'my.id', 'gen.tr', 'web.tr', 'info.tr', 'idv.tw', 'idv.hk',
]);
// Second-level names registries sell under (co.kr, com.sg, ...): with a two-letter TLD never a parent.
export const CC_SECOND_LEVEL = new Set([
  'ac', 'co', 'com', 'edu', 'go', 'gob', 'gouv', 'gov', 'gv', 'k12', 'mil', 'ne', 'net', 'nom', 'or', 'org',
  'sch',
]);

let publicSuffixRules = null;
/** Why the vendored list cannot be used, or null. Without it no entry fits a subdomain. */
export let publicSuffixProblem = null;
try {
  publicSuffixRules = parsePublicSuffixes(readPublicSuffixText());
} catch (err) {
  publicSuffixProblem = `the public suffix data cannot be used, so entries fit only their exact hosts: ${err?.message || String(err)}`;
}

export const AUTO_ENTRY = 'auto';

export function normHost(h) {
  let s = String(h ?? '').trim().toLowerCase();
  while (s.endsWith('.')) s = s.slice(0, -1);
  return s.startsWith('www.') ? s.slice(4) : s;
}

function safeDomain(h) {
  const labels = h.split('.');
  if (!h || labels.length < 2 || labels.some((p) => !p)) return false;
  return !PUBLIC_2LD.has(h);
}

function asciiHost(h) {
  const a = String(h ?? '').toLowerCase();
  // eslint-disable-next-line no-control-regex
  return /^[\x00-\x7f]*$/.test(a) && HOST_RE.test(a) ? a : '';
}

/**
 * Host of an https URL as chrome_login.py reads it ("" when unusable). An address with another port than 443 gives
 * none: a login fills only on 443, and that can be another service on the same host.
 */
export function entryUrlHost(url) {
  const r = readEntryUrl(url);
  return r && r.port === '' ? r.host : '';
}

/** The port of the entry's address when it is what keeps the entry from this page host, else null. */
export function portThatBlocks(url, host) {
  const r = readEntryUrl(url);
  return r && r.port !== '' && r.host && (r.host === host || isSubdomainOf(host, asciiHost(r.host))) ? r.port : null;
}

/** { host, port } of an https URL, port '' for 443; or null. */
function readEntryUrl(url) {
  let u = String(url ?? '').trim();
  if (!u) return null;
  if (!u.includes('://')) u = `https://${u}`;
  let parsed;
  try {
    parsed = new URL(u);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  // WHATWG URL turns IDN into punycode; the script refuses non-ASCII hosts, so read the raw text too.
  const rawHost = /^https:\/\/(?:[^@/?#\\]*@)?([^:/?#\\]*)/i.exec(u)?.[1] ?? '';
  const h = normHost(rawHost);
  return { host: safeDomain(h) ? h : '', port: parsed.port };
}

/** The entry's own exact hosts: its URL host plus AngeliaHosts (comma separated). */
export function allowedHostsFor(url, angeliaHosts) {
  const hosts = new Set();
  const d = asciiHost(entryUrlHost(url));
  if (d) hosts.add(d);
  for (const item of String(angeliaHosts ?? '').split(',')) {
    const h = asciiHost(normHost(item));
    if (h && safeDomain(h)) hosts.add(h);
  }
  return hosts;
}

/** True for a name under which strangers can hold hosts, so no entry may match below it. */
function isSharedSuffix(h, rules) {
  if (!rules || matchesPublicSuffix(rules, h)) return true;
  if (PUBLIC_2LD.has(h) || SHARED_HOSTING.has(h) || h === 'amazonaws.com' || h.endsWith('.amazonaws.com')) return true;
  const labels = h.split('.');
  return labels.length === 2 && labels[1].length === 2 && CC_SECOND_LEVEL.has(labels[0]);
}

/** Is it a real last label of a host name ("com", "il")? Without the list: any. */
export function isTopLevelDomain(label) {
  const l = label.toLowerCase();
  return !publicSuffixRules || publicSuffixRules.has(l) || publicSuffixRules.has(`*.${l}`);
}

/** Is `host` a subdomain of `domain`, with a dot boundary and no public or shared suffix from `host` up to `domain`? */
export function isSubdomainOf(host, domain, rules = publicSuffixRules) {
  if (!safeDomain(domain) || !host.endsWith(`.${domain}`)) return false;
  if (/(^|\.)[0-9]+$/.test(domain)) return false; // an IP address has no subdomains
  for (let p = host; p.length >= domain.length; p = p.slice(p.indexOf('.') + 1)) {
    if (isSharedSuffix(p, rules)) return false;
    if (p === domain) return true;
  }
  return false;
}

/** A host-alias domain in the policy: normalized, or null for a bad name or a public suffix. */
export function normAliasDomain(raw) {
  const h = asciiHost(normHost(raw));
  if (!h || !safeDomain(h) || (publicSuffixRules && matchesPublicSuffix(publicSuffixRules, h))) return null;
  return h;
}

/**
 * How a page host (already normalized) fits an entry: 'own' (its URL host or an AngeliaHosts host),
 * 'alias' (exactly a policy alias), 'subdomain' (below its URL host), 'alias-subdomain', or null.
 * AngeliaHosts hosts stay exact.
 */
export function hostFit({ url, angeliaHosts }, aliases, host) {
  if (!host) return null;
  if (allowedHostsFor(url, angeliaHosts).has(host)) return 'own';
  if (aliases.includes(host)) return 'alias';
  const site = asciiHost(entryUrlHost(url));
  if (site && isSubdomainOf(host, site)) return 'subdomain';
  return aliases.some((d) => isSubdomainOf(host, d)) ? 'alias-subdomain' : null;
}

export function isExactFit(fit) {
  return fit === 'own' || fit === 'alias';
}

export function isValidHostArg(host) {
  const h = normHost(host);
  return HOST_RE.test(h) ? h : null;
}

// ---- approval levels -------------------------------------------------------------------------

const LEVEL_RE = /^(none|every|2fa|window:([1-9][0-9]{0,3})(m|h|d))$/;
const UNIT_MS = { m: 60_000, h: 3_600_000, d: 86_400_000 };
const MAX_WINDOW_MS = 30 * 86_400_000;
const LEVEL_RANK = { none: 0, window: 1, every: 2, '2fa': 3 };

export function parseApprovalLevel(raw, label = 'approval level') {
  const s = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  const m = LEVEL_RE.exec(s);
  if (!m) throw new Error(`invalid ${label}: ${String(raw)} (use none, window:<N>m|h|d, every or 2fa)`);
  if (m[2]) {
    const ms = Number(m[2]) * UNIT_MS[m[3]];
    if (ms > MAX_WINDOW_MS) throw new Error(`invalid ${label}: ${s} (window is at most 30d)`);
    return { level: 'window', text: s, windowMs: ms };
  }
  return { level: s, text: s, windowMs: 0 };
}

export function stricterLevel(a, b) {
  if (!a) return b;
  if (!b) return a;
  if (LEVEL_RANK[b.level] > LEVEL_RANK[a.level]) return b;
  if (a.level === 'window' && b.level === 'window' && b.windowMs < a.windowMs) return b;
  return a;
}

/** Gates for a level, keeping an owner-turn gate the action itself demands. */
export function gatesForLevel(level, baseGates) {
  const ownerTurn = Array.isArray(baseGates) && baseGates.includes('owner-turn');
  let gates;
  if (level.level === 'none') gates = [];
  else if (level.level === '2fa') gates = ['ask-2fa'];
  else gates = ['ask'];
  if (ownerTurn) gates = ['owner-turn', ...gates];
  return gates.length ? gates : ['auto'];
}

export const DEFAULT_MONEY_TAGS = Object.freeze(['bank', 'money']);

function lowerSet(list) {
  return new Set((list ?? []).map((s) => String(s).toLowerCase()));
}

// ---- sites of banks, credit cards and brokers -----------------------------------------------

const KNOWN_MONEY = new Map(MONEY_SITES.flatMap((site) => site.hosts.map((h) => [h, site])));

/** `get(host)` for the host or the nearest parent that has a value, on a dot boundary. */
function upHost(host, get) {
  for (let h = normHost(host); h; h = h.includes('.') ? h.slice(h.indexOf('.') + 1) : '') {
    const v = get(h);
    if (v) return v;
  }
  return null;
}

/** The known bank, card or broker of a host ({ hosts, en, he? }), or null. */
export function knownMoneySite(host) {
  return upHost(host, (h) => KNOWN_MONEY.get(h));
}

/** A known money site, a host of the owner's `money_hosts` (or below it), or a host with a label that contains "bank". */
export function isMoneyHost(host, moneyHosts = null) {
  return normHost(host).split('.').some((label) => label.includes('bank')) ||
    upHost(host, (h) => KNOWN_MONEY.has(h) || moneyHosts?.includes(h)) !== null;
}

/** Host names in a stored site field, read more freely than for a fill: it only makes the broker ask more often. */
function looseHost(raw) {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  try {
    return new URL(s.includes('://') ? s : `https://${s}`).hostname;
  } catch {
    return '';
  }
}

/** Is this login one of a bank, a credit card or a broker, by the entry's own hosts, its aliases or the page? */
export function isMoneyLogin({ url, angeliaHosts }, { aliases = [], pageHost = null, moneyHosts = null } = {}) {
  return [looseHost(url), ...String(angeliaHosts ?? '').split(',').map(looseHost), ...aliases, pageHost ?? '']
    .some((h) => h && isMoneyHost(h, moneyHosts));
}

/** The entry has a money tag, or is in a group with that name. */
export function hasMoneyTag(candidate, moneyTags = DEFAULT_MONEY_TAGS) {
  const money = lowerSet(moneyTags);
  const groups = String(candidate.groupPath ?? '').toLowerCase().split('/');
  return (candidate.tags ?? []).some((t) => money.has(String(t).toLowerCase())) || groups.some((g) => money.has(g));
}

/** The level that the owner gave this entry, or its group, by name; or null. */
function namedLevel(levels, candidate) {
  const byUser = candidate.userName ? `${candidate.title}/${candidate.userName}` : null;
  if (byUser && Object.hasOwn(levels.entries, byUser)) return levels.entries[byUser];
  if (Object.hasOwn(levels.entries, candidate.title)) return levels.entries[candidate.title];
  const path = String(candidate.groupPath ?? '').toLowerCase();
  const segments = path ? path.split('/') : [];
  for (const [key, lvl] of Object.entries(levels.groups)) {
    const k = key.toLowerCase();
    if (path === k || segments.includes(k)) return lvl;
  }
  return null;
}

/**
 * The level for one action run on one entry (candidate may be null for an action without an
 * entry). Order: entry > group > money (a tag, or `moneyLogin`) > action > default. Returns null when the
 * policy has no approval_levels block (then the action's own `approval` gates apply).
 */
export function resolveApprovalLevel(levels, actionName, candidate, { moneyLogin = false } = {}) {
  if (!levels) return null;
  const actionLevel = Object.hasOwn(levels.actions, actionName) ? levels.actions[actionName] : null;
  if (!candidate) return actionLevel;
  const named = namedLevel(levels, candidate);
  if (named) return named;
  if (moneyLogin || hasMoneyTag(candidate, levels.money_tags)) return stricterLevel(levels.money, actionLevel);
  return actionLevel ?? levels.default;
}

// An entry at level none on a host that is not its own: ask once per page host, for this long.
const FOREIGN_HOST_LEVEL = parseApprovalLevel('window:8h');
const TWO_FACTOR_LEVEL = parseApprovalLevel('2fa');

/**
 * The one rule for how often a login asks, for the ask itself and for the `match` list.
 * `aliases`: every alias of the entry in the policy. `fit`: how the page host fits the entry (hostFit).
 * Returns { level (null without approval_levels), money, asksEachTime, weak }. `weak`: a money login that
 * the owner's own level lets run without a question each time.
 */
export function levelForLogin({ levels, moneyHosts = null, actionName, approval, candidate, aliases = [], pageHost = null, fit = 'own' }) {
  const moneyLogin = isMoneyLogin(candidate, { aliases, pageHost, moneyHosts });
  const money = moneyLogin || hasMoneyTag(candidate, levels?.money_tags);
  if (!levels) return { level: null, money, asksEachTime: money, weak: false };
  let level = resolveApprovalLevel(levels, actionName, candidate, { moneyLogin });
  if (level.level === 'none' && fit !== 'own') level = FOREIGN_HOST_LEVEL;
  // The action's own ask-2fa is a floor, unless the owner named a level for the action.
  if (approval.includes('ask-2fa') && !Object.hasOwn(levels.actions, actionName)) level = stricterLevel(level, TWO_FACTOR_LEVEL);
  const asksEachTime = level.level === 'every' || level.level === '2fa';
  return { level, money, asksEachTime, weak: money && !asksEachTime };
}
