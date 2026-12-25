// `angelia-secrets`: the agent's one-command way to use a vault login.
//
// angelia-secrets login <entry|auto> <tab> [<user-ref|-> <password-ref|->] [--host H] [--action A]
// angelia-secrets totp <entry|auto> <tab> [<code-ref>] [--host H] [--action A]
// angelia-secrets match <tab> [--host H]
//
// On a Mac, the address of the login page can take the place of the tab: the command opens it in a new tab
// and goes on with that tab, so the owner approves the page that the tab is really on:
// angelia-secrets login <entry|auto> <address>
//
// On a Linux server there is no tab before the login, so the address of the login page takes its place:
// angelia-secrets login <entry|auto> <address> -> a signed-in browser for Playwright
// angelia-secrets match <address>
// angelia-secrets sessions
// angelia-secrets close all (or one id on stdin: arguments show in the process list)
//
// A thin client over `angelia call` (the chat token of this agent's own turn). It reads the tab's
// URL itself for the host, asks the broker once, says on stderr (once) that it waits for the
// owner, and returns the result in the same call: the broker runs the action by itself when the
// owner approves. It never sees a secret value. Everything it sends is checked again by the broker,
// which also reads the tab's page itself.

import { SESSION_SOCKET } from '../login-browser/request.mjs';
import { unixSocketJsonRequest } from '../shared/http-transport.mjs';
import { LOGIN_ERRORS } from './login-errors.mjs';
import { TAB_ID_RE as TAB_RE, openChromeTab, readChromeTabUrl, runProcess } from '../shared/chrome-tab.mjs';

export { TAB_URL_SCRIPT, readChromeTabUrl } from '../shared/chrome-tab.mjs';

export const USAGE = [
  'usage: angelia-secrets login <entry|auto> <address>     on a Mac: opens the login page in Chrome, and fills it after the owner\'s yes',
  '       angelia-secrets login <entry|auto> <tab> [<user-ref|-> <password-ref|->] [--host <host>] [--action <name>]',
  '       angelia-secrets totp <entry|auto> <tab> [<code-ref>] [--host <host>] [--action <name>]',
  '       angelia-secrets match <tab> [--host <host>]',
  '<entry> is the vault entry title, or "title/username" when several entries share a title; "auto" picks by the tab host.',
  'On a Mac, <tab> is the number of a Chrome tab; "login" with an address prints it. On a Linux server, only the address works:',
  '       angelia-secrets login <entry|auto> <address> [--action <name>]   signs in, and prints how Playwright connects',
  '       angelia-secrets match <address>',
  '       angelia-secrets sessions                                         the open browsers of this profile',
  '       angelia-secrets close all                                        ends them; for one: echo <session id> | angelia-secrets close',
].join('\n');

const HOST_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i;
const REF_RE = /^(?:e[0-9]{1,5}|-)$/;
const POLL_WAIT_MS = 20_000;
const MAX_TOTAL_WAIT_MS = 6 * 60_000;

/** Real dependency: `angelia call POST <path> --data -`. 2xx gives the body; 4xx/5xx an error. */
export async function angeliaCall(path, data) {
  const bin = process.env.ANGELIA_SECRETS_ANGELIA_BIN || 'angelia';
  const r = await runProcess(bin, ['call', 'POST', path, '--data', '-'], JSON.stringify(data));
  if (r.code !== 0) {
    const msg = r.err.trim().split('\n').pop() || `angelia call failed (${r.code})`;
    return { ok: false, error: msg.replace(/^error:\s*/i, '') };
  }
  try {
    return { ok: true, json: JSON.parse(r.out) };
  } catch {
    return { ok: false, error: 'unreadable answer from angelia call' };
  }
}

export function hostFromUrl(url) {
  try {
    const u = new URL(String(url ?? ''));
    if (u.protocol !== 'https:' || u.port !== '') return null; // the fill needs port 443
    let h = u.hostname.toLowerCase();
    if (h.startsWith('www.')) h = h.slice(4);
    return h || null;
  } catch {
    return null;
  }
}

/** The address of a login page as a browser shows it, or null when this is not one. "https://" may be left out. */
export function pageAddress(arg) {
  const s = String(arg ?? '');
  if (/\s/.test(s) || !(/^https:\/\//i.test(s) || /^[^/?#:@]+\.[^/?#:@]+(?:[/?#]|$)/.test(s))) return null;
  try {
    return new URL(/^https:/i.test(s) ? s : `https://${s}`).href;
  } catch {
    return null;
  }
}

/** Real dependency: one request on the agent's session socket. @returns {Promise<any>} */
const askSession = (method, path) => unixSocketJsonRequest({ socketPath: SESSION_SOCKET, method, path, timeoutMs: 20_000, label: 'login session' }).then((r) => r.json);
async function readStdin() {
  // The one line with the id. A stdin that never ends (an agent's shell can have one) must not hold the command.
  let text = '';
  if (process.stdin.isTTY) return text;
  const timer = setTimeout(() => process.stdin.destroy(), 5000);
  try {
    for await (const d of process.stdin) {
      text += d;
      if (text.length > 300 || text.includes('\n')) break;
    }
  } catch { /* the time is over */ } finally {
    clearTimeout(timer);
    process.stdin.destroy();
  }
  return text;
}
const minutes = (ms) => `${Math.max(1, Math.round(ms / 60_000))} minutes`;

function parseArgs(argv) {
  const pos = [];
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--host' || a === '--action') {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      opts[a.slice(2)] = v;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a.startsWith('--')) {
      throw new Error(`unknown option ${a}`);
    } else {
      pos.push(a);
    }
  }
  return { pos, opts };
}

/**
 * @param {string[]} argv
 * @param {{ call?: (path: string, data: any) => Promise<any>, readTabUrl?: (tab: string) => Promise<string>, openTab?: (address: string) => Promise<{ tab: string, url: string }>,
 *   session?: (method: string, path: string) => Promise<any>, platform?: string, readStdin?: () => Promise<string>, out?: (s: string) => void, err?: (s: string) => void, now?: () => number }} [deps]
 * @returns {Promise<number>} exit code
 */
export async function runSecretsCli(argv, deps = {}) {
  const call = deps.call ?? angeliaCall;
  const readTabUrl = deps.readTabUrl ?? readChromeTabUrl;
  const openTab = deps.openTab ?? openChromeTab;
  const out = deps.out ?? ((s) => process.stdout.write(`${s}\n`));
  const err = deps.err ?? ((s) => process.stderr.write(`${s}\n`));
  const now = deps.now ?? Date.now;
  const session = deps.session ?? askSession;
  const platform = deps.platform ?? process.platform;

  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (e) {
    err(`${e.message}\n${USAGE}`);
    return 2;
  }
  const { pos, opts } = parsed;
  const cmd = pos[0];
  if (opts.help || !cmd) {
    (opts.help ? out : err)(USAGE);
    return opts.help ? 0 : 2;
  }

  if (cmd === 'sessions' || cmd === 'close') return sessionCommand(cmd, pos.slice(1), { call, session, out, err, readStdin: deps.readStdin ?? readStdin });

  // An address in the place of the tab: the website login of a Linux server.
  let place = cmd === 'match' ? pos[1] : pos[2];
  let address = place !== undefined && !TAB_RE.test(place) ? pageAddress(place) : null;
  if (address && cmd === 'totp' && platform === 'darwin') {
    err('error: the code goes into the tab of the login; give its number (login printed it), not the address');
    return 2;
  }
  if (!address && platform === 'linux' && !deps.readTabUrl && place !== undefined) {
    err('error: on this server, give the address of the login page (https://...), for example: angelia-secrets login "My entry" https://site.example/login');
    return 2;
  }
  if (address && (opts.host !== undefined || pos.length > (cmd === 'match' ? 2 : 3))) {
    err(`error: with an address there is no --host and no field ref\n${USAGE}`);
    return 2;
  }
  if (address && cmd === 'totp') {
    err('error: on this server, "login" types the one-time code by itself (from the TOTP of the vault entry); there is no separate totp');
    return 2;
  }

  let onTab = '';
  if (address && cmd === 'login' && platform === 'darwin') {
    // Only an https page is opened. From here on it is a login on a tab: the broker reads the tab's page
    // itself, the owner sees that page, and the script compares it again before it fills.
    if (!pos[1] || !hostFromUrl(address)) {
      err(pos[1] ? 'error: the address must be https on the standard port' : USAGE);
      return pos[1] ? 1 : 2;
    }
    let opened;
    try {
      opened = await openTab(address);
    } catch (e) {
      err(`error: ${e.message}`);
      return 1;
    }
    onTab = hostFromUrl(opened.url) ?? '';
    if (!onTab) {
      err('error: the page did not open (no https page in the new tab)');
      return 1;
    }
    err(`opened in Chrome, tab ${opened.tab}${onTab === hostFromUrl(address) ? '' : `; the site moved on to ${onTab}`}`);
    place = opened.tab;
    address = null;
  }

  const NO_PAGE = 'error: the tab has no https page on the standard port (or no such tab); open the login page first';
  /** The tab's host; null, with the reason said, when there is none. */
  const resolveHost = async (tab) => {
    if (address) {
      const h = hostFromUrl(address);
      if (!h) err('error: the address must be https on the standard port');
      return h;
    }
    if (opts.host !== undefined) {
      const given = HOST_RE.test(opts.host) ? hostFromUrl(`https://${opts.host}/`) : null;
      if (!given) err('error: --host is not a valid host name');
      return given;
    }
    let host = null;
    try {
      host = hostFromUrl(await readTabUrl(tab));
    } catch (e) {
      err(`error: ${e.message}`);
      return null;
    }
    if (!host) err(NO_PAGE);
    return host;
  };

  if (cmd === 'match') {
    if (pos.length !== 2 || !(address || TAB_RE.test(pos[1]))) {
      err(USAGE);
      return 2;
    }
    const host = await resolveHost(pos[1]);
    if (!host) return 1;
    const r = await call('/plugins/secrets/match', { host });
    if (!r.ok) {
      err(`error: ${r.error}`);
      return 1;
    }
    const entries = Array.isArray(r.json?.entries) ? r.json.entries : [];
    const notListed = Number(r.json?.notListed ?? 0);
    if (entries.length === 0) {
      out(notListed ? `${notListed} vault entries fit ${host} but need the owner's approval each time; ask the owner which one to use` : `no vault entry fits ${host}`);
      return 1;
    }
    for (const e of entries) out(e.userName ? `${e.title}/${e.userName}` : `${e.title}`);
    if (r.json.total > entries.length) out(`(${r.json.total - entries.length} more not shown)`);
    if (notListed) out(`(${notListed} more need the owner's approval each time and are not listed)`);
    return 0;
  }

  if (cmd !== 'login' && cmd !== 'totp') {
    err(USAGE);
    return 2;
  }
  const [, entry, , ...refs] = pos;
  const tab = place;
  const maxRefs = cmd === 'login' ? 2 : 1;
  if (!entry || !tab || !(address || TAB_RE.test(tab)) || !(refs.length === 0 || refs.length === maxRefs) || refs.some((x) => !REF_RE.test(x))) {
    err(USAGE);
    return 2;
  }
  const host = onTab || await resolveHost(tab);
  if (!host) return 1;
  const action = opts.action ?? (address ? 'web-login' : cmd === 'login' ? 'chrome-login' : 'chrome-totp');
  const args = address ? [entry, address] : [entry, tab, host, ...refs];
  let deadline = now() + MAX_TOTAL_WAIT_MS;
  let started = false;
  let approvalId = null;
  let runId = null;
  let told = false;

  for (;;) {
    const r = runId
      ? await call('/plugins/secrets/run-result', { runId, waitMs: POLL_WAIT_MS })
      : await call('/plugins/secrets/run', { action, args, waitMs: POLL_WAIT_MS, ...(approvalId ? { approvalId } : {}) });
    if (!r.ok) {
      err(`error: ${r.error}`);
      return 1;
    }
    const j = r.json ?? {};
    if (address && j.status === 'running' && !started) {
      // The yes can come late, and a login takes up to two minutes (more when others wait before it).
      started = true;
      deadline = now() + MAX_TOTAL_WAIT_MS;
    }
    if (j.status === 'approval_required' || j.status === 'approval_pending' || (j.status === 'running' && j.approvalId)) {
      approvalId = j.approvalId ?? approvalId;
      if (!told && j.status !== 'running') {
        err(j.hasNoticeChannel === false
          ? 'waiting for approval: no owner notice channel is set, so ask the owner to check /secret'
          : j.asksInChat ? 'waiting for approval (an owner answers in this chat, or in the private one)' : 'waiting for approval in your DM (the owner answers there)');
        told = true;
      }
    } else if (j.status === 'running' && j.runId) {
      runId = j.runId;
    } else {
      return address ? finishWeb(j, out, err) : finish(j, out, err);
    }
    if (now() > deadline) {
      err(started ? 'error: the login did not end in time; look at "angelia-secrets sessions" before you ask again' : 'error: no answer from the owner in time; ask again later');
      return 1;
    }
  }
}

function finish(j, out, err) {
  let line = null;
  try {
    const last = String(j.stdout ?? '').trim().split('\n').pop();
    line = last ? JSON.parse(last) : null;
  } catch {
    line = null;
  }
  if (j.ok && (line === null || line.ok)) {
    out(line?.step ? `ok (step: ${line.step})` : 'ok');
    return 0;
  }
  const code = line?.error ?? j.error ?? (j.timedOut ? 'timed_out' : `exit ${j.exitCode ?? '?'}`);
  err(`error: ${code}`);
  return 1;
}

function finishWeb(j, out, err) {
  if (!j.ok || !/^[0-9a-f]{32}$/.test(j.session ?? '')) {
    // A code of the login, or a sentence of the broker (a no of the owner, for example).
    const known = Object.hasOwn(LOGIN_ERRORS, j.error ?? '') ? `${j.error}. ${LOGIN_ERRORS[j.error]}` : j.error ?? 'the login failed';
    err(`error: ${known}`);
    return 1;
  }
  const address = `ws+unix:${SESSION_SOCKET}:/session/${j.session}`;
  out(j.confirmed ? 'ok: signed in' : 'ok: the login was typed and sent, and the login box is gone. Look at the page now: it must show the account.');
  out(`session: ${address}`);
  out(`ends: in ${minutes(j.expiresInMs)}, or with: angelia-secrets close all`);
  out('Python Playwright (one client at a time):');
  out(`  browser = p.chromium.connect_over_cdp("${address}")`);
  out('  page = browser.contexts[0].pages[0]');
  return 0;
}

/** `sessions` and `close`: the broker names the sessions of this profile, the service says which are open. */
async function sessionCommand(cmd, args, { call, session, out, err, readStdin }) {
  let wanted = null;
  if (cmd === 'close' && args.length === 0) wanted = /(?:^|\/)([0-9a-f]{32})$/.exec((await readStdin()).trim())?.[1] ?? null;
  else if (cmd === 'close' && args.length === 1 && args[0] === 'all') wanted = 'all';
  if (cmd === 'close' ? !wanted : args.length !== 0) {
    err(USAGE);
    return 2;
  }
  const ask = async (method, path) => {
    try {
      return await session(method, path);
    } catch (e) {
      return { ok: false, error: ['ENOENT', 'ECONNREFUSED'].includes(e?.code) ? 'no_login_service' : e?.code === 'EACCES' ? 'forbidden' : 'login_service_failed' };
    }
  };
  let list = [{ id: wanted, host: '' }];
  if (cmd === 'sessions' || wanted === 'all') {
    const r = await call('/plugins/secrets/sessions', {});
    if (!r.ok) {
      err(`error: ${r.error}`);
      return 1;
    }
    list = Array.isArray(r.json?.sessions) ? r.json.sessions : [];
  }
  let shown = 0;
  let failed = 0;
  for (const s of list) {
    const state = await ask(cmd === 'close' ? 'POST' : 'GET', `/session/${s.id}${cmd === 'close' ? '/close' : ''}`);
    if (state.ok) {
      shown++;
      out(cmd === 'close' ? `closed ${s.id}` : `${s.id}  ${s.host}  ends in ${minutes(state.expires_in_ms)}${state.connected ? ', in use' : ''}`);
    } else if (!/^(?:session_|no_session)/.test(String(state.error))) {
      failed++;
      err(`error: ${Object.hasOwn(LOGIN_ERRORS, state.error) ? LOGIN_ERRORS[state.error] : state.error}`);
    }
  }
  if (!shown && !failed) out(cmd === 'close' && wanted !== 'all' ? 'this session is not open (any more)' : 'no open session');
  return failed ? 1 : 0;
}
