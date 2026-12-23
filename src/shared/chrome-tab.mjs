// The URL of a tab in the everyday Chrome (macOS), read with AppleScript. Used by the agent CLI (to
// name the host) and by the broker (to decide which page a login may fill; it never takes the
// page from the agent).

import { spawn } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

export const TAB_ID_RE = /^[1-9][0-9]{0,11}$/;

// Chrome returns a tab id as text: compare as text, a number never matches.
export const TAB_URL_SCRIPT = `on run argv
  set tid to (item 1 of argv) as text
  tell application id "com.google.Chrome"
    repeat with w in windows
      repeat with t in tabs of w
        if ((id of t) as text) is tid then return URL of t
      end repeat
    end repeat
  end tell
  return ""
end run
`;

export function runProcess(cmd, args, input, { timeoutMs = 40_000, env = process.env } = {}) {
  return new Promise((resolveRun) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], env });
    let out = '';
    let err = '';
    const t = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.stdin.on('error', () => {}); // the child may end before it reads its input
    child.on('error', (e) => {
      clearTimeout(t);
      resolveRun({ code: 127, out, err: e.message });
    });
    child.on('close', (code) => {
      clearTimeout(t);
      resolveRun({ code: code ?? 1, out, err });
    });
    child.stdin.end(input ?? '');
  });
}

// Opens the page in a normal window (not an incognito one, where the owner's session is missing).
export const OPEN_TAB_SCRIPT = `on run argv
  set u to item 1 of argv
  tell application id "com.google.Chrome"
    repeat with w in windows
      if mode of w is "normal" then
        set t to make new tab at end of tabs of w with properties {URL:u}
        return (id of t) as text
      end if
    end repeat
    set w to make new window
    set t to active tab of w
    set URL of t to u
    return (id of t) as text
  end tell
end run
`;

// "loading" or "ready", a line break, and the URL; empty when there is no such tab.
export const TAB_STATE_SCRIPT = `on run argv
  set tid to (item 1 of argv) as text
  tell application id "com.google.Chrome"
    repeat with w in windows
      repeat with t in tabs of w
        if ((id of t) as text) is tid then
          if loading of t then return "loading" & linefeed & (URL of t)
          return "ready" & linefeed & (URL of t)
        end if
      end repeat
    end repeat
  end tell
  return ""
end run
`;

const OSA_ENV = { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' };
const osaError = (r) => (r.err.trim().split('\n').pop() || `osascript exit ${r.code}`).slice(0, 200);

/**
 * Opens `address` in a new tab of the everyday Chrome and waits until the page stands still: loaded, and the
 * same address twice. A page that never says it is loaded counts when its address stays the same for 5 seconds.
 * @returns {Promise<{ tab: string, url: string }>} url: where the tab is now, '' when it was closed
 */
export async function openChromeTab(address, run = runProcess, { timeoutMs = 30_000, everyMs = 500, now = Date.now, sleep = delay } = {}) {
  const r = await run('/usr/bin/osascript', ['-', address], OPEN_TAB_SCRIPT, { timeoutMs: 20_000, env: OSA_ENV });
  if (r.code !== 0) throw new Error(`Chrome did not open the page (${osaError(r)})`);
  const tab = r.out.trim();
  if (!TAB_ID_RE.test(tab)) throw new Error('Chrome did not say which tab it opened');
  const end = now() + timeoutMs;
  let url = '';
  let since = now();
  let wasReady = false;
  for (;;) {
    await sleep(everyMs);
    const s = await run('/usr/bin/osascript', ['-', tab], TAB_STATE_SCRIPT, { timeoutMs: 15_000, env: OSA_ENV });
    if (s.code !== 0) throw new Error(`Chrome did not answer (${osaError(s)})`);
    const [state, at = ''] = s.out.trim().split('\n');
    if (!state) return { tab, url: '' };
    const ready = state === 'ready' && /^https?:/i.test(at);
    if (at !== url) since = now();
    else if (ready && (wasReady || now() - since >= 5_000)) return { tab, url };
    else if (/^https?:/i.test(at) && now() - since >= 5_000) return { tab, url };
    url = at;
    wasReady = ready;
    if (now() > end) return { tab, url };
  }
}

/** The URL of a Chrome tab by its id; '' when there is no such tab.
 *  Throws when Chrome could not be asked, so that is not told as a missing tab. */
export async function readChromeTabUrl(tab, run = runProcess, { timeoutMs = 15_000 } = {}) {
  const r = await run('/usr/bin/osascript', ['-', tab], TAB_URL_SCRIPT, { timeoutMs, env: OSA_ENV });
  if (r.code !== 0) throw new Error(`Chrome did not answer (${osaError(r)})`);
  return r.out.trim();
}
