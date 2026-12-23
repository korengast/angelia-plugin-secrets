// Before the setup changes anything: does the password form reach the owner's phone? The form goes over
// `tailscale serve`, so the proof is a small page without any secret, over the same program and port.

import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { TunnelManager } from '../broker/web/tunnels.mjs';
import { Stopped } from './ask.mjs';
import { writeFileWhole } from './journal.mjs';
import { findProgram, lastLine } from './run.mjs';

export const DROP_PORT = 8443; // tailscale_drop_port of the policy, when it is not set
const MAC_DIRS = ['/usr/local/bin', '/opt/homebrew/bin', '/usr/bin'];
const ADMIN_DNS = 'https://login.tailscale.com/admin/dns';

const parse = (text) => {
  try {
    const v = JSON.parse(text || 'null');
    return v && typeof v === 'object' ? v : null;
  } catch {
    return null;
  }
};
const portOf = (key) => (/:(\d+)$/.exec(key) ? Number(/:(\d+)$/.exec(key)?.[1]) : 443);

/** What is missing, one plain line each with what to do. */
export async function lookAtTailscale({ run, path, platform, port = DROP_PORT, linuxDirs = ['/usr/bin'] }) {
  const mac = platform === 'darwin';
  const bin = findProgram('tailscale', mac ? path : '', mac ? MAC_DIRS : linuxDirs);
  const no = (...problems) => ({ bin, problems, self: null, phones: [] });
  if (!bin) {
    return no(mac
      ? 'The program "tailscale" is not there. Install Tailscale from https://tailscale.com/download . With the app from the App Store, also use its Settings > CLI integration > Install.'
      : 'The program /usr/bin/tailscale is not there. Install Tailscale as https://tailscale.com/download/linux says.');
  }
  const st = await run(bin, ['status', '--json'], { timeoutMs: 15_000 });
  const status = parse(st.out);
  if (!status?.BackendState || ['NoState', 'Stopped', 'Starting'].includes(status.BackendState)) {
    return no(`Tailscale does not run or is not connected. ${mac ? 'Open the Tailscale app and connect' : 'Run: tailscale up'}.${status ? '' : ` (${lastLine(st)})`}`);
  }
  if (status.BackendState === 'NeedsMachineAuth') return no('This computer waits for your approval in Tailscale: open https://login.tailscale.com/admin/machines and approve it.');
  if (status.BackendState !== 'Running') return no(`This computer is not signed in to Tailscale. ${mac ? 'Open the Tailscale app and sign in' : 'Run: tailscale up'}.`);

  const problems = [];
  if (!(Array.isArray(status.CertDomains) && status.CertDomains.length > 0)) {
    problems.push(`HTTPS certificates are off in Tailscale. Open ${ADMIN_DNS} , turn on MagicDNS, and then "HTTPS Certificates" below it.`);
  }
  const sv = await run(bin, ['serve', 'status', '--json'], { timeoutMs: 15_000 });
  const serve = parse(sv.out);
  if (sv.code !== 0 || !serve) {
    problems.push(`Tailscale does not say what it serves (${lastLine(sv)}).`);
  } else if (Object.entries(serve.AllowFunnel ?? {}).some(([k, on]) => on && (k.startsWith('*') || portOf(k) === port))) {
    problems.push(`Funnel is on for port ${port}, so the whole internet could open the password form. Turn it off: tailscale funnel --https=${port} off`);
  } else if ([...Object.keys(serve.Web ?? {}).map(portOf), ...Object.keys(serve.TCP ?? {}).map(Number)].includes(port)) {
    problems.push(`Tailscale already serves something else on port ${port}, which the password form needs. If you do not need it: tailscale serve --https=${port} off`);
  }
  return { bin, problems, self: status.Self ?? {}, phones: Object.values(status.Peer ?? {}).filter(isPhone) };
}

/**
 * The phone test runs before the setup has a journal. A power cut in it would leave its entry in `tailscale serve`, so the
 * file `note` names that entry while the test runs. Only an entry with the same port and the same target is taken away.
 * @param {{ run: any, path: string, platform: string, linuxDirs?: string[], note: string }} o
 */
export async function removeOldTest({ run, path, platform, linuxDirs = ['/usr/bin'], note }) {
  if (!existsSync(note)) return;
  const mac = platform === 'darwin';
  const bin = findProgram('tailscale', mac ? path : '', mac ? MAC_DIRS : linuxDirs);
  const { port, target } = parse(readFileSync(note, 'utf8')) ?? {};
  if (bin && Number.isInteger(port) && typeof target === 'string') {
    const left = async () => {
      const serve = parse((await run(bin, ['serve', 'status', '--json'], { timeoutMs: 15_000 })).out);
      // No answer: it can still be there, so the note stays for the next run.
      if (!serve) return true;
      return Object.entries(serve.Web ?? {}).some(([k, v]) => portOf(k) === port && Object.values(/** @type {any} */ (v)?.Handlers ?? {}).some((h) => h?.Proxy === target));
    };
    if (await left()) {
      await run(bin, ['serve', `--https=${port}`, 'off'], { timeoutMs: 20_000 });
      if (await left()) return;
    }
  }
  rmSync(note, { force: true });
}

const isPhone = (peer) => /^(?:ios|android)$/i.test(peer?.OS ?? '');

/**
 * Who opened the page. Tailscale's proxy sets X-Forwarded-For itself and replaces what a client sends, so
 * over the proxy it is always the real tailnet address. Without it, somebody asked this port on this computer.
 * @returns {{ from: 'other', peer: any } | { from: 'here' | 'unknown' }}
 */
export function whoOpened(forwardedFor, status) {
  const ip = String(forwardedFor ?? '').trim();
  if (!ip || (status?.Self?.TailscaleIPs ?? []).includes(ip)) return { from: 'here' };
  const peer = Object.values(status?.Peer ?? {}).find((p) => p.TailscaleIPs?.includes(ip));
  return peer ? { from: 'other', peer } : { from: 'unknown' };
}

const page = (title, text) => `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title>`
  + `<body style="font:18px system-ui;margin:3rem 1.5rem;max-width:32rem"><h1>${title}</h1><p>${text}</p></body></html>`;

/**
 * Serves the test page until another device of the tailnet opened it. The page and its serve entry always go,
 * also on Ctrl-C; the owner's other entries stay (TunnelManager removes only this port).
 * @param {{ ui: any, run: any, bin: string, port?: number, canSkip: boolean, note?: string, clean?: () => Promise<void>, signal?: AbortSignal, send?: (text: string) => Promise<boolean> }} o
 * @returns {Promise<boolean>} false: the owner skips Tailscale
 */
export async function provePhone({ ui, run, bin, port = DROP_PORT, canSkip, note, clean = async () => {}, signal, send }) {
  const path = `/setup-test/${randomBytes(12).toString('hex')}`;
  const visits = [];
  let seen = () => {};
  const server = createServer(async (req, res) => {
    const answer = (code, html) => {
      res.writeHead(code, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(html);
    };
    if (req.url !== path) return answer(404, page('Not here', 'This is not the address of the test page.'));
    const status = parse((await run(bin, ['status', '--json'], { timeoutMs: 15_000 })).out);
    const who = whoOpened(req.headers['x-forwarded-for'], status);
    if (who.from !== 'other') answer(200, page('Open this on your phone', 'This was opened on the computer that runs the setup. The test needs your phone.'));
    else answer(200, page('It works', 'Your device reaches Angelia. You can close this page and go back to the setup.'));
    visits.push(who);
    seen();
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(undefined));
  });
  const execFileFn = async (cmd, args, opts) => {
    const r = await run(cmd, args, { env: opts?.env, timeoutMs: 20_000 });
    if (r.code !== 0) throw new Error(lastLine(r));
    return { stdout: r.out, stderr: r.err };
  };
  const tunnel = new TunnelManager({ tailscaleBin: bin, tailscaleDropPort: port, execFileFn: /** @type {any} */ (execFileFn), onLog: (l) => ui.say(l) });
  try {
    const address = server.address();
    const local = typeof address === 'object' ? address?.port : 0;
    if (note) writeFileWhole(note, `${JSON.stringify({ port, target: `http://127.0.0.1:${local}` })}\n`);
    const { baseUrl } = await tunnel.acquire('tailscale', local);
    const url = `${baseUrl}${path}`;
    ui.say('On your phone: install the Tailscale app, sign in with the SAME account as here, and turn it on.');
    ui.say(`Then open this page on the phone (it holds no secret):\n\n  ${url}\n`);
    if (send && await ui.yes('Send this address to your chat, so you only have to tap it?')) {
      ui.say(await send(`Open this on your phone to test the connection for the secrets setup: ${url}`) ? 'Sent.' : 'It could not be sent. Please type the address.');
    }
    const hint = `I wait until the page is opened. Nothing happens on the phone? Is Tailscale on there, and with the same account? Do your Tailscale access rules let the phone reach port ${port} of this computer?`;
    ui.say(canSkip ? `${hint}\nTo go on without the phone, type: skip` : hint);
    for (;;) {
      signal?.throwIfAborted();
      if (visits.length === 0) {
        const opened = new AbortController();
        seen = () => opened.abort();
        const typed = await ui.line('', { until: opened.signal });
        seen = () => {};
        if (typed !== null) {
          if (canSkip && typed.toLowerCase() === 'skip') return false;
          if (visits.length === 0) ui.say('Not opened yet.');
        }
        continue;
      }
      const who = visits.shift();
      if (who.from === 'here') ui.say('The page was opened on this computer. Please open it on the phone.');
      if (who.from === 'unknown') ui.say('The page was opened by a device that is not in your Tailscale network. Please open it on the phone.');
      if (who.from !== 'other') continue;
      const name = String(who.peer.HostName ?? 'a device').replace(/[^\p{L}\p{N} ._'()-]/gu, '').slice(0, 40);
      if (isPhone(who.peer) || await ui.yes(`The page was opened on "${name}", which is not a phone. Is this the device where you want to type passwords?`, false)) {
        ui.say(`ok  "${name}" reaches this computer`);
        return true;
      }
    }
  } finally {
    await tunnel.stopAll();
    await clean();
    server.closeAllConnections();
    server.close();
  }
}

/**
 * The whole Tailscale part. Returns the drop transport: 'tailscale', or 'localhost' when a Mac owner skips it.
 * @param {{ ui: any, run: any, path: string, platform: string, signal?: AbortSignal, send?: (text: string) => Promise<boolean>, linuxDirs?: string[], note?: string }} o
 */
export async function setUpTailscale({ ui, run, path, platform, signal, send, linuxDirs, note }) {
  const canSkip = platform === 'darwin';
  ui.say(`Passwords are typed in a form on your phone. It comes over Tailscale, a private network of your own devices${canSkip ? '' : ', which the setup needs on a server'}.`);
  const local = () => {
    ui.say('Without Tailscale the password form opens only in a browser on this Mac.');
    return 'localhost';
  };
  for (;;) {
    signal?.throwIfAborted();
    const look = await lookAtTailscale({ run, path, platform, linuxDirs });
    if (look.problems.length === 0) {
      return await provePhone({ ui, run, bin: look.bin, canSkip, note, signal, send,
        clean: async () => { if (note) await removeOldTest({ run, path, platform, linuxDirs, note }); } }) ? 'tailscale' : local();
    }
    for (const p of look.problems) ui.say(`- ${p}`);
    const typed = await ui.line(canSkip ? 'Press Enter to check again, or type skip to go on without the phone: ' : 'Press Enter to check again (Ctrl-C stops): ');
    if (typed === null) throw new Stopped();
    if (canSkip && typed.toLowerCase() === 'skip') return local();
  }
}
