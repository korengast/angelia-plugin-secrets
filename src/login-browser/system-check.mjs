// For POST /check: are the unit's rules really in force on this machine? systemd starts a unit also when
// the kernel cannot apply its network rules or its memory limits, with one line in the journal.
import { lookup } from 'node:dns/promises';
import { readFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { LoginError } from './request.mjs';

/** Limits of our own cgroup. @param {(path: string) => string} read */
export function checkLimits(read = (p) => readFileSync(p, 'utf8')) {
  const get = (p) => { try { return read(p).trim(); } catch { return null; } };
  const group = /^0::(\/.*)$/m.exec(get('/proc/self/cgroup') ?? '')?.[1];
  const limit = (name) => (group === undefined ? null : get(`/sys/fs/cgroup${group}/${name}`));
  const hasSwap = (get('/proc/swaps') ?? 'unknown\nunknown').split('\n').length > 1;
  if (!/^[0-9]+$/.test(limit('memory.max') ?? '')) throw new LoginError('limits_off');
  if (hasSwap && limit('memory.swap.max') !== '0') throw new LoginError('limits_off');
}

/** Connects to a port of our own on loopback. With the unit's IPAddressDeny in force this cannot work. */
export async function checkIpRules({ waitMs = 1500 } = {}) {
  const server = createServer((s) => s.destroy());
  await new Promise((ok, no) => {
    server.once('error', no);
    server.listen(0, '127.0.0.1', () => ok(undefined));
  });
  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address());
  const open = await new Promise((ok) => {
    const c = connect(port, '127.0.0.1');
    const end = (v) => { c.destroy(); ok(v); };
    c.once('connect', () => end(true));
    c.once('error', (err) => end(/** @type {any} */ (err).code === 'ECONNREFUSED'));
    setTimeout(() => end(false), waitMs);
  });
  server.close();
  if (open) throw new LoginError('ip_rules_off');
}

/** Any public name shows that DNS works under the unit's network rules. */
export async function checkDns(name, { resolve = lookup, waitMs = 8000 } = {}) {
  let timer;
  const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('late')), waitMs); });
  try {
    await Promise.race([resolve(name), late]);
  } catch {
    throw new LoginError('dns_failed');
  } finally {
    clearTimeout(timer);
  }
}

export async function checkSystem({ name = 'dl.google.com' } = {}) {
  checkLimits();
  await checkIpRules();
  await checkDns(name);
}

/** Codes that say a protection is missing, so the service must not stay on. */
export const BROKEN_RULES = Object.freeze(['ip_rules_off', 'limits_off', 'sandbox_off', 'chrome_unsafe', 'chrome_start_failed']);

const DROP_IN = '/etc/systemd/system/angelia-login-browser.service.d/network.conf';
/** What the owner should do about each code of POST /check: one line each. */
export const CHECK_ADVICE = Object.freeze({
  chrome_unsafe: 'Somebody other than root can change Chrome. Run install-broker.sh --login-browser again: it names the file and the repair.',
  chrome_start_failed: 'Chrome did not start. Run "sudo apt-get install --reinstall google-chrome-stable", then try again.',
  sandbox_off: 'Chrome runs without its full sandbox. On Ubuntu, check that /etc/apparmor.d/chrome exists and Chrome is /opt/google/chrome/chrome.',
  limits_off: 'The memory or swap limit is not in force. The server needs cgroup v2 with the memory controller (check: stat -fc %T /sys/fs/cgroup).',
  ip_rules_off: 'The network rules are not in force, so a web page could reach this server\'s own services. The kernel needs cgroup BPF (not every container has it).',
  dns_failed: `No DNS. After a change of the DNS server, run install-broker.sh again. A DNS server on this server itself or on a link-local address is blocked: use another one, or allow its address ("[Service]", "IPAddressAllow=<address>") in ${DROP_IN}.`,
  profile_left: 'An old browser profile cannot be removed. Run "sudo systemctl restart angelia-login-browser.service".',
  busy: 'A login runs now. Try again in two minutes.',
  timeout: 'Chrome was too slow. Check the load and the free memory of the server, then try again.',
  browser_closed: 'Chrome stopped by itself. Check the free memory of the server ("journalctl -k" shows a kill), then try again.',
  cancelled: 'The service stopped during the check. Try again.',
  forbidden: 'Only the broker\'s user may ask. The installer does this for you.',
  internal: 'An unexpected error. Look at "journalctl -u angelia-login-browser".',
});
