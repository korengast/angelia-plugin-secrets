// The installed Angelia, as the setup uses it: its command line and its status file.

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { isPluginCode } from './accept-lines.mjs';
import { lastLine } from './run.mjs';

export const MIN_ANGELIA = '0.4.48';
export const MIN_NODE = '24.7.0';
export const PLUGIN_ID = 'secrets';

/** The folder of the package behind an `angelia` program; null when it is something else. */
export function packageOf(program) {
  try {
    for (let dir = dirname(realpathSync(program)); dir !== '/'; dir = dirname(dir)) {
      if (!existsSync(join(dir, 'package.json'))) continue;
      const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
      return pkg.name === 'angelia-gateway' ? { root: dir, version: String(pkg.version) } : null;
    }
  } catch { /* not a package */ }
  return null;
}

/**
 * @param {(args: string[], opts?: any) => Promise<{ code: number, out: string, err: string }>} call runs `angelia <args>`
 */
export function angeliaCli(call) {
  const must = async (args, opts) => {
    const r = await call(args, opts);
    if (r.code !== 0) throw new Error(`angelia ${args[0]} ${args[1] ?? ''}`.trim() + ` failed: ${lastLine(r)}`);
    return r.out;
  };
  const cli = {
    must,
    /** Changes that nobody accepted yet. */
    async pending() {
      const out = await must(['accept', '--check']);
      const lines = [...out.matchAll(/^change: (.*)$/gm)].map((m) => m[1]);
      const fingerprint = /\(fingerprint ([0-9a-f]+)\)/.exec(out)?.[1] ?? null;
      if (lines.length > 0 && !fingerprint) throw new Error('angelia accept --check gave an answer that this setup does not know');
      return { lines, fingerprint };
    },
    /**
     * Accepts the setup's own changes (and the plugin's code), or fails: somebody else's change is never accepted here.
     * @param {(line: string) => boolean} [ours]
     * @param {() => any} [unchanged] throws when the table is not the one that the setup wrote
     */
    async acceptOurs(ours = () => false, unchanged = () => {}) {
      const { lines, fingerprint } = await cli.pending();
      if (lines.length === 0) return;
      const other = lines.find((l) => !isPluginCode(l) && !ours(l));
      if (other) throw new Error(`the routing table has another change that nobody accepted (${other.slice(0, 120)})`);
      await unchanged();
      await must(['accept', '--expect', fingerprint]);
    },
    /** Writes the rules again for each profile that is out of date. `also`: these in any case. `before` gets the names. */
    async compile({ also = [], before = (_names) => {} } = {}) {
      const r = await call(['compile', '--check']);
      const stale = /^Out of date: (.+)\. Run angelia compile/m.exec(r.out)?.[1].split(', ') ?? [];
      if (r.code !== 0 && stale.length === 0) throw new Error(`angelia compile --check failed: ${lastLine(r)}`);
      const names = [...new Set([...stale, ...also])];
      before(names);
      if (names.length > 0) await must(['compile', ...names, '--write']);
    },
  };
  return cli;
}

/** status.json of the daemon; null when there is none or it cannot be read. */
export function readStatus(stateDir) {
  try {
    return JSON.parse(readFileSync(join(stateDir, 'status.json'), 'utf8'));
  } catch {
    return null;
  }
}

export function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

/**
 * Waits until a new daemon runs with the plugin. Throws when the plugin does not load.
 * @returns {Promise<boolean>} is the vault open?
 */
export async function waitForPlugin({ read, oldPid, wantOpen, timeoutMs = 90_000, everyMs = 1_000 }) {
  const end = Date.now() + timeoutMs;
  let loaded = false;
  for (;;) {
    const s = read();
    const p = s && s.pid !== oldPid && isAlive(Number(s.pid)) ? s.plugins?.find((x) => x.id === PLUGIN_ID) : null;
    if (p && p.state !== 'loaded') throw new Error(`Angelia did not load the plugin: ${p.error ?? p.state}`);
    loaded = p?.detail?.reachable === true;
    if (loaded && (!wantOpen || p.detail.unlocked === true)) return p.detail.unlocked === true;
    if (Date.now() > end) break;
    await sleep(everyMs);
  }
  if (!loaded) throw new Error('Angelia did not start with the plugin in time');
  return false;
}
