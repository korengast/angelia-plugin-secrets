// Shared test helpers. Keep them tiny and free of src/ imports.
import { chmodSync, mkdtempSync, realpathSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** A private (0700) temp dir that is removed when test `t` ends. */
export function makeTempDir(t, prefix = 'aps-', base = tmpdir()) {
  const dir = realpathSync(mkdtempSync(join(base, prefix)));
  chmodSync(dir, 0o700);
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Split a drop URL (https://host/d/<id>#k=..&t=..&m=..&l=..&f=..) into its parts. */
export function parseDropUrl(dropUrl) {
  const u = new URL(dropUrl);
  const hp = new URLSearchParams(u.hash.slice(1));
  return {
    host: u.host.toLowerCase(),
    baseUrl: u.origin,
    port: Number(u.port),
    dropId: u.pathname.replace(/^\/d\//, ''),
    serverPubB64u: hp.get('k'),
    submitTokenB64u: hp.get('t'),
    kind: hp.get('m'),
    target: hp.get('l'),
    form: hp.get('f'),
  };
}

/** For a BrokerCore in a test that only asks for 2FA: a page and an enrolled factor, both in name only. */
export const fake2fa = () => ({ twoFactorStore: { hasEnrolledFactors: () => true, summary: () => ({}) }, auth2faServer: { baseUrl: 'http://127.0.0.1:9443' } });

/** The `execFileFn` of a TunnelManager: `tailscale serve status` with this port open to the internet, or none. */
export const fakeServeStatus = (funneled = null) => async () => ({ stdout: JSON.stringify({ AllowFunnel: funneled ? { [`box.example.ts.net:${funneled}`]: true } : {} }) });

export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}
