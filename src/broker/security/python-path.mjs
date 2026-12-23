import { existsSync } from 'node:fs';

// Hardening: the broker never resolves python3 through PATH. ANGELIA_SECRETS_PYTHON3 pins an
// interpreter; without that pin the broker uses the absolute system path.
const SAFE_ABS_PATH_RE = /^\/[A-Za-z0-9/_.,+@=-]+$/;

export function brokerPython3Path({
  env = process.env,
  existsFn = existsSync,
  platform = process.platform,
  uid = typeof process.getuid === 'function' ? process.getuid() : -1,
} = {}) {
  const pinned = env?.ANGELIA_SECRETS_PYTHON3;
  if (pinned !== undefined && pinned !== '') {
    if (!SAFE_ABS_PATH_RE.test(pinned) || pinned.split('/').includes('..')) {
      throw new Error(`ANGELIA_SECRETS_PYTHON3 must be a safe absolute path: ${pinned}`);
    }
    return pinned;
  }
  // A root process on macOS never falls back to the /usr/bin/python3 shim, which follows
  // xcode-select (changeable by any admin); it needs a vetted ANGELIA_SECRETS_PYTHON3 pin.
  if (platform === 'darwin' && uid === 0) return null;
  for (const candidate of ['/usr/bin/python3', '/bin/python3']) {
    if (existsFn(candidate)) return candidate;
  }
  return null;
}

export function requireBrokerPython3(opts) {
  const p = brokerPython3Path(opts);
  if (!p) throw new Error('python3 not found at /usr/bin/python3 (or ANGELIA_SECRETS_PYTHON3)');
  return p;
}

// Hardening: PATH for notice scripts and action scripts. On macOS /usr/local/bin is commonly
// writable by the admin user (Homebrew on Intel, npm -g), who is also the angelia user, so
// it must never be searched by the root broker or by a runner holding secrets.
export function actionSearchPath(platform = process.platform) {
  return platform === 'darwin' ? '/usr/bin:/bin:/usr/sbin:/sbin' : '/usr/local/bin:/usr/bin:/bin';
}

// Hardening: with systemd socket activation the listening sockets sit at fds 3/4 without
// FD_CLOEXEC, and libuv on Linux does not close extra fds in a child. Once the broker took
// them (markInheritedListenFds), every helper it spawns on Linux goes through this shim.
export const CLOSE_FDS_PY =
  "import os, sys; k = int(sys.argv[1]); os.closerange(k + 1, max(k + 2, os.sysconf('SC_OPEN_MAX'))); os.execvp(sys.argv[2], sys.argv[2:])";
let inheritedListenFds = false;

export function markInheritedListenFds(value = true) {
  inheritedListenFds = Boolean(value);
}

export function hasInheritedListenFds() {
  return inheritedListenFds;
}

export function wrapCloseInheritedFds(cmd, args, { platform = process.platform, force = false, keepMax = 2 } = {}) {
  if (platform !== 'linux' || (!force && !inheritedListenFds)) return { cmd, args };
  return { cmd: requireBrokerPython3(), args: ['-I', '-c', CLOSE_FDS_PY, String(keepMax), cmd, ...args] };
}
