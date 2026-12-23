// Is this Chrome installed so that only root can change it? A user who can write the program, its
// folder (a planted extension or library) or its policy folder controls the browser that gets the
// password. The installer runs this check as root, and the service repeats it before each login.
import { closeSync, constants, lstatSync, openSync, readdirSync, readSync, readlinkSync, realpathSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

export const DEFAULT_CHROME_BIN = '/opt/google/chrome/chrome';
/** More places Chrome loads extensions, policy and native hosts from. A missing one is fine. */
export const CHROME_SIDE_DIRS = Object.freeze(['/etc/opt/chrome', '/usr/share/google-chrome']);

const MAX_ENTRIES = 20_000;

export class ChromeFilesError extends Error {
  constructor(reason, path) {
    super(`${reason}: ${path}`);
    this.name = 'ChromeFilesError';
    this.reason = reason;
    this.path = path;
  }
}

/**
 * Throws ChromeFilesError, or returns the real path of the program.
 * @param {string} bin
 * @param {{ root?: string, trustedUids?: number[], sideDirs?: readonly string[], requireElf?: boolean }} [opts]
 *   root: the check starts below this folder (test installs with --prefix); it must be a real path.
 */
export function checkChromeFiles(bin, { root = '/', trustedUids = [0], sideDirs = CHROME_SIDE_DIRS, requireElf = true } = {}) {
  const trusted = new Set(trustedUids);
  const within = (p) => (root === '/' ? p : join(root, p));
  const vet = (p) => {
    const st = lstatSync(p);
    if (!trusted.has(st.uid)) throw new ChromeFilesError('not owned by root', p);
    // A symlink's own mode means nothing; the folder that holds it and its target are both checked.
    // With an ACL, the group bits are the ACL mask, so a write right given by an ACL shows here too.
    if (!st.isSymbolicLink() && (st.mode & 0o022) !== 0) throw new ChromeFilesError('users other than root can write to it', p);
    return st;
  };
  /** Every folder on the way to `p`, `p` itself, and the same for each symlink on the way. */
  const vetPath = (p, depth = 0) => {
    if (depth > 20) throw new ChromeFilesError('too many symbolic links', p);
    if (root !== '/' && p !== root && !p.startsWith(`${root}/`)) throw new ChromeFilesError('outside the install root', p);
    let cur = root;
    vet(cur);
    const parts = p.slice(root.length).split('/').filter(Boolean);
    for (let i = 0; i < parts.length; i++) {
      cur = join(cur, parts[i]);
      if (vet(cur).isSymbolicLink()) {
        vetPath(resolve(dirname(cur), readlinkSync(cur), ...parts.slice(i + 1)), depth + 1);
        return;
      }
    }
  };
  let seen = 0;
  const vetTree = (dir) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (++seen > MAX_ENTRIES) throw new ChromeFilesError('too many files', dir);
      const st = vet(p);
      if (st.isSymbolicLink()) {
        vetPath(p);
        if (statSync(p).isDirectory()) throw new ChromeFilesError('a linked folder', p);
      }
      else if (st.isDirectory()) vetTree(p);
    }
  };
  const missing = (err, p) => {
    if (err instanceof ChromeFilesError) return err;
    return new ChromeFilesError(err?.code === 'ENOENT' ? 'not found' : 'cannot be checked', p);
  };

  const target = within(bin);
  let real;
  try {
    vetPath(target);
    real = realpathSync(target);
    vetPath(real);
    const st = lstatSync(real);
    if (!st.isFile() || (st.mode & 0o111) === 0) throw new ChromeFilesError('not a program', real);
    if (requireElf && !isElf(real)) throw new ChromeFilesError('not the Chrome program itself (a start script?)', real);
    vetTree(dirname(real));
  } catch (err) {
    throw missing(err, target);
  }
  for (const d of sideDirs) {
    const p = within(d);
    try {
      vetPath(p);
      vetTree(realpathSync(p));
    } catch (err) {
      if (err?.code !== 'ENOENT') throw missing(err, p);
    }
  }
  return real;
}

function isElf(file) {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const b = Buffer.alloc(4);
    return readSync(fd, b, 0, 4, 0) === 4 && b.equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]));
  } finally {
    closeSync(fd);
  }
}

/** What the person at the terminal should do about a ChromeFilesError. */
const NOT_WANTED = 'Or, if you do not need the login browser: sudo deploy/install-broker.sh --uninstall-login-browser';

export function chromeFilesAdvice(err, bin = DEFAULT_CHROME_BIN) {
  const install = [
    'Install Google Chrome from the .deb package (not snap, not flatpak):',
    '  curl -fLO https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb',
    '  sudo apt-get install ./google-chrome-stable_current_amd64.deb',
  ];
  if (err.reason === 'not found') return [...install, NOT_WANTED].join('\n');
  if (err.reason.startsWith('not the Chrome program')) return `Pass the program itself: --chrome-bin ${DEFAULT_CHROME_BIN}`;
  // A folder above Chrome's own one is not removed with the package: its rights need a repair.
  const above = [dirname(bin), ...CHROME_SIDE_DIRS].some((d) => d.startsWith(`${err.path}/`));
  return [
    'Another user could already have changed this Chrome, so do not only fix the rights. Remove it and install it again:',
    '  sudo apt-get purge google-chrome-stable && sudo rm -rf /opt/google/chrome',
    ...(above ? [`  sudo chown root:root ${err.path} && sudo chmod go-w ${err.path}`] : []),
    ...install,
    NOT_WANTED,
  ].join('\n');
}
