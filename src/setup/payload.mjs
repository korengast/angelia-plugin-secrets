// The files of this package that an installation gets: the list in package.json, so npm, a clone and the
// setup agree.

import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from './journal.mjs';

export const PACKAGE_ROOT = fileURLToPath(new URL('../../', import.meta.url)).replace(/\/$/, '');
/** Python makes it when the tests run a script; it is no part of the plugin. */
const PYCACHE = '__pycache__';
/** What the agent's command needs. */
export const COMMAND_ITEMS = ['package.json', 'bin/angelia-secrets.mjs', 'src'];

export function payloadItems(root = PACKAGE_ROOT) {
  const { files } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  return ['package.json', ...files.filter((f) => !f.startsWith('!')).map((f) => f.replace(/\/$/, ''))];
}

/** Copies the items into the new folder `dest`. */
export function copyItems(items, dest, { root = PACKAGE_ROOT, open = false } = {}) {
  mkdirSync(dest, { recursive: true, mode: 0o700 });
  for (const item of items) {
    const from = join(root, item);
    if (!existsSync(from)) throw new Error(`this copy of the plugin is not complete: ${item} is missing`);
    mkdirSync(dirname(join(dest, item)), { recursive: true });
    cpSync(from, join(dest, item), {
      recursive: true,
      filter: (src) => {
        if (basename(src) === PYCACHE) return false;
        if (lstatSync(src).isSymbolicLink()) throw new Error(`unexpected link in the plugin: ${src}`);
        return true;
      },
    });
  }
  if (open) openTree(dest);
}

/** Readable for every user (another account installs the plugin from it), and only for the owner to change. */
function openTree(path) {
  const st = lstatSync(path);
  chmodSync(path, st.isDirectory() || st.mode & 0o100 ? 0o755 : 0o644);
  if (st.isDirectory()) for (const n of readdirSync(path)) openTree(join(path, n));
}

/** One hash of names and bytes; null when an item is missing. Modes do not count: Angelia changes them. */
export function itemsHash(root, items) {
  const lines = [];
  const walk = (rel) => {
    const path = join(root, rel);
    const st = lstatSync(path);
    if (st.isDirectory()) for (const n of readdirSync(path).sort().filter((x) => x !== PYCACHE)) walk(`${rel}/${n}`);
    else lines.push(`${rel}\0${st.isFile() ? sha256(readFileSync(path)) : 'other'}`);
  };
  try {
    for (const item of [...items].sort()) walk(item);
  } catch {
    return null;
  }
  return sha256(lines.join('\n'));
}
