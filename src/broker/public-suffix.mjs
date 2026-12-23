// Public Suffix List rules (ICANN and private) from the vendored data file, for the host rules of
// entry-select.mjs. The setup puts the same file text into the pinned chrome_login.py.
// Written by scripts/build-public-suffixes.mjs. A missing or damaged file throws: the caller then
// treats every name as shared, so an entry fits only its exact hosts.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const PUBLIC_SUFFIX_FILE = new URL('../../vendor/public-suffixes.txt', import.meta.url);
const SHA_LINE_RE = /^\/\/ RULES-SHA256: ([0-9a-f]{64})\n/m;
const RULES_MARK = '\n// ===RULES===\n';

/** Rules of a data file text, after its checksum was checked. */
export function parsePublicSuffixes(text) {
  const at = text.indexOf(RULES_MARK);
  const want = SHA_LINE_RE.exec(text)?.[1];
  const body = at < 0 ? '' : text.slice(at + RULES_MARK.length);
  if (!want || !body || createHash('sha256').update(body).digest('hex') !== want) {
    throw new Error('the public suffix data (vendor/public-suffixes.txt) is damaged');
  }
  return new Set(body.trimEnd().split('\n'));
}

export function readPublicSuffixText(file = PUBLIC_SUFFIX_FILE) {
  const text = readFileSync(file, 'utf8');
  parsePublicSuffixes(text);
  return text;
}

/** Is `h` itself a public suffix: an exact rule or a wildcard rule, unless an exception names it. */
export function matchesPublicSuffix(rules, h) {
  if (rules.has(`!${h}`)) return false;
  const dot = h.indexOf('.');
  return dot < 0 || rules.has(h) || rules.has(`*.${h.slice(dot + 1)}`);
}
