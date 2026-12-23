#!/usr/bin/env node
// Maintainer: rebuild vendor/public-suffixes.txt from the Public Suffix List.
//   node scripts/build-public-suffixes.mjs [<downloaded public_suffix_list.dat>]
// Rules are kept as they are (ICANN and private, wildcards "*." and exceptions "!"), in punycode.

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { domainToASCII } from 'node:url';
import { PUBLIC_SUFFIX_FILE, parsePublicSuffixes } from '../src/broker/public-suffix.mjs';

const SOURCE = 'https://publicsuffix.org/list/public_suffix_list.dat';
let raw;
if (process.argv[2]) {
  raw = readFileSync(process.argv[2], 'utf8');
} else {
  const res = await fetch(SOURCE);
  if (!res.ok) throw new Error(`download failed: ${res.status}`);
  raw = await res.text();
}
const version = /^\/\/ VERSION: (\S+)$/m.exec(raw)?.[1];
const commit = /^\/\/ COMMIT: (\S+)$/m.exec(raw)?.[1];
if (!version || !commit || !raw.includes('===END PRIVATE DOMAINS===')) throw new Error('not a complete Public Suffix List');

const rules = raw.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('//')).map((l) => {
  const rule = l.split(/\s/)[0];
  const prefix = /^(?:!|\*\.)?/.exec(rule)[0];
  const host = domainToASCII(rule.slice(prefix.length));
  if (!/^[a-z0-9.-]+$/.test(host)) throw new Error(`unexpected rule: ${l}`);
  return prefix + host;
});
if (rules.length < 5_000) throw new Error('too few rules');
const body = `${[...new Set(rules)].join('\n')}\n`;
const text = `// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Public Suffix List, ${SOURCE}
// VERSION: ${version}
// COMMIT: ${commit}
// Changed by scripts/build-public-suffixes.mjs: comments removed, names in punycode.
// RULES-SHA256: ${createHash('sha256').update(body).digest('hex')}
// ===RULES===
${body}`;
parsePublicSuffixes(text);
writeFileSync(PUBLIC_SUFFIX_FILE, text);
console.log(`${rules.length} rules, version ${version}`);
