// The pinned login script of the Mac, as the setup installs it.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ENTRY_ALIASES_FIELD, ENTRY_PAGE_FIELD } from '../broker/policy.mjs';
import { readPublicSuffixText } from '../broker/public-suffix.mjs';

const CHROME_LOGIN = fileURLToPath(new URL('../../examples/actions/chrome_login.py', import.meta.url));

/** The refs that the broker fills by itself. */
export const BROKER_REFS = [`$ENTRY#${ENTRY_ALIASES_FIELD}?`, `$ENTRY#${ENTRY_PAGE_FIELD}?`];

/** chrome_login.py with the public suffix data inside, so its pin covers both. */
export function buildChromeLogin(sourcePath = CHROME_LOGIN) {
  const parts = readFileSync(sourcePath, 'utf8').split('\nPUBLIC_SUFFIX_DATA = ""\n');
  const data = readPublicSuffixText();
  if (parts.length !== 2 || /['\\]/.test(data)) throw new Error('chrome_login.py or the public suffix data has an unexpected form');
  return Buffer.from(`${parts[0]}\nPUBLIC_SUFFIX_DATA = '''${data}'''\n${parts[1]}`, 'utf8');
}
