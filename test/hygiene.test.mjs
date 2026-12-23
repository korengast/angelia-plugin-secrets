import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

// This repository is meant to be public, so everything in it must be general. The check names
// nobody: it looks for the shapes that personal data takes (an email address, a phone number, a chat
// id, a person's home directory, a token) and for the account name of whoever runs the test.
// Words that only the owner of a checkout knows (a person, a bank, a vault name) go in a private
// list outside git: the file named by ANGELIA_HYGIENE_WORDS, or `.hygiene-words` in the repo root
// (ignored by git). One word per line; # starts a comment. Without a list that test is skipped.

const repo = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Files that are generated or third-party, or that hold the counter-examples proven below. */
const SKIP = new Set(['package-lock.json', 'test/hygiene.test.mjs']);
const SKIP_PREFIX = ['vendor/'];
/** Home directories that documentation and tests may use. */
const HOME_OK = new Set(['angelia', 'example', 'user', 'owner', 'somebody', 'x']);
/** Accounts that are not a person. */
const NOT_A_PERSON = new Set(['runner', 'admin', 'ubuntu', 'root', 'user', 'angelia']);
const EMAIL_DOMAIN_OK = /(?:^|\.)(?:example|example\.com|example\.org|example\.test|test|invalid|localhost|users\.noreply\.github\.com|good\.com|evil\.com|ex\.com|example\.iam\.gserviceaccount\.com)$|\.service$/i;
const PHONE_PREFIX = '1555';
const GROUP_OK = /^1203630{11}\d@g\.us$|^\d{1,3}@g\.us$|^(?:g\d|1200000000\d+|99900000000001)@g\.us$/;

/** Everything git would carry: committed files and new ones that are not ignored. */
function tracked() {
  const out = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], { cwd: repo, encoding: 'utf8' });
  return [...new Set(out.split('\n').filter(Boolean))].filter((f) => !SKIP.has(f) && !SKIP_PREFIX.some((p) => f.startsWith(p)));
}

function read(file) {
  try {
    const buf = readFileSync(join(repo, file));
    return buf.includes(0) ? undefined : buf.toString('utf8');
  } catch { return undefined; }
}

const TOKENS = [
  [/\bgh[pousr]_[A-Za-z0-9]{30,}/, 'a GitHub token'],
  [/\bgithub_pat_[A-Za-z0-9_]{30,}/, 'a GitHub token'],
  [/\bsk-[A-Za-z0-9_-]{24,}/, 'an API key'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/, 'a Slack token'],
  [/\bAKIA[0-9A-Z]{16}\b/, 'an AWS key id'],
  [/\bAIza[0-9A-Za-z_-]{35}\b/, 'a Google API key'],
  [/\b\d{8,10}:[A-Za-z0-9_-]{35}\b/, 'a Telegram bot token'],
  [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, 'a JWT'],
  [/-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{40,}/, 'a private key'],
];

/** The detectors as one function, so they can be proven against known-bad lines below. */
export function problems(line, home) {
  const out = [];
  const user = basename(home);
  if (home.length > 5 && !HOME_OK.has(user) && line.includes(home)) out.push("this machine's home directory");
  for (const m of line.matchAll(/\/(?:Users|home)\/([A-Za-z0-9_-][A-Za-z0-9._-]*)/g)) {
    if (!HOME_OK.has(m[1])) out.push(`a home directory "${m[1]}"`);
  }
  if (user.length >= 4 && !NOT_A_PERSON.has(user.toLowerCase())) {
    const esc = user.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp(esc, 'i').test(line)) out.push("the current user's name");
  }
  for (const m of line.matchAll(/\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g)) {
    const domain = m[1];
    if (/^(?:s\.whatsapp\.net|g\.us|lid|broadcast)$/i.test(domain)) continue;
    if (m[0] === `git@${domain}` || EMAIL_DOMAIN_OK.test(domain)) continue;
    out.push(`an email address at "${domain}"`);
  }
  const phones = [...line.matchAll(/\b(\d{9,15})(?::\d+)?@(?:s\.whatsapp\.net|lid)\b/g),
                  ...line.matchAll(/(?:phone|allow_from|owners)\D{0,12}(\d{9,15})/gi),
                  ...line.matchAll(/(?<![\d.])\+(\d{9,15})\b/g)];
  for (const m of phones) {
    if (/^(\d)\1+$/.test(m[1]) || /^\d(\d)\1{6,}$/.test(m[1])) continue;
    if (/^(?:1000000|1200000|9990000)/.test(m[1])) continue; // placeholder runs
    if (!m[1].startsWith(PHONE_PREFIX)) out.push(`a phone-shaped id "${m[1]}"`);
  }
  for (const m of line.matchAll(/\b\d+@g\.us\b/g)) {
    if (!GROUP_OK.test(m[0])) out.push(`a real-looking group id "${m[0]}"`);
  }
  for (const m of line.matchAll(/claude\.ai\/code\/session_(\w+)/g)) {
    if (!m[1].startsWith('01Example')) out.push('a real claude.ai session link');
  }
  for (const [re, what] of TOKENS) if (re.test(line) && !line.includes("eyJzdWIiOiIxMjM0NTY3ODkwIn0")) out.push(what);
  return out;
}

test('the detectors catch what they are for, and leave the placeholders alone', () => {
  const home = '/Users/alice';
  const p = (line) => problems(line, home);
  assert.match(p('const cwd = "/Users/alice/notes";')[0], /home directory/);
  assert.match(p(' * example: /home/bob/probe.txt')[0], /home directory "bob"/);
  assert.match(p('mail me at jane.roe@gmail.com')[0], /email address/);
  assert.match(p("const me = '447700900123:12@s.whatsapp.net';")[0], /phone-shaped id "447700900123"/);
  assert.match(p('call +447700900123')[0], /phone-shaped id/);
  assert.match(p('chat: "120363111222333444@g.us"')[0], /group id/);
  assert.match(p('token ghp_' + 'a'.repeat(36))[0], /GitHub token/);
  assert.match(p('Continue at https://claude.ai/code/session_01AbCdEfGhIjKlMnOpQr')[0], /session link/);
  assert.ok(problems('the name jxdoe-user', '/home/jxdoe-user').some((x) => /user's name/.test(x)));
  assert.deepEqual(problems('the runner', '/home/runner'), []);

  assert.deepEqual(p('touch /home/angelia/.angelia/x /Users/example/y'), []);
  assert.deepEqual(p('owner carol@example.test, bob@users.noreply.github.com'), []);
  assert.deepEqual(p("const US = ['15550000000:12@s.whatsapp.net', '11111111111111:3@lid'];"), []);
  assert.deepEqual(p('chat: "120363000000000001@g.us", { chat: "2@g.us" }'), []);
});

test('no tracked file is shaped like personal data or like the machine it was written on', () => {
  const home = homedir();
  const bad = [];
  for (const file of tracked()) {
    const text = read(file);
    if (text === undefined) continue;
    text.split('\n').forEach((line, n) => {
      for (const what of problems(line, home)) bad.push(`${file}:${n + 1} has ${what}`);
    });
  }
  assert.deepEqual(bad, [], `\n${bad.join('\n')}\n`);
});

test('no tracked file holds a word from the private list', (t) => {
  const list = process.env.ANGELIA_HYGIENE_WORDS || join(repo, '.hygiene-words');
  let raw;
  try { raw = readFileSync(list, 'utf8'); } catch { t.skip('no private word list (ANGELIA_HYGIENE_WORDS or .hygiene-words)'); return; }
  const words = raw.split('\n').map((w) => w.trim()).filter((w) => w && !w.startsWith('#'));
  const bad = [];
  for (const file of tracked()) {
    if (file === '.hygiene-words') continue;
    const text = read(file);
    const hay = `${file}\n${text ?? ''}`;
    hay.split('\n').forEach((line, n) => {
      for (const w of words) if (line.toLowerCase().includes(w.toLowerCase())) bad.push(`${file}:${n} has "${w}"`);
    });
  }
  assert.deepEqual(bad, [], `\n${bad.join('\n')}\n`);
});
