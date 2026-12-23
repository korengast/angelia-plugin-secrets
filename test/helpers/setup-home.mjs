// A throwaway home with an Angelia in it, for the tests of the setup. The Angelia is a small stand-in that
// keeps the parts the setup uses (table, accept, compile, plugin install). With ANGELIA_SETUP_REAL=<folder of
// the angelia-gateway package> the same tests run against the real one. Nothing outside the home is touched.
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, symlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createUi } from '../../src/setup/ask.mjs';
import { run as realRun } from '../../src/setup/run.mjs';

export const REAL = process.env.ANGELIA_SETUP_REAL || null;
const YAML = fileURLToPath(new URL('../../node_modules/yaml', import.meta.url));
const sha = (b) => createHash('sha256').update(b).digest('hex');

const API = `
import { parse } from 'yaml';
import { existsSync, rmSync, writeFileSync } from 'node:fs';
export function loadConfigText(text) {
  const cfg = parse(text) ?? {};
  if (!cfg.profiles || !Array.isArray(cfg.routes)) throw new Error('no profiles or routes');
  for (const r of cfg.routes) r.owners ??= (cfg.owners ?? []).filter((o) => o.startsWith(r.platform + ':')).map((o) => o.slice(r.platform.length + 1));
  return cfg;
}
export function withTableLock(table, what, fn) {
  if (existsSync(table + '.lock')) throw new Error('locked');
  writeFileSync(table + '.lock', '');
  try { return fn(); } finally { rmSync(table + '.lock'); }
}
export const writeTable = (path, text) => writeFileSync(path, text);
`;
const CLI = `#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadConfigText } from '../plugin/index.js';
const state = process.env.ANGELIA_STATE_DIR ?? join(process.env.HOME, '.angelia');
const [cmd, ...rest] = process.argv.slice(2);
const cfg = loadConfigText(readFileSync(process.env.ANGELIA_CONFIG, 'utf8'));
const file = join(state, 'compiled/table/accepted.json');
const hash = (s) => createHash('sha256').update(s).digest('hex').slice(0, 16);
const tree = (d) => readdirSync(d, { recursive: true }).sort().map((n) => (statSync(join(d, n)).isFile() ? n + hash(readFileSync(join(d, n))) : n)).join();
const ids = Object.keys(cfg.plugins ?? {}).filter((id) => cfg.plugins[id] && existsSync(join(state, 'plugins', id)));
const now = { table: cfg, code: Object.fromEntries(ids.map((id) => [id, hash(tree(join(state, 'plugins', id)))])) };
const acc = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : now;
const lines = [];
// The words of the real one (dist/instance/accepted.js and dist/plugin/pins.js).
const j = (v) => JSON.stringify(v);
const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const walk = (a, b, path) => {
  if (j(a) === j(b)) return;
  const at = (k) => (path ? path + '.' : '') + k;
  if (isObj(a) && isObj(b)) { for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) walk(a[k], b[k], at(k)); return; }
  if (a === undefined && isObj(b)) { lines.push(path + ': new'); for (const k of Object.keys(b)) walk(undefined, b[k], at(k)); return; }
  if (a === undefined) { lines.push(path + ': ' + j(b)); return; }
  if (b === undefined) { lines.push(path + ': removed'); return; }
  if (Array.isArray(a) && Array.isArray(b) && [...a, ...b].every((x) => typeof x !== 'object')) {
    const parts = [...b.filter((x) => !a.includes(x)).map((x) => '+ ' + j(x)), ...a.filter((x) => !b.includes(x)).map((x) => '- ' + j(x))];
    if (parts.length) { lines.push(path + ': ' + parts.join(', ')); return; }
  }
  lines.push(path + ': ' + j(a) + ' → ' + j(b));
};
// Its defaults that the setup meets: these are there also when the table does not name them.
const full = (t) => ({ ...t, defaults: { private_paths: [], ...t.defaults }, ...(t.turn_origin ? { turn_origin: { owners: [], ...t.turn_origin } } : {}),
  profiles: Object.fromEntries(Object.entries(t.profiles).map(([n, p]) => [n, { permission_mode: 'acceptEdits', ...p, cwd: String(p.cwd).replace('~', process.env.HOME) }])) });
walk(full(acc.table), full(cfg), '');
for (const [id, h] of Object.entries(now.code)) if (acc.code[id] !== h) lines.push('plugin ' + id + ': code ' + (acc.code[id] ? 'changed' : 'not accepted yet') + ' (sha256 ' + h.slice(0, 12) + ')');
const rules = (n) => j([cfg.defaults?.private_paths ?? [], cfg.profiles[n]]);
const compiled = (n) => join(state, 'compiled', n + '.json');
if (cmd === 'check-config') console.log((lines.length ? 'warning: plugins.secrets: failed to load and would be disabled (not accepted)\\n' : '') + 'ok');
else if (cmd === 'accept') {
  if (rest[0] === '--check') {
    for (const l of lines) console.log('change: ' + l);
    console.log(lines.length ? lines.length + ' change(s) not accepted yet (fingerprint ' + hash(lines.join()) + ')' : 'nothing new to accept');
  } else {
    if (rest[0] === '--expect' && rest[1] !== hash(lines.join())) { console.error('the routing table changed again'); process.exit(1); }
    mkdirSync(join(state, 'compiled/table'), { recursive: true });
    writeFileSync(file, j(now));
  }
} else if (cmd === 'compile') {
  const stale = Object.keys(cfg.profiles).filter((n) => existsSync(compiled(n)) && readFileSync(compiled(n), 'utf8') !== rules(n));
  if (rest.includes('--check')) { if (stale.length) { console.log('Out of date: ' + stale.join(', ') + '. Run angelia compile <profile> --write.'); process.exitCode = 1; } }
  else for (const n of rest.filter((x) => !x.startsWith('--'))) writeFileSync(compiled(n), rules(n));
} else if (cmd === 'plugin' && rest[0] === 'install') {
  const dest = join(state, 'plugins/secrets');
  rmSync(dest, { recursive: true, force: true });
  mkdirSync(join(state, 'plugins'), { recursive: true });
  cpSync(rest[1], dest, { recursive: true });
} else { console.error('fake angelia: ' + cmd); process.exit(2); }
`;

const OWNER = '15550100001';
export const TABLE = `# my table
owners: ["whatsapp:${OWNER}"]
whatsapp: {}
defaults:
  # keep this comment
  model: opus
profiles:
  assistant:   # the main one
    cwd: ~/.angelia/workspace/profiles/assistant
  club:
    cwd: ~/.angelia/workspace/profiles/club
routes:
  - { platform: whatsapp, chat: "${OWNER}@s.whatsapp.net", profile: assistant }
  - { platform: whatsapp, chat: "120363000000000001@g.us", profile: club, allow_from: ["*"] }
`;

const writeFile = (path, text, mode = 0o600) => {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text, { mode });
  chmodSync(path, mode);
};

export async function makeAngelia(home, { table = TABLE } = {}) {
  const state = join(home, '.angelia');
  const bin = join(home, 'tools');
  mkdirSync(bin);
  let root = REAL;
  if (REAL) process.env.HOME = home; // its code reads "~" from here
  if (!root) {
    root = join(home, 'fake-angelia');
    writeFile(join(root, 'package.json'), JSON.stringify({ name: 'angelia-gateway', version: '0.4.48', type: 'module' }));
    writeFile(join(root, 'dist/plugin/index.js'), API);
    writeFile(join(root, 'dist/cli/cli.js'), CLI, 0o755);
    mkdirSync(join(root, 'node_modules'));
    symlinkSync(YAML, join(root, 'node_modules/yaml'));
  }
  symlinkSync(join(root, 'dist/cli/cli.js'), join(bin, 'angelia'));
  symlinkSync(process.execPath, join(bin, 'node')); // macOS has no node in /usr/bin, and angelia starts with "env node"
  const tablePath = join(state, 'workspace/routing.yaml');
  writeFile(tablePath, table);
  for (const p of ['assistant', 'club', 'shop']) mkdirSync(join(state, 'workspace/profiles', p), { recursive: true });
  const env = { PATH: `${bin}:/usr/bin:/bin`, HOME: home };
  const angelia = async (...args) => {
    const r = await realRun(process.execPath, [join(root, 'dist/cli/cli.js'), ...args], { env: { ...env, ANGELIA_CONFIG: tablePath } });
    if (r.code !== 0) throw new Error(`angelia ${args.join(' ')}: ${r.err}${r.out}`);
    return r.out;
  };
  if (!REAL) for (const p of ['assistant', 'club']) writeFile(join(state, 'compiled', `${p}.json`), 'x');
  await angelia('accept');
  // Twice: the real one's record of a first compile differs from all later ones.
  for (let n = 0; n < 2; n++) await angelia('compile', 'assistant', 'club', '--write');
  const setStatus = (pid, plugins) => writeFile(join(state, 'status.json'), JSON.stringify({ pid, node: process.versions.node, nodePath: process.execPath, config: tablePath, ...(plugins ? { plugins } : {}) }));
  setStatus(1);
  return { root, state, bin, env, tablePath, angelia, setStatus };
}

/** A stand-in for /usr/bin/security with a store in a file. It writes each call's arguments down. */
export function fakeSecurity(home) {
  const path = join(home, 'tools', 'security');
  writeFile(path, `#!${process.execPath}
const fs = require('node:fs');
const store = ${JSON.stringify(join(home, 'keychain.json'))};
const items = fs.existsSync(store) ? JSON.parse(fs.readFileSync(store, 'utf8')) : {};
const save = () => { if (Object.keys(items).length) fs.writeFileSync(store, JSON.stringify(items)); else fs.rmSync(store, { force: true }); };
const one = (a) => {
  const get = (f) => (a.includes(f) ? a[a.indexOf(f) + 1] : undefined);
  const key = get('-s') + '/' + get('-a');
  if (a[0] === 'find-generic-password') {
    if (!items[key]) return 44;
    if (a.includes('-w')) { const b = Buffer.from(items[key], 'hex'); process.stdout.write((b.every((c) => c > 31 && c < 127) ? b.toString() : items[key]) + '\\n'); }
    return 0;
  }
  if (a[0] === 'add-generic-password') { if (items[key]) return 45; items[key] = get('-X'); save(); return 0; }
  if (a[0] === 'delete-generic-password') { if (!items[key]) return 44; delete items[key]; save(); return 0; }
  return 2;
};
const args = process.argv.slice(2);
process.exitCode = args[0] === '-i' ? one([...fs.readFileSync(0, 'utf8').trim().matchAll(/"([^"]*)"|(\\S+)/g)].map((m) => m[1] ?? m[2])) : one(args);
`, 0o755);
  return path;
}

/** Every path below `dir` with its kind, mode and bytes. */
export function snapshot(dir, skip = []) {
  const out = {};
  const walk = (rel) => {
    const path = join(dir, rel);
    if (skip.includes(rel)) return;
    const st = lstatSync(path);
    if (st.isDirectory()) {
      out[rel] = 'dir';
      for (const n of readdirSync(path)) walk(rel ? `${rel}/${n}` : n);
    } else {
      out[rel] = `${(st.mode & 0o777).toString(8)} ${st.isSymbolicLink() ? readlinkSync(path) : sha(readFileSync(path, 'latin1').replace(/"compiledAt": ?"[^"]*"/, ''))}`;
    }
  };
  walk('');
  return out;
}

/**
 * Answers by the text of the question: a list of [part of the question, answer], used in order of the questions.
 * An answer can be a function. A question without an answer fails the test.
 */
export function scripted(answers) {
  const left = [...answers];
  const said = [];
  const asked = [];
  const next = async (question, opts) => {
    asked.push(question);
    const context = `${said.slice(-8).join('\n')}\n${question}`;
    const i = left.findIndex(([part]) => (part === '' ? question === '' : context.includes(part)));
    if (i < 0) throw new Error(`no answer for: ${question || '(empty prompt)'} after ${said.slice(-3).join(' | ')}`);
    const [[, answer]] = left.splice(i, 1);
    return typeof answer === 'function' ? answer(opts, said) : answer;
  };
  const input = { line: next, secret: async (q) => Buffer.from(await next(q)) };
  return { input, said, asked, left, out: (s) => said.push(s), ui: createUi({ input, out: (s) => said.push(s) }) };
}

/** `run` that writes each call down, and lets a test answer or fail one. `on(name, args, input)` -> result or null. */
export function recorded(on = () => null) {
  const calls = [];
  const run = async (cmd, args, opts = {}) => {
    const name = basename(cmd);
    calls.push({ name, cmd, args });
    return await on(name, args, opts) ?? await realRun(cmd, args, opts);
  };
  return { run, calls };
}

export const ok = (out = '') => ({ code: 0, out, err: '' });
export const bad = (err = 'broken', code = 1) => ({ code, out: '', err });
export { existsSync };
