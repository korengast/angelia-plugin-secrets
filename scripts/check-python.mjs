#!/usr/bin/env node
// Compiles every Python program this repo runs: the .py files in git and the
// scripts embedded in the broker as strings (run with `python3 -I -c`).
// A syntax error fails here, not at run time. Usage: node scripts/check-python.mjs
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { CLOSE_FDS_PY } from '../src/broker/security/python-path.mjs';
import { PEERCRED_PYTHON_SCRIPT } from '../src/broker/approvals.mjs';
import { PEER_IDENTITY_PY } from '../src/broker/security/peer-identity.mjs';
import { AS_USER_FILE_PY } from '../src/broker/runners/env-export.mjs';
import { INHERITED_SOCKNAME_PY } from '../src/broker/core.mjs';
import { CGROUP_EXEC_PYTHON, CLOSE_FDS_EXEC_PYTHON, PINNED_BOOTSTRAP_PY } from '../src/broker/runners/script-runner.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const python = process.env.PYTHON3 || 'python3';
const embedded = {
  CLOSE_FDS_PY,
  PEERCRED_PYTHON_SCRIPT,
  PEER_IDENTITY_PY,
  AS_USER_FILE_PY,
  CGROUP_EXEC_PYTHON,
  CLOSE_FDS_EXEC_PYTHON,
  PINNED_BOOTSTRAP_PY,
  INHERITED_SOCKNAME_PY,
};
let failed = 0;
const COMPILE = 'import sys; compile(sys.stdin.read(), sys.argv[1], "exec")';
for (const [name, src] of Object.entries(embedded)) {
  if (typeof src !== 'string' || !src.trim()) {
    console.error(`FAIL ${name}: not a non-empty string`);
    failed++;
    continue;
  }
  const r = spawnSync(python, ['-I', '-c', COMPILE, name], { input: src, encoding: 'utf8' });
  if (r.status !== 0) {
    console.error(`FAIL ${name}\n${r.stderr}`);
    failed++;
  } else {
    console.log(`ok   ${name}`);
  }
}
const files = execFileSync('git', ['ls-files', '*.py'], { cwd: root, encoding: 'utf8' }).split('\n').filter(Boolean);
for (const f of files) {
  const r = spawnSync(python, ['-I', '-c', COMPILE, f], { input: readFileSync(join(root, f), 'utf8'), encoding: 'utf8' });
  if (r.status !== 0) {
    console.error(`FAIL ${f}\n${r.stderr}`);
    failed++;
  } else {
    console.log(`ok   ${f}`);
  }
}
// Python heredocs inside shell scripts (`python3 - ... <<'PY'`).
const shells = execFileSync('git', ['ls-files', '*.sh'], { cwd: root, encoding: 'utf8' }).split('\n').filter(Boolean);
for (const f of shells) {
  const text = readFileSync(join(root, f), 'utf8');
  let n = 0;
  for (const m of text.matchAll(/<<'PY'[^\n]*\n([\s\S]*?)\nPY\n/g)) {
    n++;
    const label = `${f} heredoc ${n}`;
    const r = spawnSync(python, ['-I', '-c', COMPILE, label], { input: m[1], encoding: 'utf8' });
    if (r.status !== 0) {
      console.error(`FAIL ${label}\n${r.stderr}`);
      failed++;
    } else {
      console.log(`ok   ${label}`);
    }
  }
  const expected = (text.match(/<<'PY'/g) ?? []).length;
  if (n !== expected) {
    console.error(`FAIL ${f}: found ${expected} <<'PY' heredocs but compiled ${n}`);
    failed++;
  }
}
if (failed) {
  console.error(`${failed} Python program(s) failed to compile`);
  process.exit(1);
}
