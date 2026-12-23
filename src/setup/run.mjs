// Programs that the setup starts.

import { spawn } from 'node:child_process';
import { accessSync, constants, statSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

/**
 * Runs a program to its end. In a process group of its own, so Ctrl-C at the terminal stops the setup and
 * not a step half way (the setup then undoes it). A secret goes in through `input`, never through `args`.
 * @param {string} cmd
 * @param {string[]} args
 * @param {{ input?: string | Buffer, env?: Record<string, string | undefined>, cwd?: string, timeoutMs?: number }} [opts]
 * @returns {Promise<{ code: number, out: string, err: string }>}
 */
export function run(cmd, args, { input, env = process.env, cwd, timeoutMs = 120_000 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'pipe'], env, cwd, detached: true });
    let out = '';
    let err = '';
    let late = false;
    const timer = setTimeout(() => {
      late = true;
      try {
        process.kill(-Number(child.pid), 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }, timeoutMs);
    child.stdout.on('data', (c) => { out += c; });
    child.stderr.on('data', (c) => { err += c; });
    child.stdin.on('error', () => {}); // it can end before it reads its input
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ code: 127, out, err: e.message });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code: code ?? 1, out, err: late ? `${err}\nno answer after ${Math.round(timeoutMs / 1000)} seconds` : err });
    });
    child.stdin.end(input ?? '');
  });
}

/** The last line that a failed program said, for a one-line error. */
export const lastLine = (r) => (r.err.trim() || r.out.trim()).split('\n').pop()?.slice(0, 300) || `exit code ${r.code}`;

/** The full path of a program on PATH, or in one of `more`; null when there is none. */
export function findProgram(name, path = '', more = []) {
  for (const dir of [...path.split(':'), ...more]) {
    if (!isAbsolute(dir)) continue;
    const file = join(dir, name);
    try {
      if (!statSync(file).isFile()) continue;
      accessSync(file, constants.X_OK);
      return file;
    } catch { /* not here */ }
  }
  return null;
}

/** a >= b for versions such as 24.7.0. */
export function versionAtLeast(a, b) {
  const x = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(a ?? ''));
  if (!x) return false;
  const y = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) if (Number(x[i + 1]) !== y[i]) return Number(x[i + 1]) > y[i];
  return true;
}
