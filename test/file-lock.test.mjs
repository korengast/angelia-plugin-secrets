// The lock of the vault files between real processes: one holder at a time, also when many find the lock of a dead one.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readdirSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { acquireFileLock, claimPathOf } from '../src/broker/security/fs-safe.mjs';
import { makeTempDir } from './helpers/index.mjs';

const DEAD = 2 ** 22 + 1; // no process has this number

const WORKER = `
import { closeSync, openSync, unlinkSync, writeFileSync } from 'node:fs';
const { acquireFileLock } = await import(process.argv[1]);
const [lock, inside, rounds] = process.argv.slice(2);
let both = 0;
process.stdout.write('ready\\n');
await new Promise((r) => { process.stdin.once('data', r); });
for (let n = 0; n < Number(rounds); n++) {
  const held = await acquireFileLock(lock, { pollMs: 0, timeoutMs: 30_000 });
  try { closeSync(openSync(inside, 'wx')); } catch { both += 1; }
  await new Promise((r) => { setImmediate(r); });
  try { unlinkSync(inside); } catch { both += 1; }
  // Every second time the holder "dies": its lock stays, with a process number that is gone.
  if (n % 2 === 0) writeFileSync(lock, JSON.stringify({ pid: ${DEAD}, createdAt: Date.now(), n: Math.random() }));
  else held.release();
}
process.stdout.write('both ' + both + '\\n');
process.exit(0);
`;

test('many processes that find a dead lock at the same moment never hold it together', async (t) => {
  const dir = makeTempDir(t);
  const lock = join(dir, 'vault.lock');
  writeFileSync(lock, JSON.stringify({ pid: DEAD, createdAt: Date.now() }), { mode: 0o600 });
  const module = new URL('../src/broker/security/fs-safe.mjs', import.meta.url).href;
  const workers = Array.from({ length: 6 }, () => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', WORKER, module, lock, join(dir, 'inside'), '300'], { stdio: ['pipe', 'pipe', 'inherit'] });
    t.after(() => child.kill());
    let out = '';
    let onReady = () => {};
    const ready = new Promise((r) => { onReady = r; });
    child.stdout.on('data', (c) => { out += c; onReady(undefined); });
    return { child, ready, done: new Promise((r) => { child.once('close', () => r(out)); }) };
  });
  await Promise.all(workers.map((w) => w.ready));
  for (const w of workers) w.child.stdin.write('go');
  const said = await Promise.all(workers.map((w) => w.done));
  assert.deepEqual(said, said.map(() => 'ready\nboth 0\n'));
  // Nothing of a takeover stays behind.
  assert.deepEqual(readdirSync(dir).filter((n) => n !== 'vault.lock'), []);
});

test('a disk that changes the time of the file later does not keep the lock', async (t) => {
  const dir = makeTempDir(t);
  const lock = join(dir, 'vault.lock');
  const held = await acquireFileLock(lock);
  utimesSync(lock, new Date(), new Date(Date.now() - 1500));
  held.release();
  assert.deepEqual(readdirSync(dir), []);
  // Without its random text, an empty lock is told from the next one by its time.
  writeFileSync(lock, '', { mode: 0o600 });
  const before = claimPathOf(lock, 0);
  utimesSync(lock, new Date(), new Date(Date.now() - 1500));
  assert.notEqual(claimPathOf(lock, 0), before);
});

test('a takeover that died half way does not lock the vault for good, and one that runs is left alone', async (t) => {
  const dir = makeTempDir(t);
  const lock = join(dir, 'vault.lock');
  const put = () => writeFileSync(lock, JSON.stringify({ pid: DEAD, createdAt: 1 }), { mode: 0o600 });
  put();
  writeFileSync(claimPathOf(lock, 0), JSON.stringify({ pid: DEAD, createdAt: Date.now() }), { mode: 0o600 });
  const held = await acquireFileLock(lock, { timeoutMs: 1000 });
  held.release();
  assert.deepEqual(readdirSync(dir), []);
  put();
  writeFileSync(claimPathOf(lock, 0), JSON.stringify({ pid: process.ppid, createdAt: Date.now() }), { mode: 0o600 });
  await assert.rejects(acquireFileLock(lock, { timeoutMs: 100 }), /timed out/);
});
