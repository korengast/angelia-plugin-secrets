#!/usr/bin/env node
// Measures how long the Mode A broker blocks the event loop (the Angelia daemon
// shares it). Runs the work a chat turn triggers: the runner id lookup, audit writes,
// a vault set (KDBX save) and a pinned action run (spawn + reap). Prints the
// longest single block per step (the longest gap of a 1 ms timer).
// Usage: node scripts/bench-mode-a-block.mjs [--json]
import { mkdtempSync, writeFileSync, chmodSync, rmSync, realpathSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { resolveRunnerIdentity, resolveRunnerIdentityAsync, runPinnedAction } from '../src/broker/runners/script-runner.mjs';

const dir = realpathSync(mkdtempSync(join(tmpdir(), 'aps-bench-')));
chmodSync(dir, 0o700);

async function measure(label, fn) {
  // A 1 ms ticker: the longest gap between two ticks is the longest block.
  let last = performance.now();
  let maxGap = 0;
  const ticker = setInterval(() => {
    const t = performance.now();
    maxGap = Math.max(maxGap, t - last);
    last = t;
  }, 1);
  await new Promise((r) => setTimeout(r, 10));
  maxGap = 0;
  last = performance.now();
  const t0 = performance.now();
  await fn();
  const totalMs = performance.now() - t0;
  await new Promise((r) => setTimeout(r, 5));
  clearInterval(ticker);
  return { step: label, totalMs: +totalMs.toFixed(1), maxBlockMs: +maxGap.toFixed(1) };
}

// Yield between operations, so the longest block is one operation, not a loop.
const tick = () => new Promise((r) => setImmediate(r));
const results = [];
const user = userInfo().username;
// The runner user lookup (`id -u` and `id -g`), as runPinnedAction does it.
const runner = { uid_user: user };
results.push(await measure('runner id lookup x5 (sync, old path)', async () => {
  for (let i = 0; i < 5; i++) { resolveRunnerIdentity(runner); await tick(); }
}));
results.push(await measure('runner id lookup x5 (async, new path)', async () => {
  for (let i = 0; i < 5; i++) { await resolveRunnerIdentityAsync(runner); await tick(); }
}));
const audit = new AuditLogger(join(dir, 'audit.log'));
results.push(await measure('audit record x200', async () => {
  for (let i = 0; i < 200; i++) {
    await audit.record({ op: 'bench', caller: 'bench', target: 't', verdict: 'ok' });
    await tick();
  }
}));
const vault = new KdbxVault(join(dir, 'v.kdbx'), { kdf: { algorithm: 'argon2id', memory: 65536, passes: 3, parallelism: 1 } });
await vault.create(Buffer.from('bench-passphrase-123456'));
results.push(await measure('vault set x5 (KDBX save, argon2 64 MiB)', async () => {
  for (let i = 0; i < 5; i++) { await vault.set(`K${i}`, Buffer.from(`v${i}`)); await tick(); }
}));
const script = join(dir, 'echo.sh');
writeFileSync(script, '#!/bin/sh\necho ok\n', { mode: 0o700 });
const sha256 = createHash('sha256').update('#!/bin/sh\necho ok\n').digest('hex');
const staging = join(dir, 'run');
results.push(await measure('pinned action x5 (same uid)', async () => {
  for (let i = 0; i < 5; i++) {
    await runPinnedAction({
      actionName: 'echo',
      action: { script, sha256, secrets: [], inject: 'env', allow_args: [], timeout_seconds: 10, max_output_bytes: 65536 },
      args: [],
      secretsMap: new Map(),
      stagingRoot: staging,
      enforceRootOwnership: false,
    });
  }
}));
rmSync(dir, { recursive: true, force: true });
if (process.argv.includes('--json')) console.log(JSON.stringify(results));
else for (const r of results) console.log(`${r.step.padEnd(44)} total ${String(r.totalMs).padStart(7)} ms   longest block ${String(r.maxBlockMs).padStart(6)} ms`);
