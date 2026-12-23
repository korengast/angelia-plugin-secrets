// The parts of the setup's undo that need no whole setup: the journal, and which lines of the table are its own.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { linesOf } from '../src/setup/accept-lines.mjs';
import { finishOldRun } from '../src/setup/common.mjs';
import { startOf } from '../src/setup/journal.mjs';
import { makeTempDir } from './helpers/index.mjs';
import { scripted } from './helpers/setup-home.mjs';

test('a journal of a process that is gone does not stop the setup when its number is in use again', async (t) => {
  const root = makeTempDir(t);
  const child = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
  t.after(() => child.kill());
  await new Promise((r) => { child.once('spawn', r); });
  const started = startOf(Number(child.pid));
  assert.ok(started, 'the start time can be read on this system');
  assert.notEqual(startOf(process.pid), null);
  assert.equal(startOf(2 ** 22 + 1), null);
  const dir = join(root, '20260101T000000Z');
  mkdirSync(dir);
  const file = join(dir, 'journal.json');
  const put = (data) => writeFileSync(file, JSON.stringify({ version: 1, what: 'setup', pid: child.pid, ops: [], ...data }));
  const undone = [];
  const go = (s) => finishOldRun(s.ui, root, async (j) => { undone.push(j.data.state); return []; });
  for (const state of ['running', 'undoing']) {
    put({ state, started });
    await assert.rejects(go(scripted([])), (err) => err.message.includes('in another window') && err.message.includes(file));
    put({ state }); // of an earlier version: not known, so it counts as running
    await assert.rejects(go(scripted([])), /another window/);
    put({ state, started: `${started} earlier` });
    await go(scripted([['Put everything back', 'y']]));
    put({ state, pid: 0 }); // what the message says to do
    await go(scripted([['Put everything back', 'y']]));
  }
  assert.deepEqual(undone, ['running', 'running', 'undoing', 'undoing']);
  assert.ok(readFileSync(file, 'utf8'));
});

test('only the exact lines of the setup are its own', () => {
  const was = { profiles: { 'a.b': {}, club: {} }, turn_origin: { owners: ['whatsapp:1'] } };
  const now = { profiles: { 'a.b': { sandbox: true, bin: '/home/angelia/.local/bin/claude' }, club: {} }, turn_origin: { owners: ['whatsapp:1', 'whatsapp:2'] }, plugins: { secrets: { enabled: true, config: { mode: 'broker' } } } };
  const mine = linesOf(was, now);
  for (const l of ['profiles."a.b".sandbox: false → true', 'profiles."a.b".sandbox: true', 'profiles."a.b".bin: "/home/angelia/.local/bin/claude"', 'turn_origin.owners: ["whatsapp:1"] → ["whatsapp:1","whatsapp:2"]',
    'turn_origin.owners: + "whatsapp:2"', 'plugins: new', 'plugins.secrets: new', 'plugins.secrets.enabled: true', 'plugins.secrets.config: new', 'plugins.secrets.config.mode: "broker"']) assert.ok(mine(l), l);
  for (const l of ['profiles."a.b".sandbox: true → false', 'profiles.club.sandbox: true', 'profiles."a.b".bin: "/tmp/x"', 'profiles."a.b": new', 'turn_origin.owners: + "whatsapp:2", + "whatsapp:3"', 'turn_origin.owners: - "whatsapp:2"',
    'turn_origin.socket: new', 'plugins.secrets.config.mode: "local"', 'plugins.other: new', 'plugins.secrets.config.owners: ["x"]', 'plugins: removed', 'profiles."a.b".sandbox: false, x → true']) assert.ok(!mine(l), l);
  const back = linesOf({ defaults: { private_paths: ['/v'] }, plugins: { secrets: { enabled: true } } }, { defaults: {} });
  for (const l of ['plugins: removed', 'plugins.secrets: removed', 'defaults.private_paths: removed', 'defaults.private_paths: - "/v"']) assert.ok(back(l), l);
  for (const l of ['defaults.private_paths: - "/other"', 'defaults.private_paths: - "/v", - "/other"', 'plugins.other: removed']) assert.ok(!back(l), l);
  const some = linesOf({ plugins: { secrets: true, other: true }, defaults: { private_paths: ['/v', '/a'] } }, { plugins: { other: true }, defaults: { private_paths: ['/a'] } });
  assert.ok(some('plugins.secrets: removed') && !some('plugins: removed') && !some('defaults.private_paths: removed'), 'a whole block that held more');
});

test('what was in the checked table without an accept is not the setup\'s, also when the setup writes to the same place', () => {
  const own = { owners: ['telegram:666', 'whatsapp:1'], socket: { path: '/s' } };
  const mine = linesOf({ turn_origin: { owners: ['telegram:666'] } }, { turn_origin: own });
  assert.ok(mine('turn_origin.owners: + "whatsapp:1"'));
  for (const l of ['turn_origin: new', 'turn_origin.owners: ["telegram:666","whatsapp:1"]', 'turn_origin.owners: [] → ["telegram:666","whatsapp:1"]', 'turn_origin.owners: + "telegram:666", + "whatsapp:1"']) assert.ok(!mine(l), l);
  const fresh = linesOf({}, { turn_origin: { owners: ['whatsapp:1'] } });
  for (const l of ['turn_origin: new', 'turn_origin.owners: ["whatsapp:1"]']) assert.ok(fresh(l), l);
  assert.ok(!fresh('turn_origin.owners: ["telegram:666","whatsapp:1"]'));
});
