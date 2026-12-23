import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

// Seen live: a non-root broker with CAP_CHOWN but no CAP_FOWNER
// got EPERM when it chmod-ed runTmpDir after giving it to the runner UID.
// Behavioural: a child process mocks node:fs so chownSync is recorded (not applied) and
// chmodSync is recorded and applied. It runs runPinnedAction on the separate-runner path
// with platformOverride 'linux' (no cgroup), which stops after the chmod/chown
// step, so nothing runs as the runner and no root is needed.
const runnerUrl = new URL('../src/broker/runners/script-runner.mjs', import.meta.url).href;

const CHILD = `
import { mock } from 'node:test';
import * as realFs from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
const calls = [];
const fsMock = { ...realFs,
  chmodSync: (p, m) => { calls.push(['chmod', String(p), m]); return realFs.chmodSync(p, m); },
  chownSync: (p, u, g) => { calls.push(['chown', String(p), u, g]); },
};
mock.module('node:fs', { namedExports: fsMock, defaultExport: fsMock });
const { runPinnedAction } = await import(process.argv[1]);
// /tmp ancestors are world-traversable, as the separate-runner path requires.
const base = realFs.realpathSync('/tmp');
const dir = realFs.mkdtempSync(join(base, 'aps-t56-'));
realFs.chmodSync(dir, 0o711);
const stagingRoot = join(dir, 'staging');
realFs.mkdirSync(stagingRoot, { mode: 0o711 });
realFs.chmodSync(stagingRoot, 0o711);
const script = join(dir, 'a.py');
const body = '#!/usr/bin/python3\\nprint(1)\\n';
realFs.writeFileSync(script, body, { mode: 0o500 });
let err = null;
try {
  await runPinnedAction({
    actionName: 'a',
    action: { script, sha256: createHash('sha256').update(body).digest('hex'), secrets: [], inject: 'fd', allow_args: [] },
    stagingRoot,
    secretsMap: new Map(),
    enforceRootOwnership: false,
    runnerConfig: { uid: 54321, gid: 54321 },
    setuidCapable: true, chownCapable: true, killCapable: true, dacOverrideCapable: true,
    reapRunnerUid: async () => ({ ok: true }),
    platformOverride: 'linux', allowNoCgroup: true, cgroupRootOverride: null,
  });
} catch (e) { err = e.message; }
realFs.rmSync(dir, { recursive: true, force: true });
console.log(JSON.stringify({ err, calls }));
`;

test('runTmpDir is chmod-ed before it is chowned to the runner UID', () => {
  const out = JSON.parse(execFileSync(process.execPath,
    ['--experimental-test-module-mocks', '--no-warnings', '--input-type=module', '-e', CHILD, runnerUrl],
    { encoding: 'utf8' }));
  // The outcome after staging differs by OS (no setpriv on macOS; on Linux a non-root user's
  // setpriv to uid 54321 fails and the run returns an error result). Only the order matters.
  const tmpCalls = out.calls.filter((c) => /\/run-[0-9a-f]+\/tmp$/.test(c[1]));
  const chmodIdx = tmpCalls.findIndex((c) => c[0] === 'chmod' && c[2] === 0o700);
  const chownIdx = tmpCalls.findIndex((c) => c[0] === 'chown' && c[2] === 54321);
  assert.ok(chownIdx >= 0, 'runTmpDir must be chowned to the runner UID');
  assert.ok(chmodIdx >= 0 && chmodIdx < chownIdx, `chmod must come before chown: ${JSON.stringify(tmpCalls)}`);
  assert.equal(tmpCalls.slice(chownIdx + 1).some((c) => c[0] === 'chmod'), false, 'no chmod after chown');
});
