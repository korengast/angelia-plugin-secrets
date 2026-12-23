import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

test('CI: each file that the login browser jobs use starts them in a pull request', () => {
  const yml = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8');
  const pattern = new RegExp(/^ +LOGIN_FILES: (.+)$/m.exec(yml)?.[1] ?? assert.fail('no LOGIN_FILES'));
  const code = new RegExp(/^ +CODE_FILES: (.+)$/m.exec(yml)?.[1] ?? assert.fail('no CODE_FILES'));
  const usedBy = (start) => {
    const todo = start.map((f) => join(ROOT, f));
    const used = new Set();
    for (let file = todo.pop(); file; file = todo.pop()) {
      if (used.has(file)) continue;
      used.add(file);
      for (const [, to] of readFileSync(file, 'utf8').matchAll(/(?:from |import\(|new URL\()'(\.[^']+)'/g)) {
        const next = join(dirname(file), to);
        // The test daemon loads the whole plugin: only the "broker" part uses that (below).
        if (existsSync(next) && /\.[a-z]+$/.test(next) && (!next.endsWith('ci/fake-daemon.mjs') || start[0] === 'ci/fake-daemon.mjs') && !next.endsWith('helpers/edit-vault.mjs')) todo.push(next);
      }
    }
    return [...used].map((f) => relative(ROOT, f));
  };
  const files = usedBy([
    'ci/login-browser-system.mjs', 'bin/angelia-login-browser.mjs', 'test/login-browser-chrome.test.mjs', 'test/login-session-chrome.test.mjs',
    ...readdirSync(join(ROOT, 'src/login-browser')).map((f) => `src/login-browser/${f}`),
  ]);
  assert.ok(files.length > 15);
  assert.deepEqual(files.filter((f) => !pattern.test(f)), []);
  const whole = usedBy(['ci/fake-daemon.mjs', 'bin/angelia-secrets-broker.mjs', 'bin/angelia-secrets.mjs']);
  assert.ok(whole.length > 30);
  assert.match(yml, /^ {14}extra='\[\{"os": "ubuntu-26\.04", "part": "broker", "node": "24\.x"\}\]'$/m, 'without the login browser parts, no extra job: this one is in the matrix already');
  assert.deepEqual(whole.filter((f) => !pattern.test(f) && !code.test(f)), []);
  for (const f of ['README.md', 'docs/linux-guide.md', 'test/policy.test.mjs']) assert.doesNotMatch(f, code);
  for (const f of ['deploy/install-broker.sh', 'package-lock.json', '.github/workflows/ci.yml', 'test/helpers/login-agent.py']) assert.match(f, pattern);
  for (const f of ['README.md', 'src/broker/server.mjs', 'test/policy.test.mjs']) assert.doesNotMatch(f, pattern);
});
