import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('manifest and plugin contract match Angelia plugin loader requirements', async () => {
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.engines.node, '>=24.7.0');
  assert.equal(pkg.angelia.apiVersion, 1);
  assert.equal(pkg.angelia.name, 'secrets');
  assert.equal(pkg.main, './src/plugin/index.mjs');
  assert.equal(pkg.exports['.'], './src/plugin/index.mjs');

  const mod = await import('../index.mjs');
  assert.equal(mod.name, 'secrets');
  assert.equal(mod.apiVersion, 1);
  assert.equal(typeof mod.register, 'function');
  assert.equal(typeof mod.default, 'object');
  assert.equal(mod.default.apiVersion, 1);
  assert.equal(mod.default.name, 'secrets');
  assert.equal(typeof mod.default.register, 'function');
});
