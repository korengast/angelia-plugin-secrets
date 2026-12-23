// A broker that dies with an open drop must not leave its entry in `tailscale serve`: another program could take the port.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { removeServe } from '../bin/angelia-secrets-broker.mjs';
import { makeTempDir } from './helpers/index.mjs';

const OWN = { 'box.tail0000.ts.net:443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:3000' } } } };

function make(t) {
  const dir = makeTempDir(t);
  const state = join(dir, 'state');
  mkdirSync(state, { mode: 0o700 });
  const store = join(dir, 'serve.json');
  const bin = join(dir, 'tailscale');
  writeFileSync(bin, `#!${process.execPath}
const fs = require('node:fs');
const web = JSON.parse(fs.readFileSync(${JSON.stringify(store)}, 'utf8'));
const a = process.argv.slice(2);
if (a[1] === 'status') { process.stdout.write(JSON.stringify({ Web: web })); process.exit(0); }
const key = 'box.tail0000.ts.net:' + /--https=(\\d+)/.exec(a.join(' '))[1];
if (a.at(-1) === 'off') delete web[key];
else web[key] = { Handlers: { '/': { Proxy: a.at(-1) } } };
fs.writeFileSync(${JSON.stringify(store)}, JSON.stringify(web));
`, { mode: 0o755 });
  const put = (web) => writeFileSync(store, JSON.stringify(web));
  put(OWN);
  const env = { PATH: process.env.PATH, ANGELIA_SECRETS_TAILSCALE_BIN: bin, ANGELIA_SECRETS_STATE_DIR: state };
  return {
    state, bin, env, put, note: join(state, 'tailscale-serve.json'),
    web: () => JSON.parse(readFileSync(store, 'utf8')),
    /** A process with an open drop that ends with `end`. */
    die: (end) => spawnSync(process.execPath, ['--input-type=module', '-e', `
      const { TunnelManager } = await import(${JSON.stringify(new URL('../src/broker/web/tunnels.mjs', import.meta.url).href)});
      const m = new TunnelManager({ tailscaleBin: ${JSON.stringify(bin)}, serveNote: ${JSON.stringify(join(state, 'tailscale-serve.json'))} });
      await m.acquire('tailscale', 45999);
      ${end}`], { encoding: 'utf8' }),
  };
}

test('after a kill the cleanup of the unit takes away the entry of this broker, and no other', async (t) => {
  const m = make(t);
  m.die('process.kill(process.pid, "SIGKILL");');
  assert.equal(m.web()['box.tail0000.ts.net:8443'].Handlers['/'].Proxy, 'http://127.0.0.1:45999', 'the kill left it');
  const left = readFileSync(m.note, 'utf8');
  await removeServe({ stateDir: m.state }, m.env);
  assert.deepEqual(m.web(), OWN);
  assert.equal(existsSync(m.note), false);

  // The port belongs to something else by now.
  const other = { ...OWN, 'box.tail0000.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:3001' } } } };
  m.put(other);
  writeFileSync(m.note, left, { mode: 0o600 });
  await removeServe({ stateDir: m.state }, m.env);
  assert.deepEqual(m.web(), other);
});

test('an error that ends the process takes the entry away at once', (t) => {
  const m = make(t);
  const r = m.die('throw new Error("broken");');
  assert.match(r.stderr, /broken/);
  assert.deepEqual(m.web(), OWN);
});

test('the unit stops well without Tailscale', { skip: process.platform === 'linux' ? false : 'the broker service is for Linux' }, (t) => {
  const m = make(t);
  const broker = fileURLToPath(new URL('../bin/angelia-secrets-broker.mjs', import.meta.url));
  const stop = (env) => spawnSync(process.execPath, [broker, '--remove-serve'], { env, encoding: 'utf8' });
  const none = stop({ ...m.env, ANGELIA_SECRETS_TAILSCALE_BIN: '/nowhere/tailscale' });
  assert.deepEqual([none.status, none.stderr], [0, ''], 'nothing was open, so Tailscale is not even started');
  writeFileSync(m.note, JSON.stringify({ port: 8443, target: 'http://127.0.0.1:45999' }), { mode: 0o600 });
  const gone = stop({ ...m.env, ANGELIA_SECRETS_TAILSCALE_BIN: '/nowhere/tailscale' });
  assert.equal(gone.status, 0);
  assert.match(gone.stderr, /could not be removed/);
  assert.equal(stop(m.env).status, 0);
  assert.equal(existsSync(m.note), false);
  const unit = readFileSync(new URL('../deploy/linux/angelia-secrets.service', import.meta.url), 'utf8');
  assert.match(unit, /^ExecStopPost=-\/usr\/bin\/node \/opt\/angelia-secrets\/bin\/angelia-secrets-broker\.mjs --remove-serve$/m);
});
