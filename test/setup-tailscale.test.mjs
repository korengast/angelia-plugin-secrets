// The Tailscale part of the setup: what is missing, and the proof that another device opens the page.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { Stopped, createUi, terminalInput } from '../src/setup/ask.mjs';
import { lookAtTailscale, provePhone, removeOldTest, setUpTailscale, whoOpened } from '../src/setup/tailscale.mjs';
import { LAPTOP, PHONE, SELF, fakeTailscale, opens } from './helpers/fake-tailscale.mjs';
import { makeTempDir } from './helpers/index.mjs';
import { bad, scripted } from './helpers/setup-home.mjs';

function make(t, opts) {
  const dir = makeTempDir(t);
  const bin = join(dir, 'tailscale');
  writeFileSync(bin, '#!/bin/sh\nexit 9\n', { mode: 0o755 });
  const ts = fakeTailscale(opts);
  const run = async (cmd, args) => {
    assert.equal(cmd, bin, 'only the fake one runs');
    return ts.answer(args);
  };
  return { ts, run, bin, dir };
}

test('each missing part is one line with what to do', async (t) => {
  const { ts, run, dir } = make(t);
  const look = (platform = 'darwin') => lookAtTailscale({ run, path: dir, platform, linuxDirs: [dir] });
  assert.deepEqual((await look()).problems, []);
  const none = await lookAtTailscale({ run, path: '/nowhere', platform: 'linux', linuxDirs: ['/nowhere'] });
  assert.match(none.problems[0], /Install Tailscale as https:\/\/tailscale\.com\/download\/linux/);
  const cases = [
    [{ state: 'NeedsLogin' }, /not signed in.*sign in/, /Run: tailscale up/],
    [{ state: 'Stopped' }, /not connected/, /Run: tailscale up/],
    [{ state: 'NeedsMachineAuth' }, /admin\/machines/, /admin\/machines/],
    [{ certs: null }, /HTTPS certificates are off.*admin\/dns/, /admin\/dns/],
    [{ serve: { AllowFunnel: { 'box.tail0000.ts.net:8443': true } } }, /Funnel is on for port 8443/, /funnel --https=8443 off/],
    [{ serve: { Web: { 'box.tail0000.ts.net:8443': {} } } }, /already serves something else on port 8443/, /serve --https=8443 off/],
  ];
  for (const [change, mac, linux] of cases) {
    const was = { state: ts.state, certs: ts.certs, serve: ts.serve };
    Object.assign(ts, change);
    for (const [platform, re] of [['darwin', mac], ['linux', linux]]) {
      const { problems } = await look(platform);
      assert.equal(problems.length, 1);
      assert.match(problems[0], re);
      assert.ok(!problems[0].includes('\n'));
    }
    Object.assign(ts, was);
  }
  // Funnel on another port is the owner's own business.
  ts.serve = { AllowFunnel: { 'box.tail0000.ts.net:443': true }, Web: { 'box.tail0000.ts.net:443': {} } };
  assert.deepEqual((await look()).problems, []);
});

test('only an address that the proxy names, and that is another device, counts', () => {
  const status = { Self: { TailscaleIPs: [SELF] }, Peer: { a: { OS: 'iOS', TailscaleIPs: [PHONE] } } };
  assert.equal(whoOpened(undefined, status).from, 'here');
  assert.equal(whoOpened(SELF, status).from, 'here');
  assert.equal(whoOpened('203.0.113.9', status).from, 'unknown');
  assert.equal(whoOpened(`${PHONE}, ${SELF}`, status).from, 'unknown');
  assert.equal(whoOpened(PHONE, status).from, 'other');
  assert.equal(whoOpened(PHONE, null).from, 'unknown');
});

test('the page waits for the phone; other serve entries stay, and the page goes', async (t) => {
  const own = { Web: { 'box.tail0000.ts.net:443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:3000' } } } }, TCP: { 443: { HTTPS: true } } };
  const { ts, run, bin } = make(t, { serve: own });
  const s = scripted([['I wait', opens(ts, null)], ['opened on this computer', opens(ts, SELF)], ['opened on this computer', opens(ts, LAPTOP)], ['which is not a phone', 'n'], ['', opens(ts, PHONE)]]);
  assert.equal(await provePhone({ ui: s.ui, run, bin, canSkip: false }), true);
  assert.equal(s.said.filter((x) => x.includes('opened on this computer')).length, 2);
  assert.match(s.said.at(-1), /"my-phone" reaches this computer/);
  assert.ok(ts.log.some((l) => /^serve --bg --https=8443 --yes http:\/\/127\.0\.0\.1:\d+$/.test(l)));
  assert.deepEqual(ts.serve, own);
  await assert.rejects(fetch(ts.target), 'the page is gone');
});

test('Ctrl-C and an error also remove the page', async (t) => {
  const { ts, run, bin } = make(t);
  const stop = new AbortController();
  const s = scripted([['I wait', () => { stop.abort(new Stopped()); throw new Stopped(); }]]);
  await assert.rejects(provePhone({ ui: s.ui, run, bin, canSkip: true, signal: stop.signal }), /you stopped it/);
  assert.equal(ts.serve.Web?.['box.tail0000.ts.net:8443'], undefined);
  await assert.rejects(fetch(ts.target));

  const failing = async (cmd, args) => (args.includes('--bg') ? bad('serve is not enabled on your tailnet') : ts.answer(args));
  await assert.rejects(provePhone({ ui: s.ui, run: failing, bin, canSkip: true }), /serve is not enabled/);
});

test('a phone test that a power cut ended is cleaned up by the next run, and nothing else is', async (t) => {
  const { ts, run, bin, dir } = make(t);
  const note = join(dir, 'note');
  const clean = () => removeOldTest({ run, path: dir, platform: 'darwin', note });
  await clean();
  assert.deepEqual(ts.log, [], 'without a note Tailscale is not even asked');
  // The page is open, and the power goes: what is on the disk at that moment is all that the next run has.
  let cut;
  const s = scripted([['I wait', async (...a) => { cut = { note: readFileSync(note, 'utf8'), serve: structuredClone(ts.serve) }; return opens(ts, PHONE)(...a); }]]);
  assert.equal(await provePhone({ ui: s.ui, run, bin, canSkip: false, note, clean }), true);
  assert.ok(!existsSync(note));
  writeFileSync(note, cut.note);
  ts.serve = cut.serve;
  await clean();
  assert.equal(ts.serve.Web['box.tail0000.ts.net:8443'], undefined);
  assert.ok(!existsSync(note));
  // Something else has the port by now.
  const other = { Web: { 'box.tail0000.ts.net:8443': { Handlers: { '/': { Proxy: 'http://127.0.0.1:3000' } } } } };
  writeFileSync(note, cut.note);
  ts.serve = structuredClone(other);
  await clean();
  assert.deepEqual(ts.serve, other);
  assert.ok(!existsSync(note));
});

test('it asks again until all is there; a Mac can skip, a server cannot', async (t) => {
  const { ts, run, dir } = make(t, { state: 'NeedsLogin' });
  const base = { run, path: dir, linuxDirs: [dir] };
  const s = scripted([['Press Enter to check again', () => { ts.state = 'Running'; return ''; }], ['I wait', opens(ts, PHONE)]]);
  assert.equal(await setUpTailscale({ ...base, ui: s.ui, platform: 'linux' }), 'tailscale');
  assert.ok(!s.said.concat(s.asked).join().includes('skip'));
  ts.state = 'Stopped';
  const m = scripted([['type skip', 'skip']]);
  assert.equal(await setUpTailscale({ ...base, ui: m.ui, platform: 'darwin' }), 'localhost');
  assert.match(m.said.at(-1), /opens only in a browser on this Mac/);
  const l = scripted([['Press Enter', 'skip'], ['Press Enter', () => { throw new Stopped(); }]]);
  await assert.rejects(setUpTailscale({ ...base, ui: l.ui, platform: 'linux' }), /you stopped it/);
});

test('the terminal: a hidden password, backspace over a letter of two bytes, Ctrl-C, and a question that ends by itself', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = '';
  output.on('data', (c) => { shown += c; });
  const term = terminalInput({ input, output });
  const pw = term.secret('Password: ');
  input.write(Buffer.from('abש\x7fc\r'));
  assert.equal((await pw).toString(), 'abc');
  assert.equal(shown, 'Password: \n');
  const stopped = term.secret('Again: ');
  input.write('x\x03');
  await assert.rejects(stopped, /you stopped it/);
  const until = new AbortController();
  const open = term.line('', { until: until.signal });
  until.abort();
  assert.equal(await open, null);
  const signal = new AbortController();
  const ui = createUi({ input: terminalInput({ input, output, signal: signal.signal }), out: () => {} });
  const q = ui.yes('Go?');
  signal.abort();
  await assert.rejects(q, /you stopped it/);
});
