// On a Mac, `angelia-secrets login <entry> <address>` opens the page itself and then is a login on that tab.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runSecretsCli } from '../src/cli/secrets-cli.mjs';
import { OPEN_TAB_SCRIPT, openChromeTab } from '../src/shared/chrome-tab.mjs';

const lines = () => {
  const out = [];
  return Object.assign((s) => out.push(s), { out });
};

async function login(args, { url = 'https://www.example.com/login?state=1', reply = { ok: true, json: { ok: true, stdout: '{"ok":true,"step":"both"}' } } } = {}) {
  const calls = [];
  const opened = [];
  const out = lines();
  const err = lines();
  const code = await runSecretsCli(args, {
    platform: 'darwin', out, err,
    openTab: async (a) => { opened.push(a); return { tab: '77', url }; },
    readTabUrl: async () => { throw new Error('the page is known already'); },
    call: async (path, data) => { calls.push([path, data]); return reply; },
  });
  return { code, calls, opened, out: out.out.join('\n'), err: err.out.join('\n') };
}

test('login with an address opens it and asks for the tab, like a login by hand', async () => {
  const r = await login(['login', 'Example', 'www.example.com/login']);
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.opened, ['https://www.example.com/login']);
  // The same request as with a tab id: the broker reads the page of the tab by itself.
  assert.equal(r.calls[0][1].action, 'chrome-login');
  assert.deepEqual(r.calls[0][1].args, ['Example', '77', 'example.com']);
  assert.match(r.err, /opened in Chrome, tab 77/);
  assert.equal(r.out, 'ok (step: both)');
});

test('the host is the one where the page ended, and it is said', async () => {
  const r = await login(['login', 'auto', 'https://example.com/'], { url: 'https://login.example.org/x' });
  assert.deepEqual(r.calls[0][1].args, ['auto', '77', 'login.example.org']);
  assert.match(r.err, /the site moved on to login\.example\.org/);
});

test('no page is opened for an address that no login can use', async () => {
  for (const a of ['https://example.com:8443/login', 'http://example.com/', 'javascript:alert(1)', 'file:///etc/passwd']) {
    const r = await login(['login', 'Example', a]);
    assert.notEqual(r.code, 0);
    assert.deepEqual([r.opened, r.calls], [[], []], a);
  }
  const totp = await login(['totp', 'Example', 'https://example.com/']);
  assert.match(totp.err, /give its number/);
  assert.deepEqual(totp.opened, []);
  const extra = await login(['login', 'Example', 'https://example.com/', 'e1', 'e2']);
  assert.equal(extra.code, 2);
  assert.deepEqual(extra.opened, []);
  const gone = await login(['login', 'Example', 'https://example.com/'], { url: '' });
  assert.match(gone.err, /the page did not open/);
  assert.deepEqual(gone.calls, []);
});

test('match with an address opens nothing', async () => {
  const r = await login(['match', 'https://example.com/login'], { reply: { ok: true, json: { entries: [{ title: 'Example' }], total: 1 } } });
  assert.equal(r.code, 0);
  assert.deepEqual(r.opened, []);
  assert.deepEqual(r.calls[0], ['/plugins/secrets/match', { host: 'example.com' }]);
});

test('openChromeTab waits until the page stands still', async () => {
  const states = ['loading\nhttps://example.com/', 'loading\nhttps://example.com/login', 'ready\nhttps://example.com/login?x=1', 'ready\nhttps://example.com/login?x=1'];
  const runs = [];
  const run = async (cmd, args, input) => {
    runs.push([cmd, args]);
    return { code: 0, out: input === OPEN_TAB_SCRIPT ? '42\n' : `${states.shift()}\n`, err: '' };
  };
  let t = 0;
  const opts = { sleep: async (ms) => { t += ms; }, now: () => t };
  assert.deepEqual(await openChromeTab('https://example.com/', run, opts), { tab: '42', url: 'https://example.com/login?x=1' });
  assert.deepEqual(runs[0], ['/usr/bin/osascript', ['-', 'https://example.com/']]);
  assert.equal(states.length, 0);
  // Never "ready": the address counts after it stood still; a page that keeps moving ends at the limit.
  const always = (f) => async (_c, _a, input) => ({ code: 0, out: input === OPEN_TAB_SCRIPT ? '42' : f(), err: '' });
  assert.equal((await openChromeTab('https://a.example/', always(() => 'loading\nhttps://a.example/x'), opts)).url, 'https://a.example/x');
  let n = 0;
  assert.match((await openChromeTab('https://a.example/', always(() => `ready\nhttps://a.example/${n++}`), opts)).url, /a\.example/);
  assert.equal((await openChromeTab('https://a.example/', always(() => ''), opts)).url, '');
  await assert.rejects(openChromeTab('https://a.example/', async () => ({ code: 1, out: '', err: 'Not authorized to send Apple events' }), opts), /Not authorized/);
});
