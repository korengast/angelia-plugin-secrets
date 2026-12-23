import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readChromeTabUrl, runSecretsCli } from '../src/cli/secrets-cli.mjs';

// Seen live: Chrome's AppleScript returns the tab id as text, so the CLI's numeric
// comparison never matched and every match and login said "no such tab".
/** Chrome as measured: the script finds the tab only when it compares both sides as text. */
const chrome = (tabs) => async (cmd, args, script) => {
  assert.equal(cmd, '/usr/bin/osascript');
  const asText = /set tid to \(item 1 of argv\) as text/.test(script) && /if \(\(id of t\) as text\) is tid then/.test(script);
  return { code: 0, out: `${(asText && tabs[args[1]]) || ''}\n`, err: '' };
};

test('the tab id is compared as text, so an open tab is found', async () => {
  const run = chrome({ 451741707: 'https://example.com/login' });
  assert.equal(await readChromeTabUrl('451741707', run), 'https://example.com/login');
  assert.equal(await readChromeTabUrl('7', run), '');
});

const refused = async () => ({ code: 1, out: '', err: `execution error: Not authorized to send Apple events to Google Chrome. (-1743)${' x'.repeat(400)}\n` });
const run1 = async (argv, readTabUrl) => {
  const said = [];
  const code = await runSecretsCli(argv, { readTabUrl, call: async () => assert.fail('the daemon must not be asked'), out: (s) => said.push(s), err: (s) => said.push(s) });
  return { code, said };
};

for (const argv of [['match', '42'], ['login', 'Example', '42'], ['totp', 'Example', '42']]) {
  test(`${argv[0]} says why, once, when Chrome cannot be asked, and asks the daemon nothing`, async () => {
    const { code, said } = await run1(argv, (tab) => readChromeTabUrl(tab, refused));
    assert.equal(code, 1);
    assert.equal(said.length, 1);
    assert.match(said[0], /Chrome did not answer .*Not authorized/);
    assert.doesNotMatch(said[0], /no such tab/);
    assert.ok(said[0].length < 260);
  });

  test(`${argv[0]}: a bad --host is named as such, and Chrome is not asked`, async () => {
    for (const bad of ['a b', '', 'ex.com/x', 'u@ex.com', 'ex.com:8443', '%41.com', '--action']) {
      const { code, said } = await run1([...argv, '--host', bad], async () => assert.fail('no tab read'));
      assert.equal(code, 1, bad);
      assert.deepEqual(said, ['error: --host is not a valid host name'], bad);
    }
  });
}

test('a tab id with a leading zero is a usage error', async () => {
  const { code } = await run1(['match', '042'], async () => assert.fail('no tab read'));
  assert.equal(code, 2);
});

test('a tab that is not there still says so', async () => {
  const said = [];
  const code = await runSecretsCli(['match', '42'], { readTabUrl: async () => '', call: async () => assert.fail('no call'), out: () => {}, err: (s) => said.push(s) });
  assert.equal(code, 1);
  assert.match(said.join(), /no https page on the standard port \(or no such tab\)/);
});
