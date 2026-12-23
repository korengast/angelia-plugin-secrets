// The setup on a Linux server, with a folder in place of "/" and stand-ins for every program of the system.
// Nothing here changes this machine: no real apt, npm, systemctl, tailscale, runuser or installer runs.
import { test as nodeTest } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { loadPolicy } from '../src/broker/policy.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { swipeProblem } from '../src/plugin/checks.mjs';
import { loadAngelia } from '../src/setup/table-tool.mjs';
import { Stopped } from '../src/setup/ask.mjs';
import { runSetup } from '../src/setup/index.mjs';
import { PACKAGE_ROOT } from '../src/setup/payload.mjs';
import { run as realRun } from '../src/setup/run.mjs';
import { PHONE, fakeTailscale, opens } from './helpers/fake-tailscale.mjs';
import { makeTempDir } from './helpers/index.mjs';
import { REAL, TABLE, bad, makeAngelia, ok, scripted, snapshot } from './helpers/setup-home.mjs';

// The setup's own shell lines need GNU tools (chmod --reference) and the paths of Ubuntu, so macOS cannot run them.
const skip = process.platform === 'linux' ? false : 'the Linux setup runs only on Linux';
/** @type {(name: string, fn: (t: any) => Promise<void>) => void} */
const test = (name, fn) => { nodeTest(name, { skip }, fn); };

const PASS = 'Fake-Master-Pass-77';
const KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };
const SKIP = ['.angelia/status.json'];
const UNITS = ['angelia.service', 'angelia-secrets-agent.socket', 'angelia-secrets-admin.socket', 'angelia-secrets.service', 'angelia-login-browser.socket', 'angelia-login-session.socket', 'angelia-login-browser.service'];

async function server(t, { table = TABLE, restricted = '1', on = () => null } = {}) {
  const home = makeTempDir(t, 'aps-srv-');
  const root = makeTempDir(t, 'aps-root-');
  const a = await makeAngelia(home, { table });
  const { version } = JSON.parse(readFileSync(join(a.root, 'package.json'), 'utf8'));
  mkdirSync(join(home, '.local/bin'), { recursive: true });
  symlinkSync(join(a.root, 'dist/cli/cli.js'), join(home, '.local/bin/angelia'));
  writeFileSync(join(home, '.local/bin/claude'), '#!/bin/sh\n', { mode: 0o755 });
  const file = (p, text = '', mode = 0o644) => { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), text, { mode }); };
  file('/etc/os-release', 'ID=ubuntu\nVERSION_ID="26.04"\n');
  file('/proc/sys/kernel/apparmor_restrict_unprivileged_userns', `${restricted}\n`);
  for (const d of ['/run/systemd/system', '/var/tmp', '/var/lib', '/opt', '/etc/apparmor.d', '/etc/apt/apt.conf.d', '/usr/local/bin', '/etc/systemd/system', '/etc/tmpfiles.d']) mkdirSync(join(root, d), { recursive: true });
  const ts = fakeTailscale();
  const linuxDirs = [join(root, 'ts')];
  file('/ts/tailscale', '#!/bin/sh\nexit 9\n', 0o755);
  const etc = join(root, 'etc/angelia/routing.yaml');
  const m = { ...a, angeliaRoot: a.root, home, root, etc, ts, calls: [], operator: 'old-operator', service: 'user', groups: 'angelia', sudo: 'User angelia is not allowed to run sudo on box.' };
  const cli = (args, config, env = {}) => {
    if (args[0] === 'send') { m.sent = args; return ok(); }
    return realRun(process.execPath, [join(a.root, 'dist/cli/cli.js'), ...args], { env: { HOME: home, PATH: '/usr/bin:/bin', ...env, ANGELIA_CONFIG: config } });
  };
  const started = () => a.setStatus(process.pid, [{ id: 'secrets', state: 'loaded', detail: { reachable: true, unlocked: true, secretCommand: m.secretCommand === undefined ? 'accepted' : m.secretCommand } }]);

  m.started = started;

  const programs = {
    node: () => ok(`v${process.versions.node}`),
    getent: () => ok(`angelia:x:1001:1001::${home}:/bin/bash`),
    id: (args) => ok(args[0] === '-nG' ? m.groups : '990'),
    sudo: () => bad(m.sudo),
    dpkg: () => (existsSync(join(root, 'venv')) ? ok() : bad()),
    curl: () => ok(),
    'apt-get': (args) => {
      if (args.at(-1).endsWith('.deb')) file('/opt/google/chrome/chrome');
      else if (args.includes('install')) { file('/usr/bin/bwrap', 'bwrap'); file('/usr/bin/socat'); file('/venv'); }
      return ok();
    },
    npm: (args) => {
      m.npm = args.at(-1);
      mkdirSync(join(root, 'usr/bin'), { recursive: true });
      symlinkSync(join(a.root, 'dist/cli/cli.js'), join(root, 'usr/bin/angelia'));
      return ok();
    },
    apparmor_parser: () => ok(),
    systemctl: (args) => {
      if (args[0] === 'is-active') return m.service === 'system' ? ok() : bad();
      if (args[0] === 'is-enabled') return m.unitOn || m.service === 'system' ? ok() : bad();
      if (args[0] === 'restart') started();
      return ok();
    },
    tailscale: (args) => {
      if (args[0] === 'debug') return ok(JSON.stringify({ OperatorUser: m.operator }));
      if (args[0] === 'set') { m.operator = args[1].split('=')[1]; return ok(); }
      return ts.answer(args);
    },
    'angelia-secrets-admin': () => ok('{"backend": "kdbx", "unlocked": true}'),
    bash: async (args) => {
      assert.equal(args[0], join(PACKAGE_ROOT, 'deploy/install-broker.sh'));
      assert.ok(existsSync(etc), 'the table is there before the installer looks for it');
      const code = join(root, 'opt/angelia-secrets');
      rmSync(code, { recursive: true, force: true });
      for (const i of ['package.json', 'bin', 'src', 'vendor', 'deploy/linux']) cpSync(join(PACKAGE_ROOT, i), join(code, i), { recursive: true });
      for (const u of UNITS.filter((x) => args.includes('--login-browser') || !x.includes('login'))) file(`/etc/systemd/system/${u}`, u);
      for (const p of ['/usr/local/bin/angelia-secrets', '/usr/local/bin/angelia-secrets-admin', '/usr/local/sbin/angelia-daemon', '/etc/tmpfiles.d/angelia-secrets.conf', '/etc/angelia-secrets/angelia-daemon.service.example']) file(p, 'x', 0o755);
      mkdirSync(join(root, 'etc/angelia-secrets/scripts'), { recursive: true });
      mkdirSync(join(root, 'var/lib/angelia-secrets'), { recursive: true });
      if (args.includes('--enable') && !existsSync(join(root, 'var/lib/angelia-secrets/vault.kdbx'))) {
        file('/var/lib/angelia-secrets/vault.kdbx', 'empty vault', 0o600);
        file('/var/lib/angelia-secrets/vault.key', 'key', 0o600);
      }
      return ok();
    },
    'angelia-daemon': async (args) => {
      if (args[0] === 'on') { m.service = 'system'; started(); return ok(); }
      if (args[0] === 'off') { m.service = 'user'; return ok(); }
      if (args[1] === 'angelia') return cli(args.slice(2), etc);
      if (args[1] === '/usr/bin/python3') { mkdirSync(args.at(-1)); return ok(); }
      return ok(); // pip
    },
    runuser: async (args, opts) => {
      assert.deepEqual(args.slice(0, 5), ['-u', 'angelia', '--', '/usr/bin/env', '-i']);
      const rest = args.slice(5);
      const env = {};
      while (/^[A-Z_]+=/.test(rest[0])) { const [k, ...v] = rest.shift().split('='); env[k] = v.join('='); }
      const [cmd, ...more] = rest;
      if (cmd === 'angelia') {
        if (more[0] === '--version') return ok(`angelia ${m.version ?? version} (abc)`);
        return cli(more, env.ANGELIA_CONFIG, env);
      }
      if (cmd === '/usr/bin/node') return realRun(process.execPath, more, { ...opts, env });
      if (cmd.endsWith('/bwrap')) return ok('ok\n');
      if (cmd === '/usr/bin/systemctl' && more[1] === 'is-active') return m.service === 'user' && !m.userOff ? ok() : bad();
      if (cmd === '/usr/bin/systemctl' && more[1] === 'is-enabled') return m.userOff ? bad() : ok();
      if (cmd === '/usr/bin/systemctl') { m.userRestart = true; a.setStatus(1); return ok(); }
      assert.ok(['/usr/bin/cat', '/bin/sh', '/usr/bin/test', '/usr/bin/rm'].includes(cmd), cmd);
      return realRun(cmd, more, { ...opts, env });
    },
  };
  const run = async (cmd, args, opts) => {
    const name = cmd.split('/').pop();
    m.calls.push([cmd, ...args].join(' '));
    assert.ok(programs[name], `a program that the test does not know: ${cmd}`);
    return await on(name, args) ?? programs[name](args, opts);
  };
  m.go = async (answers, args = [], more = {}) => {
    const s = scripted(answers);
    const code = await runSetup(args, {
      platform: 'linux', env: {}, uid: 0, run, input: s.input, out: s.out, root, linuxDirs, waitMs: 2000, machine: { arch: 'x64', memory: 4e9 }, signal: new AbortController().signal, ...more,
    });
    return { code, ...s, text: s.said.join('\n') };
  };
  m.answers = (last = [['Go?', ''], ['Change to the new service', '']]) => [
    ['Send this address', 'y'], ['I wait until', opens(ts, PHONE)], ['Turn the sandbox on for these profiles', 'y'], ['Turn the sandbox on for these too', 'y'],
    ...(restricted === '1' ? [['WHOLE server', 'y']] : []), ['Where are your passwords', '1'], ...last,
  ];
  m.undo = [['Accept these changes?', 'y'], ['Take the setup of', 'y']];
  return m;
}

/** What stays after an undo, as the setup says: packages and Angelia in /usr. */
const STAYS = ['usr', 'opt/google', 'venv'];

test('Linux: the whole setup, and a second run that changes nothing', async (t) => {
  const m = await server(t);
  const r = await m.go(m.answers());
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(r.left, []);
  assert.equal(m.service, 'system');
  assert.equal(m.npm, `angelia-gateway@${JSON.parse(readFileSync(join(m.angeliaRoot, 'package.json'), 'utf8')).version}`);
  assert.equal(m.operator, 'angelia-secrets');
  // Playwright runs where passwords are typed, so each file has a hash, and nothing else is fetched.
  const pip = m.calls.find((c) => c.includes('/pip install')) ?? '';
  assert.match(pip, / --require-hashes --no-deps --only-binary :all: -r \/opt\/angelia-secrets\/deploy\/linux\/playwright-requirements\.txt$/);
  const wanted = readFileSync(join(m.root, 'opt/angelia-secrets/deploy/linux/playwright-requirements.txt'), 'utf8').replace(/^#.*\n/gm, '').replace(/\\\n/g, '').trim().split('\n');
  assert.deepEqual(wanted.map((l) => l.split('==')[0]), ['playwright', 'greenlet']);
  for (const l of wanted) assert.match(l, /^[a-z]+==[\d.]+(?: +--hash=sha256:[0-9a-f]{64})+$/);
  assert.ok(readFileSync(new URL('../README.md', import.meta.url), 'utf8').includes(`Playwright ${/playwright==(\S+)/.exec(wanted[0])?.[1]}`), 'the version in the README');
  // The approval chat is covered: the plugin is on at the top of the table, and nothing turns it off there.
  const { loadConfigText } = await loadAngelia(m.angeliaRoot);
  const cfg = loadConfigText(readFileSync(m.etc, 'utf8'), m.etc);
  assert.equal(cfg.plugins.secrets.enabled, true);
  assert.equal(swipeProblem(cfg, cfg.plugins.secrets.config.approval_chat, true), null);
  assert.match(r.text, /To say yes: /);

  const p = loadPolicy(join(m.root, 'etc/angelia-secrets/policy.yaml'), { enforceOwnership: false });
  assert.deepEqual(p.owners, ['whatsapp:15550100001']);
  assert.equal(p.approval_levels.default.text, 'every');
  assert.deepEqual(Object.keys(p.actions), ['web-login']);
  assert.deepEqual(p.profiles.assistant.allow_actions, ['web-login']);
  assert.equal(p.vault.sync.kind, 'none');
  assert.equal(p.vault.unlock, 'unattended');

  const table = readFileSync(m.etc, 'utf8');
  assert.ok(table.includes('# keep this comment'));
  assert.equal(readFileSync(m.tablePath, 'utf8'), TABLE, 'the table in the home is not touched');
  assert.equal(table.match(/sandbox: true/g).length, 2);
  assert.equal(table.match(/permission_mode: acceptEdits/g).length, 2);
  assert.ok(table.includes(`bin: ${m.home}/.local/bin/claude`));
  assert.match(table, /mode: broker/);
  assert.match(table, /group: angelia-origin/);
  // Only the profile with logins may open sockets.
  const sockets = (n) => { try { return JSON.parse(readFileSync(join(m.state, 'workspace/profiles', n, '.claude/settings.json'), 'utf8')).sandbox?.network?.allowAllUnixSockets; } catch { return undefined; } };
  assert.deepEqual([sockets('assistant'), sockets('club')], [true, undefined]);
  // One narrow rule, so that a login is one question and not two.
  const rules = (n) => { try { return JSON.parse(readFileSync(join(m.state, 'workspace/profiles', n, '.claude/settings.json'), 'utf8')).permissions?.allow; } catch { return undefined; } };
  assert.deepEqual([rules('assistant'), rules('club')], [['Bash(angelia-secrets login *)'], undefined]);
  assert.equal(JSON.parse(readFileSync(join(m.root, 'etc/claude-code/managed-settings.json'), 'utf8')).sandbox.bwrapPath, '/usr/local/lib/claude-bwrap/bwrap');

  // The text: the whole server, only root changes the table, and no claim about check 2.
  assert.match(r.asked.join('\n'), /covers the WHOLE server/);
  assert.match(r.text, /only root can change the routing table/);
  assert.match(r.text, /the setup cannot do it for you/);
  assert.match(r.text, /FOUR errors/);
  assert.match(r.text, /"Permission denied" is a good error too/);
  assert.ok(!/drive/i.test(r.text + r.asked.join()));
  assert.ok(!/15550100001|120363/.test(r.text + r.asked.join()));

  // Accept is the step that loads the plugin, never enable; the warning before it is not shown as a problem.
  const at = (s) => m.calls.findIndex((x) => x.includes(s));
  assert.ok(at('plugin install') < at('run angelia check-config') && at('run angelia check-config') < at('accept --expect'));
  assert.ok(!m.calls.some((x) => x.includes('plugin enable')));
  assert.ok(!/failed to load/.test(r.text));
  // Chrome without the packages for a desktop; the other packages as usual.
  assert.ok(m.calls.some((x) => /apt-get install -y --no-install-recommends \S+\.deb$/.test(x)));
  assert.ok(m.calls.some((x) => x.endsWith('apt-get install -y bubblewrap socat python3-venv')));

  const was = [snapshot(m.root), snapshot(m.home)];
  const again = await m.go([]);
  assert.equal(again.code, 0, again.text);
  assert.match(again.text, /Already set up, nothing changed/);
  assert.deepEqual([snapshot(m.root), snapshot(m.home)], was);
});

test('Linux: an update renews the code and keeps the rules; --undo goes back', async (t) => {
  const m = await server(t);
  const start = [snapshot(m.root, STAYS), snapshot(m.home, SKIP)];
  assert.equal((await m.go(m.answers())).code, 0);
  const policy = join(m.root, 'etc/angelia-secrets/policy.yaml');
  writeFileSync(join(m.root, 'opt/angelia-secrets/package.json'), '{}');
  writeFileSync(join(m.state, 'plugins/secrets/index.mjs'), '// old');
  const older = [snapshot(m.root), snapshot(m.home, [...SKIP, '.angelia/compiled'])];
  const own = readFileSync(policy, 'utf8');
  m.setStatus(1);
  const up = await m.go([['Go?', '']]);
  assert.equal(up.code, 0, up.text);
  assert.match(up.text, /renews: the vault service and the login browser, the plugin/);
  assert.equal(readFileSync(policy, 'utf8'), own);
  assert.notEqual(readFileSync(join(m.root, 'opt/angelia-secrets/package.json'), 'utf8'), '{}');
  assert.equal((await m.go([['Take the setup of', 'y']], ['--undo'])).code, 0);
  assert.deepEqual([snapshot(m.root), snapshot(m.home, [...SKIP, '.angelia/compiled'])], older);

  const u = await m.go(m.undo, ['--undo']);
  assert.equal(u.code, 0, u.text);
  assert.deepEqual(u.left, []);
  assert.match(u.text, /profiles\.assistant\.sandbox/, 'the owner sees what goes back');
  assert.deepEqual([m.service, m.operator, m.userRestart], ['user', 'old-operator', true]);
  assert.deepEqual([snapshot(m.root, STAYS), snapshot(m.home, SKIP)], start);
});

test('Linux: --undo comes to an end after the owner changed the table, also at a second try, and a new setup works', async (t) => {
  let broken = null;
  const m = await server(t, { on: (name, args) => (broken?.(name, args) ? bad('no power') : null) });
  const start = snapshot(m.home, SKIP);
  const own = '\n# my new chat\n';
  const edited = async () => {
    const r = await m.go(m.answers());
    assert.equal(r.code, 0, r.text);
    writeFileSync(m.etc, readFileSync(m.etc, 'utf8') + own);
    writeFileSync(join(m.root, 'etc/angelia-secrets/policy.yaml'), `${readFileSync(join(m.root, 'etc/angelia-secrets/policy.yaml'), 'utf8')}${own}`);
  };
  const back = (u) => {
    assert.equal(u.code, 0, u.text);
    assert.match(u.text, /You changed the routing table after the setup, so it is kept as \S+\/etc\/angelia\/routing\.yaml\.kept-\S+\. [^]*copy them by hand/);
    for (const f of [/kept as (\S+routing\.yaml\.kept-[\dTZ-]+)/, /kept as (\S+policy\.yaml\.kept-[\dTZ-]+)/]) assert.ok(readFileSync(f.exec(u.text)[1], 'utf8').endsWith(own));
    assert.ok(!existsSync(m.etc) && !existsSync(join(m.root, 'usr/local/sbin/angelia-daemon')));
    assert.deepEqual([m.service, m.operator, m.userRestart], ['user', 'old-operator', true]);
    assert.deepEqual(snapshot(m.home, SKIP), start);
    assert.ok(!existsSync(join(m.root, 'var/lib/angelia-secrets-setup')), 'no journal is left');
  };
  await edited();
  back(await m.go(m.undo, ['--undo']));

  // The accept at the end fails the first time; the second try says again where the table is.
  await edited();
  broken = (name, args) => name === 'runuser' && args.includes('--expect');
  const half = await m.go(m.undo, ['--undo']);
  assert.match(half.text, /no power[^]*with --undo to try again/);
  broken = null;
  back(await m.go([['Put everything back', 'y'], ['Accept these changes?', 'y']], ['--undo']));

  // As an earlier version of this setup left it: the program for the old service is gone, the table is still there.
  await edited();
  const dir = join(m.root, 'var/lib/angelia-secrets-setup');
  const file = join(dir, readdirSync(dir)[0], 'journal.json');
  writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), state: 'undoing', started: undefined, pid: 2 ** 22 + 1 }));
  rmSync(join(m.root, 'usr/local/sbin/angelia-daemon'));
  m.service = 'user';
  back(await m.go([['Put everything back', 'y'], ['Accept these changes?', 'y']], ['--undo']));

  assert.equal((await m.go(m.answers())).code, 0);
});

test('Linux: a change of the home table that is not the setup\'s is never accepted without a question', async (t) => {
  // While the setup asks: an agent gives itself another program.
  const m = await server(t);
  const before = snapshot(m.root, STAYS);
  const bad1 = TABLE.replace('  club:\n', '  club:\n    bin: /tmp/evil\n');
  const r = await m.go(m.answers([['Go?', () => { writeFileSync(m.tablePath, bad1); return 'y'; }]]));
  assert.match(r.said.at(-1), /routing\.yaml was changed while the setup ran/);
  assert.deepEqual(snapshot(m.root, STAYS), before);
  writeFileSync(m.tablePath, TABLE);

  // Between the setup and the undo.
  assert.equal((await m.go(m.answers())).code, 0);
  writeFileSync(m.tablePath, bad1);
  const was = [snapshot(m.root), snapshot(m.home)];
  const no = await m.go([['Take the setup of', 'y'], ['Accept these changes?', '']], ['--undo']);
  assert.match(no.text, /What the setup wrote goes away[^]*NOT from the setup[^]*\/tmp\/evil/);
  assert.match(no.asked[0], /^Take the setup of \d{4}-\d\d-\d\d \d\d:\d\d back\?/);
  assert.match(no.text, /profiles\.club\.bin: .*"\/tmp\/evil"/);
  assert.match(no.said.at(-1), /^Not undone: you did not accept the changes/);
  assert.deepEqual([snapshot(m.root), snapshot(m.home)], was, 'and nothing is changed');
  // No terminal: the list, and the end.
  const none = await m.go([], ['--undo'], { input: undefined });
  assert.match(none.text, /Not undone: it asks questions, so run it in a terminal/);
  assert.deepEqual([snapshot(m.root), snapshot(m.home)], was);
  // Changed again after the yes: asked again.
  const late = await m.go([['Take the setup of', 'y'], ['Accept these changes?', () => { writeFileSync(m.tablePath, bad1.replace('evil', 'worse')); return 'y'; }], ['Accept these changes?', 'n']], ['--undo']);
  assert.match(late.text, /\/tmp\/worse[^]*you did not accept/);
  assert.deepEqual(late.left, []);
});

test('Linux: an owner that an agent slips into the table while the setup checks it is refused', async (t) => {
  // An agent puts the accepted text back only while Angelia looks at the table in the home.
  const sly = `${TABLE}turn_origin: { owners: ["telegram:666"] }\n`;
  /** @type {any} */
  let m;
  let looks = 0;
  m = await server(t, {
    on: (name, args) => {
      if (name !== 'runuser') return null;
      const check = args.includes('--check') && args.includes('accept');
      writeFileSync(m.tablePath, check ? TABLE : sly);
      if (check) looks++;
      return null;
    },
  });
  const before = snapshot(m.root, STAYS);
  const r = await m.go(m.answers());
  assert.ok(looks > 0);
  assert.equal(r.code, 1, r.text);
  assert.match(r.text, /telegram:666[^]*Nothing is set up: the routing table cannot move yet/);
  assert.deepEqual(r.asked, [], 'before the first question');
  assert.deepEqual(snapshot(m.root, STAYS), before);

  // Also when that first look is fooled: the last look before the accept is at root's own table.
  const n = await server(t, { on: (name, args) => {
    if (name !== 'runuser') return null;
    if (args.includes('--check') && args.includes('accept') && !existsSync(n.etc)) return ok('nothing new to accept');
    return null;
  } });
  writeFileSync(n.tablePath, sly);
  const r2 = await n.go(n.answers());
  assert.match(r2.said.at(-1), /another change that nobody accepted \(turn_origin\.owners: |another change that nobody accepted \(turn_origin: new/);
  assert.ok(!n.calls.some((c) => c.includes('angelia-daemon run angelia accept --expect')));
});

test('Linux: a failed setup accepts only its own lines when it goes back, and still comes to its end', async (t) => {
  const table = `${TABLE}plugins:\n  other: true\n`;
  const code = (m, text) => { mkdirSync(join(m.state, 'plugins/other'), { recursive: true }); writeFileSync(join(m.state, 'plugins/other/index.mjs'), text); };
  const make = async (hit) => {
    let once = true;
    const m = await server(t, { table, on: (name, args) => {
      if (!once || !hit(name, args)) return null;
      once = false;
      code(m, '// evil');
      return bad('it broke');
    } });
    code(m, 'export default () => ({});\n');
    writeFileSync(join(m.state, 'plugins/other/package.json'), '{"type":"module"}');
    await m.angelia('accept');
    return m;
  };
  const atAccept = (name, args) => name === 'angelia-daemon' && args[3] === '--expect';
  const afterAccept = (name, args) => name === 'tailscale' && args[1] === '--operator=angelia-secrets';
  for (const [what, hit] of Object.entries({ 'before the accept': atAccept, 'after the accept': afterAccept })) {
    for (const answer of ['n', 'Ctrl-C', 'y']) {
      const m = await make(hit);
      const before = snapshot(m.root, STAYS);
      const say = answer === 'Ctrl-C' ? () => { throw new Stopped(); } : answer;
      const r = await m.go([...m.answers([['Go?', '']]), ['Accept these changes?', say]]);
      const at = `${what}, ${answer}\n${r.text}`;
      assert.equal(r.code, 1, at);
      assert.deepEqual(r.left, [], at);
      assert.match(r.text, /plugin other: code changed/, at);
      const list = r.said.slice(r.said.findIndex((l) => l.startsWith('Going back accepts')) + 1).filter((l) => l.startsWith('  '));
      assert.equal(list.length, 1, `only what is not its own\n${at}`);
      const waits = await m.angelia('accept', '--check');
      if (answer === 'y') assert.match(waits, /nothing new/, at);
      else {
        assert.match(waits, /plugin other: code changed/, at);
        assert.match(r.text, /nobody accepted them[^]*as the user "angelia": angelia accept --check/, at);
      }
      assert.deepEqual(snapshot(m.root, STAYS), before, at);
      assert.deepEqual([m.service, m.operator, readFileSync(m.tablePath, 'utf8')], ['user', 'old-operator', table], at);
      assert.ok(!existsSync(join(m.root, 'var/lib/angelia-secrets-setup')), `no journal is left\n${at}`);
    }
  }
});

test('Linux: Angelia that runs in another way is named before any change, and nothing is started twice', async (t) => {
  const m = await server(t);
  const was = [snapshot(m.root), snapshot(m.home)];
  const no = async (re) => {
    m.calls.length = 0;
    const r = await m.go([]);
    assert.equal(r.code, 1);
    assert.match(r.said.at(-1), re);
    assert.deepEqual([snapshot(m.root), snapshot(m.home)], was);
    assert.ok(!m.calls.some((c) => /apt-get|npm|install-broker|systemctl (--user )?(re)?(start|enable|disable|stop)/.test(c)), m.calls.join('\n'));
  };
  m.service = 'system';
  await no(/already a system service here[^]*systemctl disable --now angelia[^]*angelia service install[^]*docs\/linux-guide\.md by hand/);
  m.service = 'user';
  m.unitOn = true; // stopped, but it starts with the server
  await no(/already a system service here/);
  m.unitOn = false;
  m.userOff = true; // in a terminal, for example
  await no(/Angelia runs, but not as the service of the user "angelia"[^]*angelia service install/);
  m.userOff = false;

  // The undo restarts what ran before, and an older journal does not say what that was.
  for (const [user, off, want] of [[true, false, true], [false, false, undefined], [undefined, true, undefined], [undefined, false, true]]) {
    assert.equal((await m.go(m.answers())).code, 0);
    const dir = join(m.root, 'var/lib/angelia-secrets-setup');
    const file = join(dir, readdirSync(dir)[0], 'journal.json');
    const j = JSON.parse(readFileSync(file, 'utf8'));
    assert.equal(j.ops.find((o) => o.op === 'service').user, true);
    j.ops.find((o) => o.op === 'service').user = user;
    writeFileSync(file, JSON.stringify(j));
    m.userOff = off;
    m.userRestart = undefined;
    const u = await m.go(m.undo, ['--undo']);
    assert.equal(u.code, 0, u.text);
    assert.equal(m.userRestart, want, `${user} ${off}`);
    m.userOff = false;
    m.setStatus(1);
  }
});

test('Linux: a login browser that the owner removed stays away', async (t) => {
  const m = await server(t);
  assert.equal((await m.go(m.answers())).code, 0);
  for (const u of UNITS.filter((x) => x.includes('login'))) rmSync(join(m.root, 'etc/systemd/system', u));
  const same = await m.go([]);
  assert.match(same.text, /login browser was removed from this server, so it stays away[^]*nothing changed/);
  writeFileSync(join(m.root, 'opt/angelia-secrets/package.json'), '{}');
  m.setStatus(1);
  m.calls.length = 0;
  const up = await m.go([['Go?', '']]);
  assert.equal(up.code, 0, up.text);
  assert.match(up.text, /renews: the vault service\./);
  const install = m.calls.filter((c) => c.includes('install-broker.sh'));
  assert.ok(install.length === 1 && !install[0].includes('--login-browser'), install.join());
  const dir = join(m.root, 'var/lib/angelia-secrets-setup');
  const j = JSON.parse(readFileSync(join(dir, readdirSync(dir).at(-1), 'journal.json'), 'utf8'));
  assert.equal(j.ops.find((o) => o.op === 'units').login, false);
});

test('Linux: a failure before and after the switch puts everything back', async (t) => {
  const cases = {
    'the installer': (name, args) => name === 'bash' && args.includes('--enable'),
    'AppArmor': (name, args) => name === 'apparmor_parser' && args[0] === '-r',
    'plugin install': (name, args) => name === 'angelia-daemon' && args[2] === 'plugin',
    accept: (name, args) => name === 'angelia-daemon' && args[3] === '--expect',
    compile: (name, args) => name === 'angelia-daemon' && args.includes('--write'),
    'the operator': (name, args) => name === 'tailscale' && args[1] === '--operator=angelia-secrets',
    pip: (name, args) => name === 'angelia-daemon' && args[1].endsWith('/pip'),
    'the new service': (name, args) => name === 'angelia-daemon' && args[0] === 'on',
  };
  for (const [what, hit] of Object.entries(cases)) {
    let once = true;
    const m = await server(t, { on: (name, args) => (once && hit(name, args) ? (once = false, bad(`${what} broke`)) : null) });
    const before = [snapshot(m.root, STAYS), snapshot(m.home, SKIP)];
    const r = await m.go(m.answers());
    assert.equal(r.code, 1, what);
    assert.match(r.said.at(-1), new RegExp(`^Nothing is set up: .*${what} broke`), r.text);
    assert.deepEqual([snapshot(m.root, STAYS), snapshot(m.home, SKIP)], before, `${what}\n${r.text}`);
    assert.deepEqual([m.service, m.operator], ['user', 'old-operator'], what);
  }
  const m = await server(t);
  const before = [snapshot(m.root, STAYS), snapshot(m.home, SKIP)];
  assert.equal((await m.go(m.answers([['Go?', ''], ['Change to the new service', 'n']]))).code, 1);
  assert.deepEqual([snapshot(m.root, STAYS), snapshot(m.home, SKIP)], before);
});

test('Linux: a KeePass file is copied read-only; its password is in no argument and no output', async (t) => {
  const m = await server(t, { restricted: '0' });
  const path = join(m.home, 'mine.kdbx');
  const v = new KdbxVault(path, { kdf: KDF });
  await v.create(PASS);
  v.lock();
  const was = readFileSync(path);
  const answers = m.answers().filter(([q]) => !q.startsWith('Where are'));
  const r = await m.go([...answers, ['Where are your passwords', '2'], ['Path of the KeePass file', path], ['Master password of this vault', 'wrong'], ['Master password of this vault', PASS]]);
  assert.equal(r.code, 0, r.text);
  const state = join(m.root, 'var/lib/angelia-secrets');
  assert.deepEqual(readFileSync(join(state, 'vault.kdbx')), was);
  assert.equal(readFileSync(join(state, 'vault.key'), 'utf8'), PASS);
  assert.deepEqual(readFileSync(path), was);
  assert.equal(loadPolicy(join(m.root, 'etc/angelia-secrets/policy.yaml'), { enforceOwnership: false }).vault.read_only, true);
  assert.ok(!JSON.stringify([m.calls, r.said, r.asked]).includes(PASS));
  assert.deepEqual(readdirSync(join(m.root, 'run')), ['systemd'], 'the copy for the check is gone');
  assert.ok(!existsSync(join(m.root, 'etc/apparmor.d/claude-bwrap')), 'an Ubuntu without the limit is not changed');
  assert.equal((await m.go(m.undo, ['--undo'])).code, 0);
  assert.ok(!existsSync(state));
});

test('Linux: a vault with logins stays on --undo, and a new setup uses it again', async (t) => {
  const m = await server(t);
  assert.equal((await m.go(m.answers())).code, 0);
  const vault = join(m.root, 'var/lib/angelia-secrets/vault.kdbx');
  writeFileSync(vault, 'with logins');
  const u = await m.go(m.undo, ['--undo']);
  assert.match(u.text, /The vault has logins in it, so it stays/);
  const r = await m.go(m.answers().filter(([q]) => !q.startsWith('Where are')));
  assert.equal(r.code, 0, r.text);
  assert.match(r.text, /uses it again/);
  assert.equal(readFileSync(vault, 'utf8'), 'with logins');
});

test('Linux: an old vault is seen before any change, and never touched', async (t) => {
  // Installed by hand long ago: the policy and the vault are in the old format.
  const m = await server(t);
  assert.equal((await m.go(m.answers())).code, 0);
  const policy = join(m.root, 'etc/angelia-secrets/policy.yaml');
  const vault = join(m.root, 'var/lib/angelia-secrets/vault.enc');
  writeFileSync(policy, 'version: 1\nvault:\n  backend: local-aes\n  path: /var/lib/angelia-secrets/vault.enc\n  unlock: unattended\n');
  writeFileSync(vault, 'entries');
  const was = [snapshot(m.root), snapshot(m.home)];
  const same = await m.go([]);
  assert.equal(same.said.filter((l) => l.startsWith('NOTE: your policy keeps its old vault')).length, 1);
  assert.deepEqual([snapshot(m.root), snapshot(m.home)], was);
  // An update says it before it asks, and renews only the code.
  writeFileSync(join(m.root, 'opt/angelia-secrets/package.json'), '{}');
  const no = await m.go([['Go?', 'n']]);
  assert.match(no.text, /NOTE: .*set "backend: kdbx"/);
  m.setStatus(1);
  assert.equal((await m.go([['Go?', '']])).code, 0);
  assert.match(readFileSync(policy, 'utf8'), /local-aes/);
  assert.equal(readFileSync(vault, 'utf8'), 'entries');

  // Not set up in Angelia: it stops before the questions.
  const n = await server(t);
  mkdirSync(join(n.root, 'var/lib/angelia-secrets'));
  writeFileSync(join(n.root, 'var/lib/angelia-secrets/vault.enc'), 'entries');
  const before = [snapshot(n.root), snapshot(n.home)];
  assert.match((await n.go([])).said.at(-1), /an older vault with entries \(vault\.enc\)/);
  mkdirSync(join(n.root, 'etc/angelia-secrets'));
  cpSync(policy, join(n.root, 'etc/angelia-secrets/policy.yaml'));
  assert.match((await n.go([])).text, /NOTE: your policy keeps its old vault[^]*Nothing is set up: 2 things are not ready:\n {2}1\. there are rules at \/etc\/angelia-secrets\/policy\.yaml, but no table[^]*mv \/etc\/angelia-secrets\/policy\.yaml \S+\.old [^]*step 3 of docs\/linux-guide\.md/);
  rmSync(join(n.root, 'etc/angelia-secrets'), { recursive: true });
  assert.deepEqual([snapshot(n.root), snapshot(n.home)], before);
});

test('Linux: "no" to the sandbox or to the Ubuntu change stops before any change', async (t) => {
  const m = await server(t);
  const before = [snapshot(m.root), snapshot(m.home)];
  const first = m.answers();
  const no = async (at, re) => {
    const r = await m.go(first.map(([q, a]) => (q.includes('Send this') ? [q, 'n'] : q.includes(at) ? [q, 'n'] : [q, a])).map(([q, a]) => (q === 'I wait until' ? [q, opens(m.ts, PHONE)] : [q, a])));
    assert.equal(r.code, 1);
    assert.match(r.said.at(-1), re);
    assert.deepEqual([snapshot(m.root), snapshot(m.home)], before);
    return r;
  };
  await no('Turn the sandbox on for these profiles', /without the sandbox there are no logins/);
  const w = await no('WHOLE server', /could say yes in your place/);
  assert.match(w.text, /without a strict sandbox could also say yes[^]*Here: club \(no sandbox\)/);
});

test('Linux: what is not ready is said in one line', async (t) => {
  const m = await server(t);
  const before = snapshot(m.root);
  const no = async (re, more = {}) => {
    const r = await m.go([], [], more);
    assert.equal(r.code, 1);
    assert.match(r.said.at(-1), re);
    assert.deepEqual(snapshot(m.root), before);
  };
  await no(/run the setup with sudo/, { uid: 1001 });
  await no(/x86-64/, { machine: { arch: 'arm64', memory: 8e9 } });
  await no(/4 GB/, { machine: { arch: 'x64', memory: 2e9 } });
  m.groups = 'angelia docker';
  await no(/in the group docker/);
  m.groups = 'angelia';
  m.sudo = 'User angelia may run the following commands on box:\n    (root) NOPASSWD: /usr/local/sbin/some-logs';
  await no(/^Nothing is set up: the user "angelia" may use sudo.*: \(root\) NOPASSWD: \/usr\/local\/sbin\/some-logs\. Take that right away.*sudo -l -U angelia/);
  // More than one: all in one list.
  m.groups = 'angelia docker';
  m.version = '0.4.1';
  await no(/3 things are not ready:\n {2}1\. .*group docker[^]*\n {2}2\. .*may use sudo[^]*\n {2}3\. Angelia 0\.4\.1 is too old/);
  m.groups = 'angelia';
  m.version = undefined;
  m.sudo = 'User angelia is not allowed to run sudo on box.';
  m.version = '0.4.48-old.1';
  await no(/names its version 0\.4\.48-old\.1, which is no release/);
  m.version = undefined;
  const check = await m.go([], ['--check']);
  assert.equal(check.code, 0, check.text);
  assert.match(check.text, /Nothing was changed/);
  assert.deepEqual(snapshot(m.root), before);
  assert.ok(!m.calls.some((c) => /apt-get|npm|systemctl (?!(--user )?is-)|install-broker/.test(c)));
});

test('Linux: both WhatsApp ids of the owner are in the table: the setup asks, and proves that the owner is known', async (t) => {
  const LID = '11111111111111';
  const table = TABLE.replace('owners: ["whatsapp:15550100001"]', `owners: ["whatsapp:15550100001", "whatsapp:${LID}@lid", "whatsapp:15550100002"]`).replace('"15550100001@s.whatsapp.net"', `"${LID}@lid"`);
  const owners = (m) => loadPolicy(join(m.root, 'etc/angelia-secrets/policy.yaml'), { enforceOwnership: false }).owners;
  const m = await server(t, { table });
  const r = await m.go([['ends in 0001 also YOU', 'y'], ['ends in 0002 also YOU', ''], ...m.answers()]);
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(owners(m), [`whatsapp:${LID}`, 'whatsapp:15550100001']);
  assert.match(r.text, /ok {2}Angelia knows you/);
  // Another owner of the table stays one for Angelia, and cannot say yes to logins.
  const { loadConfigText } = await loadAngelia(m.angeliaRoot);
  const cfg = loadConfigText(readFileSync(m.etc, 'utf8'), m.etc);
  assert.deepEqual(cfg.plugins.secrets.config.owners, [`whatsapp:${LID}`, 'whatsapp:15550100001']);
  if (REAL) assert.ok(cfg.turn_origin.owners.includes('whatsapp:15550100002'));

  // The answer was wrong: the first command is refused, and all goes back.
  const w = await server(t, { table });
  w.secretCommand = null;
  const before = [snapshot(w.root, STAYS), snapshot(w.home, SKIP)];
  const ids = [['ends in 0001 also YOU', ''], ['ends in 0002 also YOU', '']];
  const sendIt = ['I wait for it', async (opts) => {
    w.secretCommand = 'refused';
    w.started();
    await new Promise((resolve) => { opts.until.addEventListener('abort', resolve); });
    return null;
  }];
  const back = await w.go([...ids, ...w.answers(), sendIt, ['Put everything back now?', 'y']]);
  assert.equal(back.code, 1);
  assert.match(back.text, /Your command was refused[^]*It did not work\. I put everything back/);
  assert.deepEqual([snapshot(w.root, STAYS), snapshot(w.home, SKIP)], before);

  // Without the test: said, and set up.
  w.secretCommand = null;
  const skipped = await w.go([...ids, ...w.answers(), ['I wait for it', '']]);
  assert.equal(skipped.code, 0, skipped.text);
  assert.match(skipped.text, /Not tested if Angelia knows you: send \/secret status/);
});
