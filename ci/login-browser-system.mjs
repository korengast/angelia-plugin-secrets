// The login browser on a real system: installer, unit, users, Google Chrome and the sample site.
// Argument: "network" (network rules, the check, a broker update), "session" (the agent's side: Python Playwright,
// attacks from its account), "broker" (the whole way: command, broker, approval, login, Python Playwright)
// or "system" (all the rest); CI runs them side by side.
// It changes the machine (users, /etc/hosts, Chrome policy, core_pattern): only for a throwaway CI machine, as root.
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { unixSocketJsonRequest } from '../src/shared/http-transport.mjs';
import { HOST, OTHER, codesFrom, makeCerts, sha, startLoginSite } from '../test/helpers/login-site.mjs';
import { editVault } from '../test/helpers/edit-vault.mjs';
import { ask as askSession, connect, masked } from '../test/helpers/session-client.mjs';

const SOCKET = '/run/angelia-secrets/login-browser.sock';
const SESSIONS = '/run/angelia-secrets/login-session.sock';
const PYTHON = '/opt/pw/bin/python'; // with Playwright, see ci.yml
const WORK = '/run/angelia-login-browser';
const UNIT = 'angelia-login-browser.service';
const CHROME = '/opt/google/chrome';
const RELAY = `
import os, socket, sys, threading
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(('GET /session/%s HTTP/1.1\\r\\nhost: x\\r\\nconnection: Upgrade\\r\\nupgrade: websocket\\r\\nsec-websocket-version: 13\\r\\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\\r\\n\\r\\n' % sys.argv[2]).encode())
def up():
    while True:
        d = os.read(0, 65536)
        if not d: os._exit(0)
        s.sendall(d)
threading.Thread(target=up, daemon=True).start()
while True:
    d = s.recv(65536)
    if not d: break
    os.write(1, d)
`;

if (process.argv[2] === 'ask') {
  // The client part, started under another user. The request comes on stdin.
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const r = await unixSocketJsonRequest({ socketPath: SOCKET, method: 'POST', path: '/login', body: input, timeoutMs: 150_000 }).catch((e) => ({ status: 0, json: { error: e.code } }));
  process.stdout.write(JSON.stringify(r));
  process.exit(0);
}
// More client parts: each prints one JSON value.
const print = (v) => new Promise(() => { process.stdout.write(JSON.stringify(v), () => process.exit(0)); });
if (process.argv[2] === 'close') await print(await askSession(SESSIONS, 'POST', `/session/${process.argv[3]}/close`));
if (process.argv[2] === 'connect') await print(await connect(SESSIONS, `/session/${process.argv[3]}`).then(() => 'connected', (e) => e.reason ?? e.code));
if (process.argv[2] === 'spy') await spy(Number(process.argv[3]));

/** The agent, while a login runs: everything that it can read of the login user, until its stdin ends. */
async function spy(login) {
  const got = new Set();
  const seen = new Set();
  const shown = new Set();
  let on = true;
  process.stdin.on('end', () => { on = false; }).resume();
  const attempt = (what, f) => { try { f(); got.add(what); } catch { /* refused */ } };
  const PTRACE = 'import ctypes,sys; l=ctypes.CDLL(None,use_errno=True); sys.exit(0 if l.ptrace(16,int(sys.argv[1]),0,0)==0 else 1)';
  while (on) {
    for (const p of readdirSync('/proc').filter((x) => /^\d+$/.test(x))) {
      try { if (statSync(`/proc/${p}`).uid !== login) continue; } catch { continue; }
      for (const f of ['mem', 'environ', 'maps', 'auxv', 'pagemap']) attempt(f, () => { if (!readFileSync(`/proc/${p}/${f}`).length) throw new Error('empty'); });
      for (const d of ['fd', 'map_files', 'cwd', 'root']) attempt(d, () => readdirSync(`/proc/${p}/${d}`));
      try { shown.add(readFileSync(`/proc/${p}/cmdline`, 'latin1')); } catch { /* gone */ }
      if (!seen.has(p) && seen.size < 12) attempt('ptrace', () => execFileSync('/usr/bin/python3', ['-c', PTRACE, p], { stdio: 'ignore' }));
      seen.add(p);
    }
    for (const d of [WORK, '/etc/angelia-secrets', '/var/lib/angelia-secrets']) attempt(d, () => readdirSync(d));
    if (await unixSocketJsonRequest({ socketPath: SOCKET, method: 'POST', path: '/check', body: {}, timeoutMs: 2000 }).then(() => true, () => false)) got.add('login socket');
    if ((await askSession(SESSIONS, 'GET', `/session/${'0'.repeat(32)}`).catch(() => [0]))[0] !== 404) got.add('session');
    await sleep(50);
  }
  await print({ got: [...got], processes: seen.size, shown: [...shown].join('\n') });
}
assert.ok(process.env.GITHUB_ACTIONS && process.getuid() === 0, 'only on a CI machine, as root');

const PART = process.argv[2];
assert.ok(['network', 'session', 'broker', 'system'].includes(PART));
const sh = (cmd, ...args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
const say = (s) => console.log(`ok - ${s}`);
const uid = (u) => Number(sh('id', '-u', u));
const install = (...a) => spawnSync('bash', ['deploy/install-broker.sh', ...a], { encoding: 'utf8' });
// A check that others do not depend on: after a failure the run goes on, and the end says what failed.
const failed = [];
const check = async (name, f) => {
  try { await f(); } catch (err) {
    failed.push(name);
    console.log(`NOT ok - ${name}\n${err?.stack ?? err}`);
  }
};
const until = async (f, what, ms = 15_000) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) { const v = f(); if (v) return v; }
  throw new Error(`timeout: ${what}`);
};

// --- a server with the agent's user, the sample site and its CA ---
sh('useradd', '-m', 'angelia');
const certs = makeCerts(mkdtempSync('/root/certs-'));
// The same site on several addresses of this machine; /etc/hosts chooses the way to it.
const site = { got: [] };
const listenAt = async (address) => { const s = await startLoginSite({ ...certs, port: 443, address }); s.got.push = (g) => site.got.push(g); };
const addAddress = async (a) => { sh('ip', 'addr', 'add', `${a}/32`, 'dev', 'lo'); await listenAt(a); };
const HOSTS = readFileSync('/etc/hosts', 'utf8');
const siteAt = (address) => writeFileSync('/etc/hosts', `${HOSTS}\n${address} ${HOST}\n127.0.0.1 ${OTHER}\n`);
await listenAt('127.0.0.1');
await addAddress('203.0.113.7'); // "public" (a documentation range), there before the install
mkdirSync('/etc/opt/chrome/policies/managed', { recursive: true, mode: 0o755 });
writeFileSync('/etc/opt/chrome/policies/managed/test-ca.json', JSON.stringify({ CACertificates: [certs.caDer] }), { mode: 0o644 });
sh('chown', '-R', 'root:root', '/etc/opt'); sh('chmod', '-R', 'go-w', '/etc/opt');
for (const d of ['/opt', '/usr/local', '/usr/local/bin', '/usr/local/sbin', '/usr/share']) { sh('chown', 'root:root', d); sh('chmod', 'go-w', d); }

// --- the installer ---
sh('chown', '-R', 'root:root', '/opt/google'); sh('chmod', '-R', 'go-w', '/opt/google'); chmodSync(`${CHROME}/chrome-sandbox`, 0o4755);
chmodSync(CHROME, 0o777);
const refused = install('--login-browser', '--enable');
assert.notEqual(refused.status, 0);
assert.match(refused.stderr, /can write to it: \/opt\/google\/chrome\n/);
assert.equal(spawnSync('id', ['angelia-login-browser']).status, 1);
assert.equal(existsSync('/opt/angelia-secrets'), false);
say('the installer refuses a Chrome folder that others can write to, and changes nothing');
chmodSync(CHROME, 0o755);
for (const round of ['first', 'second']) {
  const r = install('--login-browser', '--enable');
  if (r.status !== 0) spawnSync('journalctl', ['-u', UNIT, '-n', '50', '--no-pager'], { stdio: 'inherit' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /its sandbox is on, DNS works, and the network and memory rules are in force/);
  say(`${round} run of the installer; Chrome starts in the unit and chrome://sandbox says it is sandboxed`);
}
const LOGIN = uid('angelia-login-browser');
assert.equal(sh('id', '-nG', 'angelia-login-browser'), 'angelia-login-browser');

// --- requests ---
/** Runs a program under another user. Never blocks this process, because the sample site runs in it. */
const as = (user, argv, input = '') => {
  const c = spawn('setpriv', [`--reuid=${user}`, `--regid=${user}`, '--init-groups', 'env', '-i', 'PATH=/usr/bin:/bin', `HOME=/home/${user}`, ...argv], { stdio: ['pipe', 'pipe', 'inherit'], cwd: '/' });
  if (input !== null) c.stdin.end(input);
  const limit = input === null ? undefined : setTimeout(() => { console.log(`a command took over 3 minutes: ${argv.slice(-3).join(' ')}`); c.kill('SIGKILL'); }, 180_000);
  let out = '';
  c.stdout.on('data', (d) => { out += d; });
  return { stop: () => c.stdin.end(), out: new Promise((r) => { c.on('close', () => { clearTimeout(limit); r(out); }); }) };
};
const ME = [process.execPath, new URL(import.meta.url).pathname];
const client = async (user, ...args) => JSON.parse(await as(user, [...ME, ...args]).out);
const close = (id) => client('angelia', 'close', id);

const ask = (user, page, { keep = false, password = `FAKEPW-${randomBytes(12).toString('hex')}`, codes, host = HOST } = {}) => {
  const argv = [...(user === 'root' ? [] : ['setpriv', `--reuid=${user}`, `--regid=${user}`, '--init-groups']), ...ME, 'ask'];
  const c = spawn(argv[0], argv.slice(1), { stdio: ['pipe', 'pipe', 'inherit'] });
  c.stdin.end(JSON.stringify({ entry: 'Sample', login_url: `https://${host}/v/${page}/login`, values: { user: 'someone', password, ...(codes ? { codes } : {}) } }));
  let out = '';
  c.stdout.on('data', (d) => { out += d; });
  const result = new Promise((r) => { c.on('close', () => r(JSON.parse(out))); }).then(async ({ status, json }) => {
    assert.ok(!out.includes(password));
    if (json.session && !keep) assert.deepEqual(await close(json.session), [200, '{"ok":true}']);
    return { status, ...json, arrived: site.got.some((g) => g.sha === sha(password)) };
  });
  return { password, result };
};
const broker = (page, o) => ask('angelia-secrets', page, o).result;
const PROCS = () => readdirSync('/proc').filter((p) => /^\d+$/.test(p)).flatMap((p) => {
  try { return statSync(`/proc/${p}`).uid === LOGIN ? [{ pid: Number(p), cmd: readFileSync(`/proc/${p}/cmdline`, 'latin1').replaceAll('\0', ' ') }] : []; } catch { return []; }
});
const chromes = () => PROCS().filter((p) => p.cmd.includes(`${CHROME}/chrome`));
const mainPid = () => Number(sh('systemctl', 'show', '-P', 'MainPID', UNIT));
const profiles = () => (existsSync(WORK) ? readdirSync(WORK) : []);

const [agent, root] = await Promise.all([ask('angelia', 'plain').result, ask('root', 'plain').result]);
assert.deepEqual([agent.error, agent.arrived], ['EACCES', false]);
assert.deepEqual([root.status, root.error, root.arrived], [403, 'forbidden', false]);
say('the agent cannot connect to the socket; root connects and is refused by the peer check');

// --- the network rules. The addresses that come after the install are in no list of the installer. ---
const DROP_IN = `/etc/systemd/system/${UNIT}.d`;
const NO_DNS = 'IPAddressAllow=\nIPAddressDeny=any';
const isOn = () => spawnSync('systemctl', ['is-active', '--quiet', 'angelia-login-browser.socket']).status === 0;
const reload = () => { sh('systemctl', 'daemon-reload'); sh('systemctl', 'restart', UNIT); };
const tryAt = async (address, host = HOST) => { siteAt(address); const r = await broker('plain', { host }); return [r.error ?? 'ok', r.arrived]; };
await addAddress('203.0.113.8');
assert.deepEqual(await tryAt('203.0.113.8'), ['ok', true]);
say('control: an address that no rule names is reached');
if (PART === 'network') {
  for (const a of ['10.77.0.1', '172.20.0.1', '192.168.77.1', '100.100.7.7']) await addAddress(a);
  for (const a of ['10.77.0.1', '172.20.0.1', '192.168.77.1', '100.100.7.7', '203.0.113.7']) {
    assert.deepEqual(await tryAt(a), ['page_load_failed', false], a);
  }
  say('10/8, 172.16/12, 192.168/16, 100.64/10 and the server\'s own address are blocked');
  // A service that listens on every address of the server, DNS stub addresses included.
  const ALL = 8443;
  (await startLoginSite({ ...certs, port: ALL, address: '0.0.0.0' })).got.push = (g) => site.got.push(g);
  assert.deepEqual(await tryAt('203.0.113.8', `${HOST}:${ALL}`), ['ok', true], 'control');
  for (const a of ['127.0.0.53', '127.0.0.54', '127.1.2.3']) assert.deepEqual(await tryAt(a, `${HOST}:${ALL}`), ['page_load_failed', false], a);
  say('a service on 0.0.0.0 cannot be reached at 127.0.0.53, 127.0.0.54 or 127.1.2.3 (and the check above found DNS working)');
  mkdirSync(DROP_IN, { mode: 0o755 });
  writeFileSync(`${DROP_IN}/network.conf`, '[Service]\nIPAddressAllow=10.77.0.1\n', { mode: 0o644 });
  reload();
  assert.deepEqual(await tryAt('10.77.0.1'), ['ok', true]);
  say('a drop-in allows one private address');
  // The check must see a unit whose rules are off, and say so in one line.
  for (const [conf, want, status] of [['IPAddressAllow=localhost', 'ip_rules_off', 20], ['MemoryMax=infinity', 'limits_off', 20], [NO_DNS, 'dns_failed', 1]]) {
    writeFileSync(`${DROP_IN}/zz-test.conf`, `[Service]\n${conf}\n`, { mode: 0o644 });
    reload();
    const c = spawnSync('setpriv', ['--reuid=angelia-secrets', '--regid=angelia-secrets', '--clear-groups', '/usr/bin/node', '/opt/angelia-secrets/bin/angelia-login-browser.mjs', '--check-service'], { encoding: 'utf8' });
    assert.equal(c.status, status);
    assert.match(c.stderr, new RegExp(`^The login browser does not work \\(${want}\\)\\. [^\\n]+\\n$`));
  }
  {
    writeFileSync(`${DROP_IN}/zz-test.conf`, '[Service]\nIPAddressAllow=localhost\n', { mode: 0o644 });
    const r = install('--enable'); // a broker update
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stderr, /WARNING: The broker is installed. The login browser failed its check/);
    assert.equal(isOn(), false);
    assert.equal(install('--login-browser', '--enable').status, 1);
    writeFileSync(`${DROP_IN}/zz-test.conf`, `[Service]\n${NO_DNS}\n`, { mode: 0o644 });
    const soft = install('--enable');
    assert.equal(soft.status, 0, soft.stderr);
    assert.match(soft.stderr, /WARNING: .* failed its check twice .* stays on/);
    assert.equal(isOn(), true);
    rmSync(`${DROP_IN}/zz-test.conf`);
    assert.equal(install('--enable').status, 0);
  }
  say('--check-service names a rule that is off; the installer stops the login browser for a broken rule, and leaves it on without DNS');
} else if (PART === 'session') await agentSide();
else if (PART === 'broker') await check('the whole way', wholeWay);
else await everythingElse();

// --- uninstall ---
await check('uninstall', () => {
  mkdirSync('/srv/prefix');
  sh('systemctl', 'stop', 'angelia-login-browser.socket', UNIT); // userdel refuses an account with a running process
  const wrong = install('--uninstall-login-browser', '--prefix', '/srv/prefix', '--allow-nonroot');
  assert.deepEqual([wrong.status !== 0, spawnSync('id', ['angelia-login-browser']).status], [true, 0], wrong.stdout + wrong.stderr);
  assert.equal(uid('angelia-login-browser'), LOGIN);
  say('root with --prefix does not delete the real account');
  const gone = install('--uninstall-login-browser', '--node-bin', '/no/such/node');
  assert.equal(gone.status, 0, gone.stderr);
  assert.equal(spawnSync('id', ['angelia-login-browser']).status, 1);
  for (const p of [SOCKET, WORK, `/etc/systemd/system/${UNIT}`, '/etc/systemd/system/angelia-login-browser.socket', SESSIONS, '/etc/systemd/system/angelia-login-session.socket']) assert.equal(existsSync(p), false, p);
  assert.equal(existsSync('/etc/systemd/system/angelia-secrets.service'), true);
  say('uninstall removes the units, the socket and the user, and keeps the broker');
});
if (PART === 'network') {
  writeFileSync(`${DROP_IN}/zz-test.conf`, `[Service]\n${NO_DNS}\n`, { mode: 0o644 });
  assert.equal(install('--login-browser', '--enable').status, 1);
  say('a first install whose check fails is no success');
}
if (failed.length > 0) console.log(`\nFAILED (${failed.length}):\n- ${failed.join('\n- ')}`);
process.exit(failed.length > 0 ? 1 : 0);

/**
 * How often does the memory of the login user's processes hold this password (also as base64 or sha256), by kind
 * of process? Only root can ask. `pages` has the bytes read and not read for each page process. `quick` leaves out
 * read-only memory: this blocks the sample site, which runs in this process.
 */
function inMemory(password, { quick = false } = {}) {
  const forms = [password, Buffer.from(password).toString('base64').slice(0, -4), sha(password)].flatMap((t) => [Buffer.from(t, 'latin1'), Buffer.from(t, 'utf16le')]);
  const [CHUNK, OVERLAP, PAGE] = [1 << 24, 512, 4096];
  const buf = Buffer.alloc(CHUNK + OVERLAP);
  const wanted = quick ? /^([0-9a-f]+)-([0-9a-f]+) rw/ : /^([0-9a-f]+)-([0-9a-f]+) r[w-]-/;
  const hits = {};
  const pages = [];
  for (const { pid, cmd } of PROCS()) {
    const kind = /--type=([a-z-]+)/.exec(cmd)?.[1] ?? (cmd.includes(CHROME) ? 'browser' : 'service');
    const seen = { pid, read: 0, missed: 0 };
    let fd;
    try {
      fd = openSync(`/proc/${pid}/mem`, 'r');
      for (const l of readFileSync(`/proc/${pid}/maps`, 'utf8').split('\n')) {
        const m = wanted.exec(l);
        if (!m) continue;
        const to = Number(`0x${m[2]}`);
        for (let at = Number(`0x${m[1]}`); at < to;) {
          const want = Math.min(buf.length, to - at);
          let n = 0;
          try { n = readSync(fd, buf, 0, want, at); } catch { /* counted below */ }
          const got = buf.subarray(0, n);
          for (const f of forms) if (got.includes(f)) hits[kind] = (hits[kind] ?? 0) + 1;
          const step = n === want ? Math.min(CHUNK, want) : n || Math.min(PAGE, to - at);
          at += step;
          seen[n ? 'read' : 'missed'] += step;
        }
      }
    } catch (err) {
      if (existsSync(`/proc/${pid}`)) throw err; // else: the process has ended
      continue;
    } finally { if (fd !== undefined) closeSync(fd); }
    if (kind === 'renderer') pages.push(seen);
  }
  return { hits, pages };
}

/**
 * The daemon's unit and the sandbox of an agent (bwrap, with the options of Claude Code that matter here):
 * the sandbox starts, and a command in it does not reach Angelia's tmux server, in the new place or in /tmp.
 */
function agentSandbox() {
  if (spawnSync('sh', ['-c', 'command -v bwrap && command -v tmux']).status !== 0) {
    sh('apt-get', 'update', '-q');
    sh('apt-get', 'install', '-yq', 'bubblewrap', 'tmux');
  }
  // Ubuntu lets only named programs make user namespaces. On a server, Angelia's guide names bwrap; here it is off.
  spawnSync('sysctl', ['-w', 'kernel.apparmor_restrict_unprivileged_userns=0']);
  const unit = readFileSync('/etc/systemd/system/angelia.service', 'utf8').split('\n');
  const keys = /^(User|Group|SupplementaryGroups|Environment|NoNewPrivileges|ReadWritePaths|InaccessiblePaths|PrivateTmp|Protect\w+|Restrict\w+|LockPersonality)=/;
  const props = unit.filter((l) => keys.test(l)).flatMap((l) => ['-p', l]);
  assert.ok(props.length > 20);
  const TUI = '/home/angelia/.angelia/tui';
  const old = `/tmp/tmux-${uid('angelia')}/angelia`;
  sh('setpriv', '--reuid=angelia', '--regid=angelia', '--init-groups', 'env', '-i', 'PATH=/usr/bin:/bin', 'HOME=/home/angelia', 'tmux', '-L', 'angelia', 'new-session', '-d', 'sleep 300');
  assert.ok(existsSync(old));
  assert.match(sh('setpriv', '--reuid=angelia', '--regid=angelia', '--init-groups', 'env', '-i', 'PATH=/usr/bin:/bin', 'tmux', '-S', old, 'list-sessions', '-F', 'control'), /control/);
  // First the folders: a tmux client makes its own empty folder when there is none.
  const inside = `ls ${TUI} | sed "s/^/inside: /"; ls /run/user 2>/dev/null | sed "s/^/inside: /"; tmux -L angelia list-sessions && echo REACHED; tmux -S ${old} list-sessions && echo REACHED; echo "sandbox ran as $(id -un)"`;
  const bwrap = (hide) => `bwrap --die-with-parent --ro-bind / / ${hide} --unshare-net --dev /dev --unshare-pid --unshare-user --proc /proc sh -c`;
  const script = `tmux -L angelia new-session -d 'sleep 60'; tmux -L angelia list-sessions -F started; ls ${TUI} | sed 's/^/unit: /'
${bwrap('')} 'tmux -L angelia list-sessions -F control-reached'
${bwrap(`--tmpfs ${TUI}`)} '${inside}'; tmux -L angelia kill-server`;
  const r = spawnSync('systemd-run', ['--wait', '--pipe', '--quiet', '--collect', ...props, '/bin/sh', '-c', script], { encoding: 'utf8', timeout: 60_000 });
  const lines = r.stdout.split('\n').map((l) => l.trim());
  const seen = `\n--- the command: exit ${r.status} ${r.error ?? ''}\n--- stdout\n${r.stdout}\n--- stderr\n${r.stderr}`;
  assert.ok(lines.includes('started') && lines.includes(`unit: tmux-${uid('angelia')}`), `tmux did not start in the unit, or not in ${TUI}${seen}`);
  assert.ok(lines.includes('sandbox ran as angelia'), `the agents' sandbox did not start in the unit${seen}`);
  assert.ok(lines.includes('control-reached'), `control: a sandbox that does not hide ${TUI} reaches tmux${seen}`);
  assert.ok(!lines.includes('REACHED'), `the sandbox reaches a tmux server${seen}`);
  assert.ok(!lines.some((l) => l.startsWith('inside: ')), `the sandbox sees a folder that must be hidden${seen}`);
  sh('setpriv', '--reuid=angelia', '--regid=angelia', '--init-groups', 'env', '-i', 'PATH=/usr/bin:/bin', 'tmux', '-L', 'angelia', 'kill-server');
  say("in the daemon's unit the agents' sandbox starts, and it does not reach a tmux server or /run/user");
}

/** The agent's command, the plugin in a test daemon, the real broker, the login browser, and Playwright at the end. */
async function wholeWay() {
  const { API, CHAT, CHAT_TOKEN } = await import('./fake-daemon.mjs'); // here: it loads the whole plugin
  // The steps of docs/linux-guide.md: the policy, the daemon's unit, an entry.
  const POLICY = '/etc/angelia-secrets/policy.yaml';
  const edit = (from, to) => { const s = readFileSync(POLICY, 'utf8'); assert.equal(s.split(from).length, 2, from); writeFileSync(POLICY, s.replace(from, () => to)); };
  edit('\nowners: []\n', `\nowners: ["${CHAT}"]\n`);
  edit('\nprofiles: {}\n', `\nprofiles:\n  ops:\n    allow_actions: [web-login]\n    chats: ["${CHAT}"]\n`);
  assert.deepEqual([statSync(POLICY).mode & 0o777, statSync(POLICY).uid], [0o640, 0]);
  const VAULT = '/var/lib/angelia-secrets/vault.kdbx';
  await until(() => existsSync(VAULT), 'the broker makes its vault');
  sh('systemctl', 'stop', 'angelia-secrets.service', 'angelia-secrets-agent.socket', 'angelia-secrets-admin.socket');
  const password = `FAKEPW-${randomBytes(12).toString('hex')}`;
  const URL_ = `https://${HOST}`;
  const otp = `otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`;
  await editVault(VAULT, readFileSync('/var/lib/angelia-secrets/vault.key', 'utf8').trim(), [
    { Title: 'Sample', UserName: 'someone', Password: password, URL: URL_, otp },
    { Title: 'Checked', UserName: 'someone', Password: password, URL: URL_ },
    { Title: 'Wrong', UserName: 'someone', Password: 'not-right-1', URL: URL_ },
  ]);
  // A stand-in for tailscale: CI has no tailnet. The real unit has to start it.
  writeFileSync('/usr/bin/tailscale', `#!/bin/sh
case "$*" in
  "serve status --json") echo '{"Web":{"ci.tailnet.ts.net:8443":{}}}';;
esac
`, { mode: 0o755 });
  chmodSync('/usr/bin/tailscale', 0o755);
  sh('systemctl', 'start', 'angelia-secrets-agent.socket', 'angelia-secrets-admin.socket', 'angelia-secrets.service');
  mkdirSync('/home/angelia/.angelia/workspace', { recursive: true });
  sh('chown', '-R', 'angelia:angelia', '/home/angelia/.angelia');
  writeFileSync('/usr/bin/angelia', "#!/usr/bin/node\nimport('/srv/plugin/ci/fake-daemon.mjs');\n", { mode: 0o755 });
  chmodSync('/usr/bin/angelia', 0o755);
  for (const d of ['/usr', '/usr/bin']) { sh('chown', 'root:root', d); sh('chmod', 'go-w', d); }
  mkdirSync('/etc/angelia', { mode: 0o755 });
  writeFileSync('/etc/angelia/routing.yaml', 'profiles: {}\n');
  sh('chown', 'angelia', '/etc/angelia/routing.yaml');
  const unsafe = install('--daemon', '--enable');
  assert.notEqual(unsafe.status, 0);
  assert.match(unsafe.stderr, /can change it: \/etc\/angelia\/routing\.yaml/);
  sh('chown', 'root:angelia', '/etc/angelia/routing.yaml');
  sh('chmod', '640', '/etc/angelia/routing.yaml');
  const made = install('--daemon', '--enable');
  assert.equal(made.status, 0, made.stderr);
  // Each run of the installer blocks the addresses that the server has then, so the site moves to a later one.
  await addAddress('203.0.113.9');
  writeFileSync('/etc/hosts', `${HOSTS}\n203.0.113.9 ${HOST} ${OTHER}\n`);
  say('--daemon refuses a routing table that the agent can change, and installs the unit of the daemon');
  // The move from a running setup: the old user service, here without a real Angelia in it.
  sh('loginctl', 'enable-linger', 'angelia');
  await until(() => existsSync(`/run/user/${uid('angelia')}/systemd/private`), "the user's systemd");
  const USER_UNITS = '/home/angelia/.config/systemd/user';
  mkdirSync(USER_UNITS, { recursive: true });
  writeFileSync(`${USER_UNITS}/angelia.service`, '[Service]\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=default.target\n');
  sh('chown', '-R', 'angelia:angelia', '/home/angelia/.config');
  const DAEMON = '/usr/local/sbin/angelia-daemon';
  const oldService = () => spawnSync(DAEMON, ['run', 'systemctl', '--user', 'is-active', 'angelia.service'], { encoding: 'utf8' }).stdout.trim();
  sh(DAEMON, 'run', 'systemctl', '--user', 'daemon-reload');
  sh(DAEMON, 'run', 'systemctl', '--user', 'enable', '--now', 'angelia.service');
  assert.equal(oldService(), 'active');
  console.log(sh(DAEMON, 'on'));
  assert.equal(oldService(), 'inactive');
  say('angelia-daemon on: the old user service is off and the system service runs');
  assert.equal(sh('systemctl', 'is-enabled', 'angelia.service'), 'enabled');
  const log = (u) => sh('journalctl', '-u', u, '-o', 'cat', '--no-pager');
  await until(() => /test daemon ready/.test(log('angelia.service')), 'the test daemon').catch((e) => { console.log(log('angelia.service'), log('angelia-secrets.service')); throw e; });
  const test = async (body = {}) => (await unixSocketJsonRequest({ socketPath: API, method: 'POST', path: '/test', body })).json.sent.join('\n');
  const cli = async (argv, { token = CHAT_TOKEN, input = '' } = {}) => {
    const out = await as('angelia', [`ANGELIA_API_TOKEN=${token}`, 'sh', '-c', 'PATH=/usr/local/bin:$PATH; angelia-secrets "$@" 2>&1; echo "exit $?"', 'sh', ...argv], input).out;
    assert.ok(!out.includes(password) && !out.includes('GEZDGN'), 'no value in the output');
    return out;
  };
  await check("the agents' sandbox in the daemon's unit", agentSandbox);
  await check('angelia-daemon run at a terminal', () => {
    // The command gets a new terminal and not the one of root.
    const tty = spawnSync('script', ['-qec', 'tty; /usr/local/sbin/angelia-daemon run tty', '/dev/null'], { encoding: 'utf8', timeout: 30_000 });
    const ttys = tty.stdout?.match(/\/dev\/pts\/\d+/g) ?? [];
    assert.ok(ttys.length === 2 && ttys[0] !== ttys[1], `angelia-daemon run at a terminal: ${tty.stdout}${tty.stderr}`);
    say('angelia-daemon run at a terminal: the command gets a new one');
  });
  const page = (kind) => `${URL_}/v/${kind}/login`;
  const arrived = () => site.got.some((g) => g.sha === sha(password));

  await check('the checks of guide steps 2 and 5', async () => {
    const status = sh('angelia-secrets-admin', 'status');
    for (const want of ['"backend": "kdbx"', '"unlocked": true', '"actionsCount": 1']) assert.ok(status.includes(want), status);
    const reply = await test({ own: 'set New login' });
    assert.match(reply, /https:\/\/ci\.tailnet\.ts\.net:8443\//);
    say('admin status shows what the guide says, and /secret set gives a link through tailscale');
  });

  // --- refused before anything happens ---
  await check('refused logins', async () => {
    assert.match(await cli(['login', 'Sample', page('plain')], { token: 'wrong' }), /exit 1\n$/);
    assert.match(await cli(['login', 'Sample', 'https://evil.example/login']), /not found or not usable[^]*exit 1\n$/);
    // Not empty: the broker says that the vault was edited outside of it (above).
    assert.doesNotMatch(await test(), /secret approve|New page/, 'the owner is not asked');
    await test({ answer: 'deny' });
    assert.match(await cli(['login', 'Sample', page('plain')]), /exit 1\n$/);
    await test({ answer: 'approve' });
    assert.equal(arrived(), false);
    say('a wrong chat token and a wrong host are refused without a question; after a no, nothing goes to the site');
  });
  await test({ answer: 'approve' });

  // --- a login with a one-time code, and the session in Python Playwright ---
  await check('a login with a code, Python Playwright, sessions and close', async () => {
    const one = await cli(['login', 'Sample', page('two')]);
    const address = /^session: (\S+)$/m.exec(one)?.[1];
    if (!address) console.log(one, log('angelia.service'), log('angelia-secrets.service'), log(UNIT));
    assert.match(one, /^ok: the login was typed and sent, and the login box is gone[^]*exit 0\n$/m);
    assert.equal(arrived(), true);
    assert.match(await test(), /New page: .*\/v\/two\/login/);
    const PY = `
import sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(sys.argv[1])
    page = browser.contexts[0].pages[0]
    print(page.locator("#in").inner_text())
`;
    assert.equal(await as('angelia', [PYTHON, '-c', PY, address]).out, 'Welcome\n');
    say('one command and one yes: user name, password and one-time code, and Python Playwright has the signed-in page');
    // The program in the guide, as the guide starts it: the address comes on stdin.
    const guide = /```python\n([^`]+)```/.exec(readFileSync('docs/linux-guide.md', 'utf8'))[1];
    writeFileSync('/home/angelia/title.py', guide, { mode: 0o644 });
    const title = spawnSync(DAEMON, ['run', PYTHON, '/home/angelia/title.py'], { encoding: 'utf8', input: `${address}\n`, timeout: 60_000 });
    assert.equal(title.stdout, 'sample\n', title.stderr);
    const id = address.slice(-32);
    assert.match(await cli(['sessions']), new RegExp(`^${id}  login\\.sample\\.test  ends in \\d+ minutes\nexit 0\n$`));
    assert.equal(await cli(['close'], { input: `${address}\n` }), `closed ${id}\nexit 0\n`);
    assert.equal(await cli(['sessions']), 'no open session\nexit 0\n');
    assert.deepEqual([chromes().length, profiles()], [0, []]);
    assert.match(await test({ own: 'pages' }), /login\.sample\.test\/v\/two\/login/);
    say('sessions lists it, close ends it and its Chrome, and /secret pages has the page');
  });
  await cli(['close', 'all']);

  // --- the other results ---
  await check('a success field', async () => {
    assert.equal(sh('angelia-secrets-admin', 'field', 'Checked', 'AngeliaSuccessSelector', '#in'), 'Stored AngeliaSuccessSelector of Checked');
    const two = await cli(['login', 'Checked', page('plain')]);
    assert.match(two, /^ok: signed in$/m);
    assert.match(await cli(['close', 'all']), /^closed [0-9a-f]{32}\nexit 0\n$/);
    say('a field that root sets: "ok: signed in"');
  });
  await check('extra step, wrong password, stopped service', async () => {
    for (const [entry, kind, code] of [['Sample', 'extra-verify', 'extra_step'], ['Wrong', 'plain', 'login_rejected']]) {
      assert.match(await cli(['login', entry, page(kind)]), new RegExp(`error: ${code}\\. [^]*exit 1\\n$`));
    }
    assert.equal(await cli(['sessions']), 'no open session\nexit 0\n');
    sh('systemctl', 'stop', 'angelia-login-browser.socket', UNIT);
    assert.match(await cli(['login', 'Sample', page('two')]), /login browser is not installed or not started[^]*exit 1\n$/);
    sh('systemctl', 'start', 'angelia-login-browser.socket');
    say('extra step, wrong password and a stopped service: a code with advice, and no session');
  });
  await check('no value in a log', () => {
    for (const u of [UNIT, 'angelia-secrets.service', 'angelia.service']) assert.doesNotMatch(log(u), /FAKEPW|not-right|GEZDGN/);
    assert.doesNotMatch(sh('grep', '-rhaE', 'web-login|FAKEPW|GEZDGN', '/var/lib/angelia-secrets', '--include=*audit*'), /FAKEPW|GEZDGN/);
    say('no value in a journal or the audit');
  });
  if (failed.length > 0) for (const u of ['angelia.service', 'angelia-secrets.service', UNIT]) console.log(`--- ${u}\n${log(u).split('\n').slice(-40).join('\n')}`);

  await check('angelia-daemon on again, and off', () => {
    const quick = (arg) => spawnSync(DAEMON, [arg], { encoding: 'utf8', env: { ...process.env, ANGELIA_DAEMON_WAIT: '5' } });
    const again = quick('on');
    assert.equal(again.status, 0, again.stdout + again.stderr);
    const off = quick('off');
    assert.equal(off.status, 0, off.stdout + off.stderr);
    assert.match(off.stdout, /runs as the old user service again/);
    assert.equal(oldService(), 'active');
    assert.notEqual(spawnSync('systemctl', ['is-active', '--quiet', 'angelia.service']).status, 0);
    const twice = quick('off');
    assert.equal(twice.status, 0, twice.stdout + twice.stderr);
    say('angelia-daemon: on a second time, off starts the old user service again, off a second time');
  });
}

async function agentSide() {
  writeFileSync('/etc/hosts', `${HOSTS}\n203.0.113.8 ${HOST} ${OTHER}\n`);
  sh('useradd', '-m', 'stranger');
  const journal = () => sh('journalctl', '-u', UNIT, '-o', 'cat', '--no-pager');

  // --- while the login runs ---
  const watcher = as('angelia', [...ME, 'spy', String(LOGIN)], null);
  const one = ask('angelia-secrets', 'hang-9', { keep: true });
  await until(() => site.got.some((g) => g.sha === sha(one.password)), 'the password at the site', 40_000);
  const during = inMemory(one.password, { quick: true }).hits;
  assert.ok(during.renderer > 0, 'control: root finds the password in the memory of the login browser');
  const first = await one.result;
  assert.deepEqual([first.ok, first.browser], [true, 'open'], JSON.stringify(first));
  await sleep(1000);
  watcher.stop();
  const spied = JSON.parse(await watcher.out);
  assert.deepEqual(spied.got, []);
  assert.ok(spied.processes >= 5 && spied.shown.includes('--type=renderer') && !spied.shown.includes(one.password));
  say(`before, during and after a login the agent reads no memory, environment, file or profile of ${spied.processes} processes, cannot trace them, and has no socket to them (control: root finds the password: ${JSON.stringify(during)})`);
  const pagesAreClean = (when) => {
    const { hits, pages } = inMemory(one.password);
    const kb = pages.map((p) => `${Math.round(p.read / 1024)} read, ${Math.round(p.missed / 1024)} not`).join('; ');
    assert.ok(pages.length >= 1, 'there is a page process');
    for (const p of pages) assert.ok(p.read > 20 << 20 && p.missed < 1 << 20, `the search is complete (KB): ${kb}`);
    assert.equal(hits.renderer ?? 0, 0, `${when}: ${JSON.stringify(hits)}`);
    say(`${when}: none of the ${pages.length} page processes has the password in its memory (KB: ${kb}; other processes, which only root can read: ${JSON.stringify(hits)})`);
  };
  pagesAreClean('after the login');
  {
    const c = await connectAs(first.session);
    const s = await c.start();
    for (const path of ['/v/plain/again', '/app', '/v/plain/home']) { // the site's login form, a page with a frame of another site, the signed-in page
      await c.must('Page.navigate', { url: `https://${HOST}${path}` }, s);
      await sleep(1500);
      pagesAreClean(`after a new load of ${path}`);
    }
    c.close();
    await sleep(500);
  }

  // --- who may connect ---
  assert.equal(await client('stranger', 'connect', first.session), 'EACCES');
  assert.equal(await client('angelia-secrets', 'connect', first.session), 'EACCES');
  await as('angelia', ['chmod', '666', SESSIONS]).out;
  assert.equal(statSync(SESSIONS).mode & 0o777, 0o666, 'the agent owns the file');
  for (const user of ['stranger', 'angelia-secrets', 'root']) assert.equal(await client(user, 'connect', first.session), 'forbidden', user);
  chmodSync(SESSIONS, 0o600);
  assert.equal(await client('angelia', 'connect', first.session), 'connected');
  say('only the agent user connects: other users get EACCES, and "forbidden" when the agent opens the file for them');

  const inodes = readFileSync('/proc/net/unix', 'utf8').split('\n').map((l) => l.trim().split(/\s+/)).filter((c) => [SOCKET, SESSIONS].includes(c[7])).map((c) => `socket:[${c[6]}]`);
  assert.ok(inodes.length >= 2);
  const held = (pid) => readdirSync(`/proc/${pid}/fd`).flatMap((f) => { try { return [readlinkSync(`/proc/${pid}/fd/${f}`)]; } catch { return []; } }).filter((l) => inodes.includes(l)).length;
  assert.ok(held(mainPid()) >= 2, 'control');
  for (const { pid } of chromes()) assert.equal(held(pid), 0);
  say('no Chrome process holds a socket of the service');

  // --- Python Playwright, from the agent's account ---
  const work = '/home/angelia/work';
  await as('angelia', ['mkdir', '-p', work]).out;
  const out = await as('angelia', [PYTHON, new URL('../test/helpers/login-agent.py', import.meta.url).pathname, SESSIONS, first.session, `https://${HOST}`, `https://${OTHER}`, work]).out;
  const steps = JSON.parse(out);
  assert.deepEqual(Object.entries(steps).filter(([, v]) => v !== 'ok'), []);
  assert.ok(!out.includes(one.password));
  say(`Python Playwright: ${Object.keys(steps).length} steps`);
  for (const [name, v] of Object.entries(steps)) console.log(`#   ${name}: ${v}`);

  // --- one agent page that takes all memory; the other session, the service and a new login go on ---
  const second = await ask('angelia-secrets', 'plain', { keep: true }).result;
  const pid = mainPid();
  {
    const good = await connectAs(second.session);
    // JSON that is small as text and very large as a value, from the agent and from its page.
    writeFileSync(`/proc/${pid}/clear_refs`, '5'); // the peak starts again from now
    const peak = () => Number(/^VmHWM:\s+(\d+)/m.exec(readFileSync(`/proc/${pid}/status`, 'utf8'))[1]) / 1024;
    const g = await good.start();
    const c = await connectAs(first.session);
    const s = await c.start();
    const start = peak();
    let slowest = 0;
    let on = true;
    const watch = (async () => { while (on) { const t = performance.now(); assert.equal(await good.js(g, '1+1'), 2); slowest = Math.max(slowest, performance.now() - t); await sleep(20); } })();
    assert.match((await c.call('Runtime.evaluate', { expression: 'Array(3000000).fill(1)', returnByValue: true }, s)).error.message, /too large/);
    assert.equal(await c.js(s, '1+1'), 2, 'only that call failed');
    c.raw(masked(1, Buffer.from(`{"id":99,"method":"Runtime.callFunctionOn","sessionId":"${s}","params":{"functionDeclaration":"f","arguments":[${'{},'.repeat(10_000_000)}{}]}}`)));
    assert.equal(await c.ended, 'message_too_large');
    on = false;
    await watch;
    assert.equal(mainPid(), pid);
    assert.ok(peak() - start < 400, `the service took ${peak() - start} MB more`);
    assert.ok(peak() - start > 10, 'control: the message arrived in the service');
    assert.ok(slowest < 2000, `another session waited ${slowest} ms`);
    say(`30 MB of JSON with 10 million parts is refused: the service took ${Math.round(peak() - start)} MB more at its peak, and the other session waited at most ${Math.round(slowest)} ms (this includes making the test data)`);
    good.close();
    await sleep(500);
  }
  const good = await connectAs(second.session);
  const bad = await connectAs(first.session);
  const [g, b] = [await good.start(), await bad.start()];
  void bad.call('Runtime.evaluate', { expression: 'window.a=[];setInterval(()=>{for(let i=0;i<4;i++)a.push(new Uint8Array(1<<26).fill(1))},50)' }, b);
  for (let i = 0; i < 30; i++) { assert.equal(await good.js(g, '1+1'), 2); await sleep(500); }
  const crashed = bad.events.some((e) => e.method === 'Inspector.targetCrashed');
  console.log(`# memory events: ${readFileSync(`/sys/fs/cgroup/system.slice/${UNIT}/memory.events`, 'utf8').trim().replaceAll('\n', ', ')}; the page crashed: ${crashed}`);
  bad.close();
  await close(first.session);
  assert.equal(mainPid(), pid);
  assert.equal((await broker('plain')).ok, true);
  assert.equal(await good.js(g, '1+1'), 2);
  say('a page that takes all memory: the other session, the service and a new login go on');

  // --- the end ---
  sh('systemctl', 'stop', UNIT);
  assert.equal(await good.ended, 'service_stopped');
  assert.deepEqual([chromes().length, profiles()], [0, []]);
  const text = journal();
  assert.match(text, /session refused Storage\.getCookies/);
  assert.doesNotMatch(text, /FAKEPW|sample\.test|someone|https?:/i);
  assert.ok(!text.includes(first.session));
  say('a stop of the service ends the session with a code; the journal has codes and method names only');
}

/** A raw connection of the agent. This process is root, so a child of the agent's user connects and passes the bytes. */
async function connectAs(id) {
  const { RawClient } = await import('../test/helpers/session-client.mjs');
  const { Duplex } = await import('node:stream');
  const c = spawn('setpriv', ['--reuid=angelia', '--regid=angelia', '--init-groups', '/usr/bin/python3', '-c', RELAY, SESSIONS, id], { stdio: ['pipe', 'pipe', 'inherit'] });
  const socket = Duplex.from({ readable: c.stdout, writable: c.stdin });
  socket.on('close', () => c.kill());
  const head = await new Promise((resolve) => {
    let got = Buffer.alloc(0);
    const on = (d) => {
      got = Buffer.concat([got, d]);
      const at = got.indexOf('\r\n\r\n');
      if (at < 0) return;
      socket.off('data', on);
      assert.match(got.toString('latin1'), /^HTTP\/1\.1 101 /);
      resolve(got.subarray(at + 4));
    };
    socket.on('data', on);
  });
  return new RawClient(socket, head);
}

async function everythingElse() {
  const pairs = [
    [['plain', { ok: true, arrived: true }], ['two', { ok: true, arrived: true }, { codes: codesFrom() }]],
    [['wrong', { ok: false, error: 'login_rejected', arrived: true }, { password: `not-right-${randomBytes(8).toString('hex')}` }], ['mem-page', { ok: true, arrived: true }], ['keep-idb', { ok: false, error: 'password_exposed', arrived: true }]],
    [['moved', { ok: false, error: 'wrong_path', arrived: false }], ['plain', { ok: false, error: 'page_load_failed', arrived: false }, { host: OTHER }]],
  ];
  for (const pair of pairs) {
    for (const [page, want, o] of pair) {
      const r = await broker(page, o);
      for (const [k, v] of Object.entries(want)) assert.equal(r[k], v, `${page}: ${JSON.stringify(r)}`);
      say(`${page}${o?.host ? ' on a loopback address (blocked by the unit)' : ''}: ${r.ok ? `signed in, ${r.steps.join('+')}` : r.error}`);
    }
  }
  assert.deepEqual([chromes().length, profiles()], [0, []]);
  say('no Chrome process and no profile is left');

  // --- look at a login while the site makes it wait ---
  const startHang = async (page) => {
    const a = ask('angelia-secrets', page);
    await until(() => site.got.some((g) => g.sha === sha(a.password)), 'the password at the site', 40_000);
    return a;
  };
  {
    const a = await startHang('hang-9');
    assert.equal((await broker('plain')).error, 'busy');
    const all = PROCS();
    const text = all.map((p) => { let e = ''; try { e = readFileSync(`/proc/${p.pid}/environ`, 'latin1'); } catch { /* gone */ } return `${p.cmd} ${e}`; }).join('\n');
    assert.ok(!text.includes(a.password));
    assert.doesNotMatch(text, /no-sandbox|remote-debugging-port|login\.sample/);
    assert.match(text, /--remote-debugging-pipe/);
    const mine = readlinkSync(`/proc/${mainPid()}/ns/user`);
    const renderers = all.filter((p) => p.cmd.includes('--type=renderer'));
    assert.ok(renderers.length >= 1);
    for (const { pid } of renderers) {
      const st = readFileSync(`/proc/${pid}/status`, 'utf8');
      assert.match(st, /^Seccomp:\s+2$/m);
      assert.match(st, /^NoNewPrivs:\s+1$/m);
      assert.ok(st.match(/^NSpid:\s+(.*)$/m)[1].trim().split(/\s+/).length > 1, 'own pid namespace');
      assert.notEqual(readlinkSync(`/proc/${pid}/ns/user`), mine, 'own user namespace');
      assert.notEqual(readlinkSync(`/proc/${pid}/ns/net`), readlinkSync(`/proc/${mainPid()}/ns/net`), 'own network namespace');
    }
    for (const { pid } of all) assert.match(readFileSync(`/proc/${pid}/limits`, 'utf8'), /^Max core file size\s+[01]\s+[01]\s/m);
    const listen = ['tcp', 'tcp6'].flatMap((f) => readFileSync(`/proc/net/${f}`, 'utf8').split('\n').slice(1).map((l) => l.trim().split(/\s+/)).filter((c) => c[3] === '0A' && Number(c[7]) === LOGIN));
    assert.deepEqual(listen, []);
    assert.equal(sh('findmnt', '-no', 'FSTYPE', '-T', WORK), 'tmpfs');
    assert.equal(statSync(WORK).mode & 0o777, 0o700);
    assert.equal(profiles().length, 1);
    const grep = spawnSync('grep', ['-rlaF', '-e', a.password, WORK, '/tmp', '/var/tmp', '/dev/shm', '/var/log', '/var/crash', '/var/lib/systemd', '/var/lib/angelia-secrets'], { encoding: 'utf8', timeout: 20_000 });
    assert.notEqual(grep.status, null, 'the search ended'); // it blocks the sample site, which runs in this process
    assert.equal(grep.stdout, '');
    say('a second login at the same time is "busy"; nothing in argv, environ or files; renderers have their own user, pid and net namespaces and seccomp; no TCP port');
    assert.equal((await a.result).ok, true);
  }

  // --- crashes ---
  {
    mkdirSync('/var/tmp/cores', { mode: 0o700 });
    writeFileSync('/usr/local/sbin/core-catcher', '#!/bin/sh\ncat > /dev/null\necho "$1" > "/var/tmp/cores/$1"\n', { mode: 0o755 });
    writeFileSync('/proc/sys/kernel/core_pattern', '|/usr/local/sbin/core-catcher %P');
    const cores = () => readdirSync('/var/tmp/cores').length;
    const dumps = {};
    for (const limit of ['infinity', '0', '1']) {
      const before = cores();
      spawnSync('systemd-run', ['--wait', '--quiet', '-p', `LimitCORE=${limit}`, '/usr/bin/python3', '-c', 'import os; os.kill(os.getpid(), 11)']);
      await sleep(1000);
      dumps[limit] = cores() - before;
    }
    console.log(`# core dumps that reach a handler program, by LimitCORE: ${JSON.stringify(dumps)}`);
    assert.deepEqual([dumps.infinity, dumps['1']], [1, 0]);
    const before = cores();
    const a = await startHang('hang-30');
    const victims = chromes();
    const browser = victims.find((p) => !p.cmd.includes('--type='));
    const renderer = victims.find((p) => p.cmd.includes('--type=renderer'));
    process.kill(renderer.pid, 'SIGSEGV');
    await sleep(500);
    process.kill(browser.pid, 'SIGSEGV');
    assert.equal((await a.result).error, 'browser_closed');
    await sleep(1000);
    assert.equal(cores(), before);
    assert.deepEqual([chromes().length, profiles()], [0, []]);
    say('a Chrome that crashes: browser_closed, no core dump, profile removed');
  }
  {
    const a = await startHang('hang-30');
    const old = mainPid();
    process.kill(old, 'SIGKILL');
    await a.result;
    await until(() => chromes().length === 0 && profiles().length === 0, 'cleanup after the service was killed');
    assert.equal((await broker('plain')).ok, true);
    assert.notEqual(mainPid(), old);
    say('a killed service: Chrome and the profile are gone, and the next login works');
  }
  const journal = sh('journalctl', '-u', UNIT, '-o', 'cat', '--no-pager');
  assert.match(journal, /login ok \d+ms/);
  assert.doesNotMatch(journal, /FAKEPW|not-right|sample\.test|someone/i);
  say('the journal has result codes only');

  // --- memory.pressure: does a process that outlives a restart keep a dead bind? ---
  {
    const seen = {};
    await Promise.all(['auto', 'off'].map(async (mode) => {
      const name = `pressure-${mode}.service`;
      writeFileSync(`/run/systemd/system/${name}`, `[Service]\nProtectControlGroups=yes\nMemoryPressureWatch=${mode}\nKillMode=process\nRuntimeDirectory=pressure-${mode}\nRuntimeDirectoryPreserve=yes\nExecStart=/bin/sh -c 'sleep 600 & echo $! >> /run/pressure-${mode}/pids; exec sleep 600'\n`);
    }));
    sh('systemctl', 'daemon-reload');
    for (const mode of ['auto', 'off']) {
      const pids = () => (existsSync(`/run/pressure-${mode}/pids`) ? readFileSync(`/run/pressure-${mode}/pids`, 'utf8').trim().split('\n') : []);
      sh('systemctl', 'start', `pressure-${mode}`);
      await until(() => pids().length === 1, 'start');
      sh('systemctl', 'restart', `pressure-${mode}`);
      await until(() => pids().length === 2, 'restart');
      seen[mode] = readFileSync(`/proc/${pids()[0]}/mountinfo`, 'utf8').split('\n').filter((l) => l.includes('memory.pressure'));
    }
    console.log(`# memory.pressure in a process that outlived the restart: auto ${JSON.stringify(seen.auto)}, off ${JSON.stringify(seen.off)}`);
    assert.deepEqual(seen.off, []);
    say(`MemoryPressureWatch=off leaves no memory.pressure bind${seen.auto.length ? ' (control: auto does)' : ' (auto does not either on this system)'}`);
  }
}
