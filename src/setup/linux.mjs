// The setup on a Linux server, as root: the broker and the login browser under their own users, and Angelia
// as a system service whose program and table only root can change (Mode C). It drives the tools that exist
// already: deploy/install-broker.sh and the angelia-daemon command that it installs.
//
// Root never runs code that the user "angelia" can change, and never writes through a path of that user:
// what belongs to that user is read and written by a process of that user.

import { chownSync, existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, chmodSync } from 'node:fs';
import { arch, totalmem } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { KdbxVault } from '../broker/storage/kdbx.mjs';
import { parseYamlLite } from '../broker/yaml-lite.mjs';
import { isPluginCode, linesOf } from './accept-lines.mjs';
import { MIN_ANGELIA, MIN_NODE, PLUGIN_ID, angeliaCli, isAlive, packageOf, waitForPlugin } from './angelia.mjs';
import { Stopped } from './ask.mjs';
import { NotReady, acceptOnUndo, askChat, askOldPassword, askProfiles, draggedPath, finishOldRun, runSteps, sayHowToAnswer, proveOwner, undoLast } from './common.mjs';
import { isPlainText } from '../shared/keychain.mjs';
import { Journal, sha256, undo, writeFileWhole } from './journal.mjs';
import { oldVaultNote } from './old-vault.mjs';
import { PACKAGE_ROOT, copyItems, itemsHash, payloadItems } from './payload.mjs';
import { isBoxed, whyOpen } from './people.mjs';
import { linuxPolicy } from './policies.mjs';
import { lastLine, versionAtLeast } from './run.mjs';
import { editTable } from './table-tool.mjs';
import { removeOldTest, setUpTailscale } from './tailscale.mjs';

const USER = 'angelia';
const BROKER = 'angelia-secrets';
const VAULT = '/var/lib/angelia-secrets';
const POLICY = '/etc/angelia-secrets/policy.yaml';
/** The version, with a hash for each file. The installer puts it there, where only root can change it and all can read it. */
const PLAYWRIGHT = '/opt/angelia-secrets/deploy/linux/playwright-requirements.txt';
const CHROME_DEB = 'https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb';
const BROKER_UNITS = ['angelia-secrets-agent.socket', 'angelia-secrets-admin.socket', 'angelia-secrets.service'];
const LOGIN_UNITS = ['angelia-login-browser.socket', 'angelia-login-session.socket', 'angelia-login-browser.service'];
const SYSTEM_ENV = { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', HOME: '/root', LANG: 'C.UTF-8', DEBIAN_FRONTEND: 'noninteractive' };
const LONG = 20 * 60_000;
const PROGRAMS = { 'claude-code': 'claude', grok: 'grok', pi: 'pi', codex: 'codex', agy: 'agy' };
const BWRAP = '/usr/local/lib/claude-bwrap/bwrap';
const APPARMOR = '/etc/apparmor.d/claude-bwrap';
const MANAGED = '/etc/claude-code/managed-settings.json';
/** What the owner runs in each profile (docs/linux-guide.md, check 2). */
const CHECK_2 = 'id -un; cat ~/.angelia/api.token; for s in /tmp ~/.angelia/tui; do tmux -S $s/tmux-$(id -u)/angelia list-sessions; done; tmux -L angelia list-sessions';

const hasVault = (P) => existsSync(P(`${VAULT}/vault.kdbx`)) && existsSync(P(`${VAULT}/vault.key`));
const oldPolicyNote = (P) => oldVaultNote({ file: P(POLICY), shown: POLICY, newVault: `${VAULT}/vault.kdbx`, builtin: true });

/** The first part of `path` that another user than root could change; null when there is none. */
function looseParent(path) {
  let cur = '';
  for (const part of ['', ...realpathSync(path).split('/').filter(Boolean)]) {
    cur = part === '' ? '/' : join(cur, part);
    const st = lstatSync(cur);
    if (st.uid !== 0 || (st.mode & 0o022) !== 0) return cur;
  }
  return null;
}

/**
 * @param {{ ui: any, run: any, env: Record<string, string | undefined>, uid: number, signal?: AbortSignal, now?: () => Date, check?: boolean,
 *   undoOnly?: boolean, root?: string, machine?: { arch: string, memory: number }, waitMs?: number, linuxDirs?: string[] }} o
 *   root: a folder in place of "/", for tests
 */
export async function setUpLinux(o) {
  const { ui, run, uid, signal, now = () => new Date(), root = '', machine = { arch: arch(), memory: totalmem() } } = o;
  if (uid !== 0) throw new NotReady('run the setup with sudo');
  process.umask(0o022);
  const P = (p) => `${root}${p}`;
  const sys = (cmd, args, opts = {}) => run(cmd, args, { env: SYSTEM_ENV, cwd: '/', ...opts });
  const must = async (cmd, args, opts) => {
    const r = await sys(cmd, args, opts);
    if (r.code !== 0) throw new Error(`${basename(cmd)} failed: ${lastLine(r)}`);
    return r.out;
  };

  // ---- 1. checks: nothing is changed here ----
  const osRelease = existsSync(P('/etc/os-release')) ? readFileSync(P('/etc/os-release'), 'utf8') : '';
  const field = (k) => new RegExp(`^${k}="?([^"\\n]*)"?$`, 'm').exec(osRelease)?.[1];
  if (field('ID') !== 'ubuntu' || !['24.04', '26.04'].includes(field('VERSION_ID') ?? '')) throw new NotReady('the setup knows only Ubuntu 24.04 and 26.04');
  if (machine.arch !== 'x64') throw new NotReady('Google Chrome for Linux needs an x86-64 server (this one is not)');
  if (machine.memory < 3.4e9) throw new NotReady('the server needs 4 GB of memory');
  if (!existsSync(P('/run/systemd/system'))) throw new NotReady('this server does not run systemd');
  const node = await sys('/usr/bin/node', ['--version']);
  if (node.code !== 0 || !versionAtLeast(node.out, MIN_NODE)) throw new NotReady(`Node ${MIN_NODE} or newer has to be at /usr/bin/node. Install it from NodeSource: https://github.com/nodesource/distributions`);
  for (const p of root ? [] : [PACKAGE_ROOT, '/usr/bin/node']) {
    const loose = looseParent(p);
    if (loose) throw new NotReady(`other users can change ${loose}, and root would run code from there. Start the setup from a folder of root, for example /opt/src`);
  }

  const passwd = (await sys('/usr/bin/getent', ['passwd', USER])).out.trim().split(':');
  if (passwd.length < 7) throw new NotReady(`there is no user "${USER}" on this server. Set Angelia up as its server guide says (docs/linux-server.md), then run this again`);
  const who = { uid: Number(passwd[2]), gid: Number(passwd[3]), home: passwd[5] };
  const strong = (await sys('/usr/bin/id', ['-nG', USER])).out.trim().split(/\s+/).filter((g) => ['sudo', 'admin', 'wheel', 'root', 'docker', 'lxd', 'incus', 'incus-admin', 'adm', 'disk', 'shadow'].includes(g));
  // What the owner can correct on its own is collected, so that it comes as one list.
  const problems = [];
  if (strong.length > 0) problems.push(`the user "${USER}" is in the group ${strong[0]}, so its agents could become root. Take it out: gpasswd -d ${USER} ${strong[0]}`);
  const sudo = await sys('/usr/bin/sudo', ['-n', '-l', '-U', USER]);
  if (sudo.code !== 127 && !/is not allowed to run sudo/.test(sudo.out + sudo.err)) {
    const rules = (sudo.out + sudo.err).split(/may run the following commands[^\n]*\n/)[1]?.split('\n').map((l) => l.trim()).filter(Boolean).slice(0, 5).join('; ');
    problems.push(`the user "${USER}" may use sudo, so its agents could become root${rules ? `: ${rules}` : ''}. Take that right away, also when it is for one program only: the rule is in /etc/sudoers or a file in /etc/sudoers.d (see: sudo -l -U ${USER})`);
  }

  const homeTable = `${who.home}/.angelia/workspace/routing.yaml`;
  const etcTable = '/etc/angelia/routing.yaml';
  /**
   * As the user, in a session without a terminal (run() starts one), so its programs cannot type into root's.
   * @param {string} cmd @param {string[]} args @param {{ table?: string, input?: string, timeoutMs?: number }} [opts]
   */
  const asUser = (cmd, args, { table = homeTable, ...opts } = {}) => sys('/usr/sbin/runuser', ['-u', USER, '--', '/usr/bin/env', '-i',
    `HOME=${who.home}`, `USER=${USER}`, `LOGNAME=${USER}`, 'LANG=C.UTF-8', `PATH=${who.home}/.local/bin:/usr/local/bin:/usr/bin:/bin`,
    `XDG_RUNTIME_DIR=/run/user/${who.uid}`, `ANGELIA_CONFIG=${table}`, cmd, ...args], opts);
  const oldCli = angeliaCli((args, opts) => asUser('angelia', args, opts));
  const newCli = angeliaCli((args, opts) => sys(P('/usr/local/sbin/angelia-daemon'), ['run', 'angelia', ...args], opts));
  const readAsUser = async (path) => {
    const r = await asUser('/usr/bin/cat', [path]);
    return r.code === 0 ? r.out : null;
  };
  const writeAsUser = async (path, text) => {
    const r = await asUser('/bin/sh', ['-c', 'umask 077; mkdir -p "$(dirname "$1")" && cat > "$1.setup-new" && { [ ! -e "$1" ] || chmod --reference="$1" "$1.setup-new"; } && mv -f "$1.setup-new" "$1"', 'sh', path], { input: text });
    if (r.code !== 0) throw new Error(`${path} cannot be written: ${lastLine(r)}`);
  };
  const statusNow = async () => {
    try {
      return JSON.parse(await readAsUser(`${who.home}/.angelia/status.json`) ?? 'null');
    } catch {
      return null;
    }
  };

  const c = { o, ui, P, sys, must, who, asUser, oldCli, newCli, readAsUser, writeAsUser, statusNow, homeTable, etcTable };
  const backup = P('/var/lib/angelia-secrets-setup');
  // A first setup goes back to the table in the home, which an agent could have changed. An update stays with the one in /etc.
  const isFirst = (j) => j.data.what === 'setup';
  const accepting = acceptOnUndo({
    ui, cli: oldCli, table: homeTable, as: `, as the user "${USER}"`,
    back: (j) => (j.data.tables ? linesOf(j.data.tables.now, j.data.tables.was) : () => false),
    // An untouched table goes back without a question, but only its own lines: the code of a plugin can have changed too.
    oursNow: async (j) => (j.data.tables && sha256(await readAsUser(homeTable) ?? '') === j.data.homeTable ? linesOf(j.data.tables.now, j.data.tables.was) : () => false),
  });
  const undoRun = (j) => undo(j, undoPlan(c, isFirst(j) ? { cli: oldCli, accept: accepting.settle } : { cli: newCli, accept: () => newCli.acceptOurs() }));
  const ask = async (j) => { if (isFirst(j)) await accepting.ask(j); };
  const testNote = P('/var/lib/angelia-secrets-setup.phone-test');
  if (!o.check) await removeOldTest({ run: sys, path: '', platform: 'linux', linuxDirs: o.linuxDirs, note: testNote });
  if (!o.check) await finishOldRun(ui, backup, undoRun, ask);
  if (o.undoOnly) return undoLast(ui, backup, undoRun, ask);

  if (existsSync(P(etcTable))) {
    if (problems.length > 0) throw new NotReady(asList(problems));
    return updateLinux({ c, backup, undoRun, now, signal });
  }
  const oldVault = oldPolicyNote(P);
  if (oldVault) ui.say(oldVault);
  // The setup makes a unit with this name. One that is there can have settings that it does not know, so it does not touch it.
  if (await isUnit(c, 'is-active') || await isUnit(c, 'is-enabled')) {
    problems.push('Angelia is already a system service here (the unit angelia.service, see it with: systemctl cat angelia), and there is no table at /etc/angelia/routing.yaml, so this setup did not make it. '
      + `The setup can only start from Angelia as the service of the user "${USER}". Either go back to that: as root "systemctl disable --now angelia", move the file of the unit away, "systemctl daemon-reload", then as the user "${USER}" "angelia service install", and run the setup again. `
      + 'Or keep your unit and do the steps of docs/linux-guide.md by hand');
  }
  if (existsSync(P(POLICY))) {
    problems.push(`there are rules at ${POLICY}, but no table at ${etcTable}: a setup by hand is not finished. To let this setup do it, move the rules away and run it again (it writes new rules, and it uses a vault that is there): `
      + `mv ${POLICY} ${POLICY}.old   To finish it by hand, go on at step 3 of docs/linux-guide.md`);
  }
  if (existsSync(P(VAULT)) && !hasVault(P)) problems.push(`there is a folder ${VAULT} without a vault that this setup knows. It can hold an older vault with entries (vault.enc). Look at it. If you do not need it here, move the whole folder away, and keep it`);

  const stop = (text) => { throw new NotReady(asList([...problems, text])); };
  // Root installs this version, and the user's own program names it: only a plain release number counts.
  const said = /^angelia (\S+)/m.exec((await asUser('angelia', ['--version'])).out)?.[1];
  if (!said) stop(`Angelia is not installed for the user "${USER}". Set it up first: https://useangelia.com`);
  if (!/^\d+\.\d+\.\d+$/.test(said)) stop(`Angelia names its version ${said.slice(0, 40)}, which is no release. Run as the user "${USER}": angelia update`);
  const version = said;
  if (!versionAtLeast(version, MIN_ANGELIA)) stop(`Angelia ${version} is too old. Run as the user "${USER}": angelia update`);
  const status = await statusNow();
  if (!status || !isAlive(Number(status.pid))) stop('Angelia does not run. Start it first, and send it a message to see that it answers');
  // A system unit is said above already.
  if (!await isUserUnit(c, 'is-active') && !await isUnit(c, 'is-active')) {
    problems.push(`Angelia runs, but not as the service of the user "${USER}", and the setup could not bring it back the way it runs now. Stop it, run as the user "${USER}": angelia service install, then run the setup again`);
  }
  if (status.config && status.config !== homeTable) stop(`Angelia uses the table ${status.config}, and this setup knows only ${homeTable}`);
  const checked = await readAsUser(homeTable);
  if (checked === null) stop(`${homeTable} cannot be read`);
  const facts = await readFacts(c, checked);
  if (facts.secrets) {
    problems.push(`the routing table has the secrets plugin already, set up by hand. Finish it with docs/linux-guide.md, or take it out: delete the block "secrets" under "plugins" in ${homeTable} ("angelia plugin disable" leaves it there), and "socket" under "turn_origin" when it names /run/angelia-origin. Then run: angelia accept`);
  }
  try {
    await checkAccepted(c, checked);
  } catch (err) {
    if (!(err instanceof NotReady)) throw err;
    problems.push(err.message);
  }
  if (problems.length > 0) throw new NotReady(asList(problems));
  ui.say('ok  this server has all that the setup needs');
  const needsBwrap = await sandboxNeedsHelp(c);
  if (o.check) {
    for (const l of plan({ profiles: 'the ones you choose', vault: 'a new vault, or a copy of your KeePass file', needsBwrap, version })) ui.say(l);
    ui.say('Nothing was changed (--check).');
    return;
  }

  // ---- 2. questions ----
  const chat = await askChat(ui, facts);
  await setUpTailscale({
    ui, run: sys, path: '', platform: 'linux', signal, linuxDirs: o.linuxDirs, note: testNote,
    send: async (text) => (await asUser('angelia', ['send', chat.chat, text], { timeoutMs: 60_000 })).code === 0,
  });
  const byName = new Map(facts.profiles.map((p) => [p.name, p]));
  const profiles = await askProfiles(ui, facts, chat, (name) => (byName.get(name).backend === 'claude-code' ? null : 'logins on a server need Claude Code and its sandbox'));
  const boxed = await askSandbox(ui, facts, profiles);
  if (needsBwrap && !await ui.yes('On this Ubuntu the sandbox of Claude Code does not start without one change: a copy of the program "bwrap" gets the right to make its own user spaces. This covers the WHOLE server: every Claude Code session on it uses the copy, and only the user "angelia" and root can run it. Does another user of this server run Claude Code in a sandbox? That one would stop working. May I make this change?')) {
    throw new Stopped('without the sandbox an agent could say yes in your place, so there are no logins on this server');
  }
  const vault = await askVault(c);
  try {
    const template = parseYamlLite(readFileSync(join(PACKAGE_ROOT, 'deploy/linux/policy.example.yaml'), 'utf8'));
    template.workspace_dirs = [`${who.home}/.angelia/workspace`];
    const policy = linuxPolicy({ template, owners: chat.owners, readOnly: vault.kind === 'existing', profiles });

    ui.say('');
    for (const l of plan({ profiles: profiles.map((p) => p.name).join(', '), vault: vault.text, needsBwrap, version })) ui.say(l);
    if (!await ui.yes('Go?')) throw new Stopped();

    // ---- 3. work, while the old service still runs ----
    const journal = Journal.start(backup, { now: now(), what: 'setup' });
    let edit;
    await runSteps({
      ui, journal, signal, undoRun,
      steps: [
        ['Chrome and the programs of the sandbox', () => installPackages(c)],
        ['Angelia in /usr, where only root can change it', () => installAngelia(c, version)],
        ...(needsBwrap ? [/** @type {[string, () => any]} */ (['the sandbox can start', () => helpSandbox(c, journal)])] : []),
        ['the rules', () => {
          journal.makeDir(P('/etc/angelia-secrets'), 0o750);
          journal.writeFile(P('/etc/angelia-secrets/policy.yaml'), policy, { mode: 0o640 });
        }],
        ['the routing table, now in /etc/angelia', async () => { edit = await writeEtcTable(c, journal, { facts, chat, boxed, checked }); }],
        ['the vault service and the login browser', () => installBroker(c, journal, vault)],
        ['the plugin', () => installPlugin(c, journal)],
        ['your profiles may reach the vault service, and ask for a login without a question of Claude Code first', () => openSockets(c, journal, profiles.map((p) => byName.get(p.name)))],
        ['accepted, and the profiles know the new rules', () => acceptAll(c, journal, { also: boxed, ...edit })],
        ['Tailscale lets the vault service show its form', () => setOperator(c, journal)],
        ['Playwright, for your agents', () => installPlaywright(c, journal)],
        ['Angelia', () => changeService(c, journal, status.pid)],
        ['your chat', () => proveOwner({ ui, signal, read: statusNow, ...(o.waitMs ? { everyMs: 50 } : {}) })],
      ],
    });
  } finally {
    vault.password?.fill(0);
  }
  lastWords(ui, profiles, vault.kind === 'existing', facts);
}

function plan({ profiles, vault, needsBwrap, version }) {
  return [
    'This is what the setup does:',
    `  1. Installs Google Chrome, the sandbox programs, and Angelia ${version} again in /usr. These stay after an --undo.`,
    `  2. Vault: ${vault}. It runs under a user of its own, which no agent can reach.`,
    `  3. Profiles that may ask for logins: ${profiles}. They run in the sandbox. You say yes to every login.`,
    `  4. ${needsBwrap ? 'Lets the sandbox start on this Ubuntu (for the whole server). ' : ''}Gives the vault service the right to use Tailscale.`,
    '  5. Moves the routing table to /etc/angelia/routing.yaml and starts Angelia as a system service.',
    'From then on only root can change the routing table. Things in a chat that write to it stop working, for example',
    'a new profile for a new chat, or /backend. The setup --undo takes it back.',
  ];
}

function lastWords(ui, profiles, existing, facts) {
  ui.say('');
  ui.say('Now you, by hand:');
  ui.say('  1. In your chat, send: /secret status   (it says if the vault is open)');
  ui.say(existing
    ? '  2. The vault is a read-only copy of your KeePass file. Later changes in your file do not come here.'
    : '  2. In your chat, send: /secret set Example login   (a form for your first login)');
  ui.say(`  3. IMPORTANT, and the setup cannot do it for you. In a chat of each of these profiles: ${profiles.map((p) => p.name).join(', ')}`);
  ui.say('     tell the agent to run this and to send you the full output, word for word:');
  ui.say(`\n${CHECK_2}\n`);
  ui.say(`     It must print "${USER}" and then FOUR errors, one for each command. "Permission denied" is a good error too. A token or a list`);
  ui.say('     of sessions, or a command without an error, means that the agent could say yes in your place:');
  ui.say('     then run "systemctl disable --now angelia-secrets-agent.socket angelia-secrets", and do not use logins.');
  ui.say('  4. Tell your agent: "To sign in to a site, run: angelia-secrets login <name of the entry> <address of the login page>".');
  sayHowToAnswer(ui, facts);
}

// ---- checks and questions ----

/** `what`: "is-active" or "is-enabled", of Angelia as a system service. */
const isUnit = async ({ sys }, what) => (await sys('/usr/bin/systemctl', [what, '--quiet', 'angelia.service'])).code === 0;
/** The same of Angelia as the service of its user. */
const isUserUnit = async ({ asUser }, what) => (await asUser('/usr/bin/systemctl', ['--user', what, '--quiet', 'angelia.service'])).code === 0;

/** Read by a node of the user: this runs the user's own Angelia, which root must not do. */
async function readFacts({ asUser, homeTable }, text) {
  const link = (await asUser('/bin/sh', ['-c', 'readlink -f "$(command -v angelia)"'])).out.trim();
  const at = link.endsWith('/dist/cli/cli.js') ? link.slice(0, -'/dist/cli/cli.js'.length) : null;
  if (!at) throw new NotReady('the program "angelia" is not where this setup expects it (installed with npm)');
  const r = await asUser('/usr/bin/node', ['--input-type=module', '-', 'facts', at, homeTable], {
    input: `globalThis.setupTable = ${JSON.stringify(text)};\n${readFileSync(new URL('table-tool.mjs', import.meta.url), 'utf8')}`,
  });
  try {
    if (r.code !== 0) throw new Error(lastLine(r));
    return JSON.parse(r.out);
  } catch (err) {
    throw new NotReady(`the routing table does not load: ${err.message}. Correct it first (angelia check-config)`);
  }
}

/**
 * Is each line of `text` accepted? Angelia looks at a copy that only root can change, so an agent cannot show it
 * another table than the one that the setup goes on with.
 */
async function checkAccepted({ ui, P, who, asUser, oldCli }, text) {
  const dir = mkdtempSync(P('/run/angelia-secrets-setup-'));
  let lines;
  try {
    const copy = join(dir, 'routing.yaml');
    writeFileWhole(copy, text, { mode: 0o640, uid: 0, gid: who.gid });
    if (process.getuid?.() === 0) chownSync(dir, 0, who.gid);
    chmodSync(dir, 0o750);
    ({ lines } = await angeliaCli((args, opts) => asUser('angelia', args, { ...opts, table: copy })).pending());
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  if (lines.length === 0) return;
  if ((await oldCli.pending()).lines.length === 0) {
    ui.say('The setup moves the routing table to another folder. There, this would be different from what you accepted:');
    for (const l of lines) ui.say(`  ${l}`);
    throw new NotReady('the routing table cannot move yet. Is it a path that starts at the folder of the table? Write it in full, from "/", then run: angelia accept ("nothing new" is a good answer). If it is anything else, a program changed the table at this moment: look at it first');
  }
  throw new NotReady(`the routing table has changes that you did not accept yet. As the user "${USER}", look at them with "angelia accept --check", then accept them or take them out`);
}

const named = (list) => list.map((p) => `${p.name} (${whyOpen(p)})`).join(', ');
const asList = (list) => (list.length === 1 ? list[0] : `${list.length} things are not ready:\n${list.map((x, i) => `  ${i + 1}. ${x}`).join('\n')}`);

/** @returns {Promise<string[]>} the profiles that get the sandbox */
async function askSandbox(ui, facts, profiles) {
  const chosen = new Set(profiles.map((p) => p.name));
  const off = facts.profiles.filter((p) => chosen.has(p.name) && !isBoxed(p));
  if (off.length > 0) {
    ui.say(`An agent with logins has to run in a sandbox, or it could say yes in your place. These do not, or not strictly enough: ${named(off)}.`);
    if (!await ui.yes('Turn the sandbox on for these profiles? Their agents then edit files without a question, ask before other commands, and reach only their own folders.')) {
      throw new Stopped('without the sandbox there are no logins on this server');
    }
  }
  const others = facts.profiles.filter((p) => !chosen.has(p.name) && !isBoxed(p));
  const can = others.filter((p) => p.backend === 'claude-code');
  const cannot = others.filter((p) => p.backend !== 'claude-code');
  let more = [];
  if (can.length > 0) {
    ui.say(`All agents run as one user, so an agent without a strict sandbox could also say yes in your place, in any profile. Here: ${named(can)}.`);
    if (await ui.yes('Turn the sandbox on for these too?')) more = can;
  }
  const left = [...(more.length > 0 ? [] : can), ...cannot];
  if (left.length > 0) ui.say(`Note: your yes is only as strong as these profiles without a strict sandbox: ${named(left)}.`);
  return [...off, ...more].map((p) => p.name);
}

/** Does this Ubuntu keep bwrap back, with no other bwrap named for Claude Code? */
async function sandboxNeedsHelp({ P }) {
  const flag = P('/proc/sys/kernel/apparmor_restrict_unprivileged_userns');
  if (!existsSync(flag) || readFileSync(flag, 'utf8').trim() !== '1') return false;
  return !readManaged(P(MANAGED))?.sandbox?.bwrapPath;
}

function readManaged(path) {
  if (!existsSync(path)) return null;
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new NotReady(`${MANAGED} is not JSON; correct it first`);
  }
}

async function askVault({ ui, P }) {
  if (hasVault(P)) {
    ui.say('There is already a vault of an earlier setup in /var/lib/angelia-secrets. The setup uses it again.');
    return { kind: 'again', password: null, text: 'the vault of your earlier setup, in /var/lib/angelia-secrets' };
  }
  const kind = await ui.choose('Where are your passwords?', ['In a new vault that the setup makes', 'In a KeePass file that I have (the server gets a read-only copy)']);
  if (kind === 0) return { kind: 'new', password: null, text: 'a new vault in /var/lib/angelia-secrets. A backup needs both files: vault.kdbx and vault.key' };
  ui.say('Copy the file to this server first (for example with scp).');
  const path = draggedPath(await ui.line('Path of the KeePass file on this server: '), '/root');
  const st = path.startsWith('/') ? lstatSync(path, { throwIfNoEntry: false }) : undefined;
  if (!st?.isFile()) throw new NotReady(`there is no plain file ${path}`);
  const bytes = readFileSync(path);
  if (bytes.length < 12 || bytes.readUInt32LE(0) !== 0x9aa2d903 || bytes.readUInt16LE(10) !== 4) throw new NotReady(`${path} is not a KeePass file of the format KDBX 4. Save it as KDBX 4 in your KeePass app first`);
  // Opened from a copy that only root can see, so the owner's file and its mode stay as they are.
  const dir = mkdtempSync(P('/run/angelia-secrets-setup-'));
  try {
    const copy = join(dir, 'vault.kdbx');
    writeFileWhole(copy, bytes);
    const v = new KdbxVault(copy, { readOnly: true });
    const password = await askOldPassword(ui, async (pw) => {
      await v.open(pw);
      v.lock();
      if (!isPlainText(pw)) throw new Error('its password has control characters');
    });
    return { kind: 'existing', password, bytes, text: `a read-only copy of ${path}, in /var/lib/angelia-secrets. Its password is kept there too, so that the vault opens by itself` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---- the steps ----

async function installPackages({ P, sys, must }) {
  const need = [];
  if (!existsSync(P('/usr/bin/bwrap'))) need.push('bubblewrap');
  if (!existsSync(P('/usr/bin/socat'))) need.push('socat');
  if ((await sys('/usr/bin/dpkg', ['-s', 'python3-venv'])).code !== 0) need.push('python3-venv');
  const chrome = !existsSync(P('/opt/google/chrome/chrome'));
  if (need.length === 0 && !chrome) return;
  await must('/usr/bin/apt-get', ['update'], { timeoutMs: LONG });
  if (need.length > 0) await must('/usr/bin/apt-get', ['install', '-y', ...need], { timeoutMs: LONG });
  if (!chrome) return;
  const dir = mkdtempSync(P('/var/tmp/angelia-secrets-chrome-'));
  try {
    chmodSync(dir, 0o755); // apt reads the file as its own user
    const deb = join(dir, 'google-chrome.deb');
    await must('/usr/bin/curl', ['-fsSL', '--proto', '=https', '-o', deb, CHROME_DEB], { timeoutMs: LONG });
    // Chrome's own dependencies hold every library that it links, and fonts. The recommended packages are for a
    // desktop (X tools, Mesa drivers, Perl), and the login browser runs headless and without a GPU.
    await must('/usr/bin/apt-get', ['install', '-y', '--no-install-recommends', deb], { timeoutMs: LONG });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function installAngelia({ P, must }, version) {
  if (existsSync(P('/usr/bin/angelia')) && packageOf(P('/usr/bin/angelia'))?.version === version) return;
  await must('/usr/bin/npm', ['install', '-g', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', '/usr', `angelia-gateway@${version}`], { timeoutMs: LONG });
}

/** Angelia's docs/linux-server.md, "sandbox: true on Ubuntu": a copy of bwrap under an AppArmor profile of its own. */
async function helpSandbox({ P, must, asUser, who }, journal) {
  journal.makeDir(dirname(P(BWRAP)), 0o755);
  journal.writeFile(P(BWRAP), readFileSync(P('/usr/bin/bwrap')), { mode: 0o750, uid: 0, gid: who.gid });
  journal.writeFile(P(APPARMOR), `abi <abi/4.0>,\ninclude <tunables/global>\nprofile claude-bwrap ${BWRAP} flags=(unconfined) {\n  userns,\n}\n`, { mode: 0o644 });
  journal.add({ op: 'apparmor' });
  await must('/usr/sbin/apparmor_parser', ['-r', APPARMOR]);
  journal.writeFile(P('/etc/apt/apt.conf.d/99claude-bwrap'), `DPkg::Post-Invoke { "[ -x /usr/bin/bwrap ] && install -m 750 -o root -g ${USER} /usr/bin/bwrap ${BWRAP} || true"; };\n`, { mode: 0o644 });
  const managed = readManaged(P(MANAGED)) ?? {};
  managed.sandbox = { ...managed.sandbox, bwrapPath: BWRAP };
  journal.makeDir(dirname(P(MANAGED)), 0o755);
  journal.writeFile(P(MANAGED), `${JSON.stringify(managed, null, 2)}\n`, { mode: 0o644 });
  const r = await asUser(BWRAP, ['--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--unshare-all', 'echo', 'ok']);
  if (r.out.trim() !== 'ok') throw new Error(`the sandbox still does not start: ${lastLine(r)}`);
}

/** Only the YAML parser of the Angelia in /usr, which root owns. */
const yamlOf = (P) => {
  const pkg = packageOf(P('/usr/bin/angelia'));
  if (!pkg) throw new Error('/usr/bin/angelia is not Angelia');
  return createRequire(join(pkg.root, 'package.json'))('yaml');
};

async function writeEtcTable({ P, readAsUser, asUser, homeTable, etcTable, who }, journal, { facts, chat, boxed, checked }) {
  const text = await readAsUser(homeTable);
  if (text === null) throw new Error(`${homeTable} cannot be read`);
  if (text !== checked) throw new Error(`${homeTable} was changed while the setup ran. Look at the change (angelia accept --check), then run the setup again`);
  const yaml = yamlOf(P);
  const raw = yaml.parse(text);
  const changes = [];
  for (const p of facts.profiles) {
    const at = (k) => ['profiles', p.name, k];
    const cwd = raw.profiles?.[p.name]?.cwd;
    // Relative to the table, or left out: the table moves, the folder does not.
    if (typeof cwd !== 'string' || !/^[~/]/.test(cwd)) changes.push({ set: at('cwd'), value: p.cwd });
    if (boxed.includes(p.name)) changes.push({ set: at('sandbox'), value: true }, { set: at('permission_mode'), value: 'acceptEdits' });
    if (!p.bin) {
      // The service does not look in the home, where an agent could put a program.
      const bin = (await asUser('/bin/sh', ['-c', `command -v ${PROGRAMS[p.backend] ?? 'claude'}`])).out.trim();
      if (bin.startsWith(`${who.home}/`)) changes.push({ set: at('bin'), value: bin });
    }
  }
  // Without a block "turn_origin", Angelia takes "owners" of the table for it. The setup writes that block, so it keeps them.
  // The ids come from Angelia with their app in front; each one has to be in the checked text itself.
  const isListed = (id) => raw.owners.some((o) => String(o) === id || String(o) === id.slice(id.indexOf(':') + 1));
  const byDefault = raw.turn_origin?.owners === undefined && Array.isArray(raw.owners) && facts.originOwners.every(isListed) ? facts.originOwners : [];
  for (const owner of new Set([...byDefault, ...chat.owners])) changes.push({ add: ['turn_origin', 'owners'], value: owner });
  changes.push(
    { set: ['turn_origin', 'socket'], value: { path: '/run/angelia-origin/turn-origin.sock', group: 'angelia-origin' } },
    { set: ['plugins', PLUGIN_ID], value: { enabled: true, config: { mode: 'broker', agent_socket: '/run/angelia-secrets/agent.sock', approval_chat: chat.chat, owners: chat.owners } } },
  );
  journal.makeDir(dirname(P(etcTable)), 0o755);
  const table = editTable(yaml, text, changes);
  const now = yaml.parse(table);
  // For an undo: what the table in the home has, with the values that a role or a default gives.
  const was = structuredClone(raw);
  if (byDefault.length > 0) was.turn_origin = { ...raw.turn_origin, owners: [...byDefault] };
  const known = structuredClone(was);
  for (const p of facts.profiles.filter((x) => boxed.includes(x.name))) {
    was.profiles[p.name].sandbox ??= p.sandbox;
    was.profiles[p.name].permission_mode ??= p.mode;
  }
  Object.assign(journal.data, { homeTable: sha256(text), tables: { was, now } });
  journal.writeFile(P(etcTable), table, { mode: 0o640, uid: 0, gid: who.gid });
  return {
    ours: either(linesOf(raw, now), linesOf(known, now)),
    unchanged: () => {
      if (readFileSync(P(etcTable), 'utf8') !== table) throw new Error(`${etcTable} was changed while the setup ran. Look at the change, then run the setup again`);
    },
  };
}

const either = (a, b) => (line) => a(line) || b(line);

const unitFile = (u) => `/etc/systemd/system/${u}`;
const INSTALLED = [
  '/usr/local/bin/angelia-secrets', '/usr/local/bin/angelia-secrets-admin', '/usr/local/sbin/angelia-daemon', '/etc/tmpfiles.d/angelia-secrets.conf',
  '/etc/angelia-secrets/angelia-daemon.service.example', ...['angelia.service', ...BROKER_UNITS, ...LOGIN_UNITS].map(unitFile),
];

/** @param {any} c @param {Journal} journal @param {any} vault null: a later run @param {{ login?: boolean }} [opts] login: with the login browser */
async function installBroker({ P, must, sys }, journal, vault, { login = true } = {}) {
  for (const p of INSTALLED) journal.keepFile(P(p));
  journal.keepTree(P('/opt/angelia-secrets'));
  for (const d of ['/etc/angelia-secrets', '/etc/angelia-secrets/scripts']) if (!existsSync(P(d))) journal.add({ op: 'dir', path: P(d) });
  // Undone in the other order: the services stop before the vault goes.
  const state = vault && vault.kind !== 'again' ? journal.add({ op: 'state', path: P(VAULT), copy: vault.kind === 'existing', sha256: null }) : null;
  journal.add({ op: 'units', had: !vault, login });
  const install = (...more) => must('/bin/bash', [join(PACKAGE_ROOT, 'deploy/install-broker.sh'), '--source', PACKAGE_ROOT, ...(login ? ['--login-browser'] : []), '--daemon', ...more], { timeoutMs: LONG });
  if (vault?.kind === 'existing') {
    // The accounts and folders first; the service starts when its vault is in place.
    await install();
    const id = async (flag) => Number((await must('/usr/bin/id', [flag, BROKER])).trim());
    const as = { mode: 0o600, uid: await id('-u'), gid: await id('-g') };
    writeFileWhole(P(`${VAULT}/vault.kdbx`), vault.bytes, as);
    writeFileWhole(P(`${VAULT}/vault.key`), vault.password, as);
  }
  await install('--enable');
  if (!vault) return;
  for (let n = 0; n < 60; n++) {
    const r = await sys(P('/usr/local/bin/angelia-secrets-admin'), ['status']);
    if (r.code === 0 && /"unlocked":\s*true/.test(r.out)) {
      if (state) {
        state.sha256 = sha256(readFileSync(P(`${VAULT}/vault.kdbx`)));
        journal.save();
      }
      return;
    }
    await new Promise((resolve) => { setTimeout(resolve, n < 3 ? 100 : 1000); });
  }
  throw new Error('the vault service did not open its vault. Look at: journalctl -u angelia-secrets');
}

async function installPlugin({ P, who, asUser, newCli }, journal) {
  const dest = `${who.home}/.angelia/plugins/${PLUGIN_ID}`;
  const old = `${who.home}/.angelia/secrets-plugin-before-setup`;
  journal.add({ op: 'userplugin', dest, old });
  const kept = await asUser('/bin/sh', ['-c', 'rm -rf "$2"; [ ! -e "$1" ] || cp -a "$1" "$2"', 'sh', dest, old]);
  if (kept.code !== 0) throw new Error(`the plugin of before cannot be kept: ${lastLine(kept)}`);
  // The user has to read it, and only root may change it on the way.
  const stage = mkdtempSync(P('/var/tmp/angelia-secrets-plugin-'));
  try {
    copyItems(payloadItems(), stage, { open: true });
    await newCli.must(['plugin', 'install', stage, '--name', PLUGIN_ID, '--force'], { timeoutMs: 180_000 });
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

/**
 * Claude Code then runs this one command without its own question: the owner says yes to the login itself, and two
 * questions for one login teach a person to say yes without reading. A chain, a pipe, a redirection, $(...) or a
 * variable before it still asks (tried with Claude Code 2.1.329).
 */
const LOGIN_RULE = 'Bash(angelia-secrets login *)';

/** The sandbox stops commands from opening a socket; a profile with logins needs it. And LOGIN_RULE. */
async function openSockets({ readAsUser, writeAsUser }, journal, profiles) {
  for (const p of profiles) {
    const path = join(p.cwd, '.claude/settings.json');
    const before = await readAsUser(path);
    let doc;
    try {
      doc = JSON.parse(before ?? '{}');
    } catch {
      throw new Error(`${path} is not JSON; correct it first`);
    }
    const open = doc.sandbox?.network?.allowAllUnixSockets !== true;
    const rule = !doc.permissions?.allow?.includes(LOGIN_RULE);
    if (!open && !rule) continue;
    if (open) doc.sandbox = { ...doc.sandbox, network: { ...doc.sandbox?.network, allowAllUnixSockets: true } };
    if (rule) doc.permissions = { ...doc.permissions, allow: [...(doc.permissions?.allow ?? []), LOGIN_RULE] };
    journal.add({ op: 'sockets', path, made: before === null, open, rule });
    await writeAsUser(path, `${JSON.stringify(doc, null, 2)}\n`);
  }
}

async function acceptAll({ newCli }, journal, { also = [], ours = undefined, unchanged = undefined } = {}) {
  // Only a table that does not load is an error here. Before the accept, check-config also warns that the plugin
  // is not loaded, or "failed to load": that is normal, and the accept is the step that is missing.
  await newCli.must(['check-config']);
  const op = journal.add({ op: 'accept', compiled: [] });
  await newCli.acceptOurs(ours, unchanged);
  await newCli.compile({ also, before: (names) => { op.compiled = names; journal.save(); } });
}

async function setOperator({ must }, journal) {
  const prefs = JSON.parse(await must('/usr/bin/tailscale', ['debug', 'prefs']));
  const old = typeof prefs.OperatorUser === 'string' ? prefs.OperatorUser : '';
  if (old === BROKER) return;
  journal.add({ op: 'operator', old });
  await must('/usr/bin/tailscale', ['set', `--operator=${BROKER}`]);
}

async function installPlaywright({ P, must, asUser, who }, journal) {
  const dir = `${who.home}/playwright`;
  if ((await asUser('/usr/bin/test', ['-e', dir])).code === 0) return;
  journal.add({ op: 'playwright', path: dir });
  const daemon = P('/usr/local/sbin/angelia-daemon');
  await must(daemon, ['run', '/usr/bin/python3', '-m', 'venv', dir], { timeoutMs: LONG });
  await must(daemon, ['run', `${dir}/bin/pip`, 'install', '--require-hashes', '--no-deps', '--only-binary', ':all:', '-r', PLAYWRIGHT], { timeoutMs: LONG });
}

async function changeService(c, journal, oldPid) {
  const { o, ui, P, must, statusNow } = c;
  if (!await ui.yes('Change to the new service now? It ends the answers that your agents write at this moment. With "no", I put everything back.')) throw new Stopped();
  journal.add({ op: 'service', user: await isUserUnit(c, 'is-active') });
  await must(P('/usr/local/sbin/angelia-daemon'), ['on'], { timeoutMs: 180_000 });
  await waitForPluginNow({ o, statusNow, oldPid });
  return 'Angelia runs as a system service, with the plugin, and the vault is open';
}

async function waitForPluginNow({ o, statusNow, oldPid }) {
  let last = await statusNow();
  const timer = setInterval(async () => { last = await statusNow(); }, o.waitMs ? 50 : 1000);
  try {
    if (!await waitForPlugin({ read: () => last, oldPid, wantOpen: true, ...(o.waitMs ? { timeoutMs: o.waitMs, everyMs: 50 } : {}) })) throw new Error('the vault is not open. Look at: journalctl -u angelia-secrets');
  } finally {
    clearInterval(timer);
  }
}

// ---- the undo ----

/** @param {any} c @param {{ cli: any, accept: (journal: Journal) => Promise<any> }} back the Angelia whose table counts after the undo */
function undoPlan(c, { cli, accept }) {
  const { P, sys, must, asUser, readAsUser, writeAsUser, homeTable, etcTable } = c;
  const find = (journal, name) => journal.data.ops.find((x) => x.op === name);
  /** Is the vault worth keeping: does it hold more than the setup made? */
  const isUsed = (op) => {
    const file = join(op.path, 'vault.kdbx');
    return !op.copy && op.sha256 && existsSync(file) && sha256(readFileSync(file)) !== op.sha256;
  };
  const quiet = async (cmd, args) => { await sys(cmd, args, { timeoutMs: 180_000 }); };
  return {
    handlers: {
      service: async () => {
        const daemon = P('/usr/local/sbin/angelia-daemon');
        if (existsSync(daemon)) {
          await must(daemon, ['off'], { timeoutMs: 180_000 });
          return;
        }
        // An earlier try took this program away: the same without it.
        await quiet('/usr/bin/systemctl', ['disable', '--now', 'angelia.service']);
        await quiet('/usr/bin/systemctl', ['stop', 'angelia.service']);
        if ((await sys('/usr/bin/systemctl', ['is-active', '--quiet', 'angelia.service'])).code === 0) throw new Error('the service "angelia" does not stop. Look at: systemctl status angelia');
        const noted = P('/etc/angelia/user-units');
        const units = existsSync(noted) ? readFileSync(noted, 'utf8').split('\n').filter((u) => /^angelia[\w@.-]*\.(?:service|timer)$/.test(u)) : [];
        for (const u of units) await asUser('/usr/bin/systemctl', ['--user', 'enable', '--now', u], { timeoutMs: 180_000 });
        rmSync(noted, { force: true });
      },
      playwright: async ({ path }) => { await asUser('/usr/bin/rm', ['-rf', path]); },
      operator: async ({ old }) => { await must('/usr/bin/tailscale', ['set', `--operator=${old}`]); },
      // An older journal has only the socket.
      sockets: async ({ path, made, open = true, rule = false }) => {
        const text = await readAsUser(path);
        if (text === null) return;
        const doc = JSON.parse(text);
        if (rule && Array.isArray(doc.permissions?.allow)) {
          doc.permissions.allow = doc.permissions.allow.filter((x) => x !== LOGIN_RULE);
          if (doc.permissions.allow.length === 0) delete doc.permissions.allow;
          if (Object.keys(doc.permissions).length === 0) delete doc.permissions;
        }
        if (open) delete doc.sandbox?.network?.allowAllUnixSockets;
        if (doc.sandbox?.network && Object.keys(doc.sandbox.network).length === 0) delete doc.sandbox.network;
        if (doc.sandbox && Object.keys(doc.sandbox).length === 0) delete doc.sandbox;
        if (made && Object.keys(doc).length === 0) await asUser('/bin/sh', ['-c', 'rm -f "$1"; rmdir "$(dirname "$1")" 2> /dev/null || true', 'sh', path]);
        else await writeAsUser(path, `${JSON.stringify(doc, null, 2)}\n`);
      },
      userplugin: async ({ dest, old }) => {
        const r = await asUser('/bin/sh', ['-c', 'rm -rf "$1"; if [ -e "$2" ]; then mv "$2" "$1"; else rmdir "$(dirname "$1")" 2> /dev/null || true; fi', 'sh', dest, old]);
        if (r.code !== 0) throw new Error(lastLine(r));
      },
      state: (op) => {
        if (isUsed(op)) return `The vault has logins in it, so it stays, with its key: ${op.path}`;
        rmSync(op.path, { recursive: true, force: true });
        return null;
      },
      units: async ({ had }) => {
        if (had) return;
        await quiet('/usr/bin/systemctl', ['disable', '--now', ...LOGIN_UNITS, ...BROKER_UNITS]);
      },
      apparmor: () => quiet('/usr/sbin/apparmor_parser', ['-R', APPARMOR]),
    },
    aside: {
      [P(etcTable)]: (kept) => `You changed the routing table after the setup, so it is kept as ${kept}. Angelia uses ${homeTable} again, without those changes. `
        + `To keep them, copy them by hand from the one file to the other (not the blocks "turn_origin" and "plugins"). Then, as the user "${USER}": angelia accept && angelia restart`,
      [P(POLICY)]: (kept) => `You changed the rules after the setup, so they are kept as ${kept}. A new setup writes new rules; copy your changes into them by hand`,
    },
    settle: async (journal) => {
      const units = find(journal, 'units');
      if (units) await must('/usr/bin/systemctl', ['daemon-reload']);
      if (units?.had) await quiet('/usr/bin/systemctl', ['try-restart', 'angelia-secrets.service', ...(units.login === false ? [] : ['angelia-login-browser.service'])]);
      return find(journal, 'accept') ? accept(journal) : null;
    },
    after: async (journal) => {
      const accepted = find(journal, 'accept');
      if (accepted && !journal.data.unaccepted) await cli.compile({ also: accepted.compiled });
      const service = find(journal, 'service');
      // Only a service that ran before: else this would be a second daemon. An older journal does not say it.
      if (service && (service.user ?? (await isUserUnit(c, 'is-active') || await isUserUnit(c, 'is-enabled')))) await asUser('/usr/bin/systemctl', ['--user', 'restart', 'angelia'], { timeoutMs: 180_000 });
      if (find(journal, 'restart')) await must('/usr/bin/systemctl', ['restart', 'angelia'], { timeoutMs: 180_000 });
    },
  };
}

// ---- a second run ----

const BROKER_ITEMS = ['package.json', 'bin', 'src', 'vendor', 'deploy/linux'];

async function updateLinux({ c, backup, undoRun, now, signal }) {
  const { o, ui, P, must, sys, who, etcTable, statusNow } = c;
  const entry = yamlOf(P).parse(readFileSync(P(etcTable), 'utf8'))?.plugins?.[PLUGIN_ID];
  if (!entry) throw new NotReady(`${etcTable} has no secrets plugin: a setup by hand is not finished. Go on at step 3 of docs/linux-guide.md`);
  if (entry === false || entry.enabled === false) throw new NotReady(`the secrets plugin is turned off in ${etcTable}. Turn it on, then run the setup again`);
  const running = await sys('/usr/bin/systemctl', ['is-active', '--quiet', 'angelia.service']);
  if (running.code !== 0) throw new NotReady('the service "angelia" does not run. Look at: systemctl status angelia');
  const oldVault = oldPolicyNote(P);
  if (oldVault) ui.say(oldVault);
  const items = payloadItems();
  // The owner took it away (install-broker.sh --uninstall-login-browser), so it does not come back by itself.
  const login = LOGIN_UNITS.some((u) => existsSync(P(unitFile(u))));
  const wanted = INSTALLED.filter((p) => login || !LOGIN_UNITS.some((u) => p === unitFile(u)));
  if (!login) ui.say('The login browser was removed from this server, so it stays away. To have it again: deploy/install-broker.sh --login-browser --daemon --enable');
  const brokerOld = itemsHash(P('/opt/angelia-secrets'), BROKER_ITEMS) !== itemsHash(PACKAGE_ROOT, BROKER_ITEMS) || wanted.some((p) => !existsSync(P(p)));
  const brokerText = login ? 'the vault service and the login browser' : 'the vault service';
  const pluginOld = itemsHash(`${who.home}/.angelia/plugins/${PLUGIN_ID}`, items) !== itemsHash(PACKAGE_ROOT, items);
  if (!brokerOld && !pluginOld) {
    ui.say('Already set up, nothing changed.');
    return;
  }
  ui.say(`Secrets is set up. This run renews: ${[brokerOld && brokerText, pluginOld && 'the plugin'].filter(Boolean).join(', ')}. Your rules, your vault and the routing table stay as they are.`);
  if (o.check) {
    ui.say('Nothing was changed (--check).');
    return;
  }
  if ((await c.newCli.pending()).lines.some((l) => !isPluginCode(l))) throw new NotReady('the routing table has changes that you did not accept yet: angelia-daemon run angelia accept --check');
  if (!await ui.yes('Go? It ends the answers that your agents write at this moment.')) throw new Stopped();
  const before = await statusNow();
  const journal = Journal.start(backup, { now: now(), what: 'update' });
  await runSteps({
    ui, journal, signal, undoRun,
    steps: [
      ...(brokerOld ? [/** @type {[string, () => any]} */ ([brokerText, () => installBroker(c, journal, null, { login })])] : []),
      ...(pluginOld ? [/** @type {[string, () => any]} */ (['the plugin', () => installPlugin(c, journal)])] : []),
      ['accepted, and the profiles know the new rules', () => acceptAll(c, journal)],
      ['Angelia runs with the new code', async () => {
        journal.add({ op: 'restart' });
        await must('/usr/bin/systemctl', ['restart', 'angelia'], { timeoutMs: 180_000 });
        await waitForPluginNow({ o, statusNow, oldPid: before?.pid });
      }],
    ],
  });
  ui.say('Do the check of the sandbox again in a chat of each profile with logins (docs/setup.md, "Check the sandbox").');
}

