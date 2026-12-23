// The setup on a Mac: everything runs as the one user, without root (Mode A).

import { existsSync, lstatSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { createVaultFromPolicy } from '../broker/storage/factory.mjs';
import { KdbxVault } from '../broker/storage/kdbx.mjs';
import { serializePolicyDoc } from '../broker/policy-edit.mjs';
import { isChromeLoginText } from '../broker/login-script.mjs';
import { parseAndValidatePolicy } from '../broker/policy.mjs';
import { parseYamlLite } from '../broker/yaml-lite.mjs';
import { checkSecretsConfig } from '../plugin/checks.mjs';
import { KEYCHAIN_SERVICE, chatItem, createKeychain, isPlainText, sameItem } from '../shared/keychain.mjs';
import { MIN_ANGELIA, MIN_NODE, PLUGIN_ID, angeliaCli, isAlive, packageOf, readStatus, waitForPlugin } from './angelia.mjs';
import { linesOf } from './accept-lines.mjs';
import { NotReady, acceptOnUndo, askChat, askNewPassword, askOldPassword, askProfiles, draggedPath, finishOldRun, runSteps, sayHowToAnswer, proveOwner, undoLast } from './common.mjs';
import { Stopped } from './ask.mjs';
import { BROKER_REFS, buildChromeLogin } from './chrome-login.mjs';
import { Journal, sha256, undo } from './journal.mjs';
import { oldVaultNote } from './old-vault.mjs';
import { COMMAND_ITEMS, PACKAGE_ROOT, copyItems, itemsHash, payloadItems } from './payload.mjs';
import { openOnMac } from './people.mjs';
import { macPolicy } from './policies.mjs';
import { findProgram, versionAtLeast } from './run.mjs';
import { editTable, loadAngelia, tableFacts } from './table-tool.mjs';
import { removeOldTest, setUpTailscale } from './tailscale.mjs';

/** HOME: the tool finds the login Keychain through it. */
const clean = (home) => ({ PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: home });
const CHANGED = 'the routing table was changed while the setup ran. Look at the change (angelia accept --check), then run the setup again';
const sh = (s) => `'${s.replaceAll("'", "'\\''")}'`;

/**
 * @param {{ ui: any, run: any, env: Record<string, string | undefined>, home: string, uid: number, node?: { version: string, path: string },
 *   signal?: AbortSignal, now?: () => Date, check?: boolean, undoOnly?: boolean, security?: string, xcodeSelect?: string,
 *   chromeApps?: string[], kdf?: any, waitMs?: number }} o
 */
export async function setUpMac(o) {
  const {
    ui, run, env, home, uid, signal, node = { version: process.versions.node, path: process.execPath }, now = () => new Date(),
    security = '/usr/bin/security', xcodeSelect = '/usr/bin/xcode-select',
    chromeApps = ['/Applications/Google Chrome.app', join(home, 'Applications/Google Chrome.app')],
  } = o;
  const stateDir = env.ANGELIA_STATE_DIR || join(home, '.angelia');
  const base = join(stateDir, 'secrets');
  const at = {
    base,
    backup: join(base, 'backup'),
    policy: join(base, 'policy.yaml'),
    vaultDir: join(base, 'vault'),
    vault: join(base, 'vault', 'vault.kdbx'),
    script: join(base, 'actions', 'chrome_login.py'),
    plugin: join(stateDir, 'plugins', PLUGIN_ID),
    command: join(home, '.local', 'share', 'angelia-secrets'),
    link: join(home, '.local', 'bin', 'angelia-secrets'),
  };

  // ---- 1. checks: nothing is changed here ----
  if (uid === 0) throw new NotReady('run the setup as yourself, without sudo');
  if (!versionAtLeast(node.version, MIN_NODE)) throw new NotReady(`the setup needs Node ${MIN_NODE} or newer (this is ${node.version})`);
  const program = findProgram('angelia', env.PATH, [join(home, '.local/bin'), '/opt/homebrew/bin', '/usr/local/bin']);
  const pkg = program ? packageOf(program) : null;
  if (!program || !pkg) throw new NotReady('Angelia is not installed. Install and set it up first: https://useangelia.com');
  if (!versionAtLeast(pkg.version, MIN_ANGELIA)) throw new NotReady(`Angelia ${pkg.version} is too old. Run: angelia update`);
  const status = readStatus(stateDir);
  if (!status || !isAlive(Number(status.pid))) throw new NotReady('Angelia does not run. Start it first: angelia restart');
  if (!versionAtLeast(status.node, MIN_NODE)) {
    throw new NotReady(`Angelia runs with Node ${status.node ?? '(unknown)'}, and the plugin needs ${MIN_NODE} or newer. Install a newer Node, then run: angelia service install`);
  }
  const table = env.ANGELIA_CONFIG || status.config || join(stateDir, 'workspace', 'routing.yaml');
  const cli = angeliaCli((args, opts) => run(program, args, { env: { ...env, ANGELIA_CONFIG: table }, ...opts }));
  const angelia = await loadAngelia(pkg.root);
  const keychain = createKeychain({
    timeoutMs: 30_000,
    // Its own output is not passed on: it could repeat the line with the password.
    run: async (args, { input, timeoutMs }) => {
      const r = await run(security, args, { ...(input ? { input } : {}), env: clean(home), timeoutMs });
      return { code: r.code, stdout: Buffer.from(r.out), timedOut: false };
    },
  });
  const did = (journal, name) => journal.data.ops.some((x) => x.op === name);
  const accepting = acceptOnUndo({
    ui, cli, table,
    ours: (journal) => {
      const op = journal.data.ops.find((x) => x.op === 'table');
      return op ? linesOf(angelia.yaml.parse(editTable(angelia.yaml, op.before, op.changes)), angelia.yaml.parse(op.before)) : () => false;
    },
  });
  const undoRun = async (j) => {
    await addChatItems(j, { keychain, policy: at.policy });
    return undoAll(j);
  };
  const undoAll = (j) => undo(j, {
    handlers: { vault: undoVault, keychain: (op, ctx) => undoKeychain(op, ctx, keychain), table: (op) => undoTable(op, angelia) },
    settle: accepting.settle,
    // Angelia's rules name what is in its folder, so they are written when the setup's own folder is gone.
    after: async (journal) => {
      const accept = journal.data.ops.find((x) => x.op === 'accept');
      if (accept && !journal.data.unaccepted) await cli.compile({ also: accept.compiled });
      if (did(journal, 'restart')) await cli.must(['restart'], { timeoutMs: 180_000 });
    },
  });
  const testNote = join(stateDir, 'secrets-setup.phone-test');
  if (!o.check) await removeOldTest({ run, path: env.PATH ?? '', platform: 'darwin', note: testNote });
  if (!o.check) await finishOldRun(ui, at.backup, undoRun, accepting.ask);
  if (o.undoOnly) return undoLast(ui, at.backup, undoRun, accepting.ask);

  // Read once: the questions, the edit and the lines that the setup accepts all come from this text.
  const checked = readFileSync(table, 'utf8');
  const facts = readFacts(angelia, table, checked);
  const waiting = await cli.pending();
  if (waiting.lines.length > 0) throw new NotReady('the routing table has changes that you did not accept yet. Look at them with "angelia accept --check", then accept them or take them out');
  if (!chromeApps.some((p) => existsSync(p))) throw new NotReady('Google Chrome is not installed: https://www.google.com/chrome/');
  if ((await run(xcodeSelect, ['-p'], { env: clean(home) })).code !== 0) throw new NotReady('the login script needs Apple\'s Python. Run: xcode-select --install');

  const script = buildChromeLogin();
  if (facts.secrets) return updateMac({ o, at, cli, facts, script, undoRun, now, status, stateDir, node });
  if (existsSync(at.policy)) throw new NotReady(`there is a policy at ${at.policy}, but the routing table has no secrets plugin. Move the file away, or put the plugin back`);
  ui.say('ok  this Mac has all that the setup needs');
  const open = openOnMac(facts);
  if (o.check) {
    for (const l of plan({ at, vault: 'a new vault, or your KeePass file', profiles: 'the ones you choose', autoOpen: false, drop: 'tailscale', open, all: facts.profiles.length })) ui.say(l);
    ui.say('Nothing was changed (--check).');
    return;
  }

  // ---- 2. questions ----
  const chat = await askChat(ui, facts);
  const drop = await setUpTailscale({
    ui, run, path: env.PATH ?? '', platform: 'darwin', signal, note: testNote,
    send: async (text) => (await run(program, ['send', chat.chat, text], { env: { ...env, ANGELIA_CONFIG: table }, timeoutMs: 60_000 })).code === 0,
  });
  const profiles = await askProfiles(ui, facts, chat);
  const vault = await askVault({ ui, at, home, o, workspace: join(stateDir, 'workspace') });
  try {
    const autoOpen = await ui.yes('Open the vault by itself after a restart? Then every program of your Mac user can read the password, and with it the whole vault, without asking you. That includes the shell commands of your agents, also in a sandbox. With "no", you type it in a form after each restart.', false);
    const item = autoOpen ? { service: KEYCHAIN_SERVICE, account: `vault-${now().getTime().toString(36)}` } : null;
    const policy = macPolicy({
      owners: chat.owners, vaultPath: vault.path, readOnly: vault.kind === 'existing', keychain: item, script: at.script, scriptSha: sha256(script),
      drop, workspace: join(stateDir, 'workspace'), profiles,
    });
    const config = { mode: 'local', policy_path: at.policy, approval_chat: chat.chat, owners: chat.owners };
    const changes = [
      ...[at.base, ...(vault.kind === 'existing' ? [dirname(vault.path)] : [])].map((p) => ({ add: ['defaults', 'private_paths'], value: p })),
      { set: ['plugins', PLUGIN_ID], value: { enabled: true, config } },
    ];
    const edited = await checkTable({ angelia, table, checked, changes, stateDir, config, policy });

    ui.say('');
    for (const l of plan({ at, vault: vault.text, profiles: profiles.map((p) => p.name).join(', '), autoOpen, drop, open, all: facts.profiles.length })) ui.say(l);
    if (!await ui.yes('Go?')) throw new Stopped();

    // ---- 3. work ----
    const journal = Journal.start(at.backup, { now: now(), what: 'setup' });
    await runSteps({
      ui, journal, signal, undoRun,
      steps: [
        ...(vault.kind === 'new' ? [/** @type {[string, () => any]} */ (['a new vault', () => makeVault(journal, at, vault.password, o.kdf)])] : []),
        ...(item ? [/** @type {[string, () => any]} */ (['the password in your Keychain', () => saveInKeychain({ journal, keychain, item, password: vault.password })])] : []),
        ['the plugin', () => installPlugin({ journal, at, cli })],
        ['the command for your agents', () => installCommand({ journal, at, node: status.nodePath ?? node.path })],
        ['the login script and the rules', () => {
          journal.makeDir(dirname(at.script));
          journal.writeFile(at.script, script, { mode: 0o700 });
          journal.writeFile(at.policy, policy, { mode: 0o600 });
        }],
        ['the routing table', () => writeTable({ journal, angelia, table, checked, edited, changes })],
        ['accepted, and the profiles know the new rules', () => acceptAll(journal, cli, linesOf(angelia.yaml.parse(checked), angelia.yaml.parse(edited)), () => {
          if (readFileSync(table, 'utf8') !== edited) throw new Error(CHANGED);
        })],
        ['Angelia', () => restart({ ui, journal, cli, stateDir, oldPid: status.pid, wantOpen: autoOpen, waitMs: o.waitMs })],
        // Not when the owner restarts later.
        ['your chat', () => (did(journal, 'restart') ? proveOwner({ ui, signal, read: () => readStatus(stateDir), ...(o.waitMs ? { everyMs: 50 } : {}) }) : 'After the restart, send /secret status in your chat')],
      ],
    });
  } finally {
    vault.password.fill(0);
  }
  lastWords(ui, { existing: vault.kind === 'existing', facts });
}

function plan({ at, vault, profiles, autoOpen, drop, open, all }) {
  return [
    'This is what the setup does:',
    `  1. Vault: ${vault}. ${autoOpen ? 'It opens by itself after a restart (the password goes into your Keychain).' : 'You open it after each restart.'}`,
    `  2. Rules and backup copies in ${at.base}. The file tools of your agents cannot open this folder. An agent with a shell and no sandbox can: it could read it, and change the rules.`,
    ...(open.length > 0 ? [`     Profiles here whose agents can do that: ${open.length === all && all > 1 ? `all ${all} of your profiles` : open.join(', ')}. Turning the plugin off for a profile does not stop this, a sandbox does.`] : []),
    `  3. Installs the plugin in Angelia, and the command angelia-secrets for your agents.`,
    `  4. Profiles that may ask for logins: ${profiles}. You say yes to every login.`,
    `  5. The form for passwords: ${drop === 'tailscale' ? 'on your phone, over Tailscale' : 'only in a browser on this Mac'}.`,
    '  6. Adds the plugin to the routing table and accepts that change. The setup --undo takes it all back.',
  ];
}

function lastWords(ui, { existing, facts }) {
  ui.say('');
  ui.say('Now you, by hand:');
  ui.say('  1. In Chrome: View > Developer > Allow JavaScript from Apple Events.');
  ui.say('  2. In your chat, send: /secret status   (the answer proves that Angelia knows you)');
  ui.say(existing
    ? '  3. Your KeePass file is opened read-only. Add logins in your KeePass app; they show after /secret lock and /secret unlock, or a restart.'
    : '  3. In your chat, send: /secret set Example login   (a form for your first login)');
  ui.say('  4. Tell your agent: "To sign in to a site, run: angelia-secrets login <name of the entry> <address of the login page>".');
  sayHowToAnswer(ui, facts);
  ui.say('  At the first login, macOS asks if Angelia may control Chrome. Click Allow.');
}

function readFacts(angelia, table, text) {
  try {
    return tableFacts(angelia.loadConfigText(text, table), angelia.CORE_FEATURES);
  } catch (err) {
    throw new NotReady(`the routing table does not load: ${err.message}. Correct it first (angelia check-config)`);
  }
}

/** The table with the changes, checked by Angelia and by the plugin itself, before anything is written. Returns its text. */
async function checkTable({ angelia, table, checked, changes, stateDir, config, policy }) {
  let cfg;
  let text;
  try {
    text = editTable(angelia.yaml, checked, changes);
    cfg = angelia.loadConfigText(text, table);
  } catch (err) {
    throw new NotReady(`the routing table cannot take the plugin: ${err.message}`);
  }
  // policy_path does not exist yet, so the policy goes in as data.
  const errors = await checkSecretsConfig(cfg, stateDir, config, { platform: 'darwin', policy: parseAndValidatePolicy(policy), uid: 501 });
  if (errors.length > 0) throw new NotReady(errors[0]);
  return text;
}

// ---- the vault ----

async function askVault({ ui, at, home, o, workspace }) {
  if (existsSync(at.vault)) {
    // From an earlier setup that was taken back after logins were saved.
    ui.say(`There is already a vault of an earlier setup: ${at.vault}. The setup uses it again.`);
    const v = new KdbxVault(at.vault, { readOnly: true });
    const password = await askOldPassword(ui, (pw) => v.open(pw));
    v.lock();
    return { kind: 'again', path: at.vault, password, text: 'the vault of your earlier setup' };
  }
  const kind = await ui.choose('Where are your passwords?', ['In a new vault that the setup makes', 'In a KeePass file that I have (it is opened read-only)']);
  if (kind === 0) return { kind: 'new', path: at.vault, password: await askNewPassword(ui), text: `a new vault, ${at.vault} (it opens in any KeePass app)` };
  const path = draggedPath(await ui.line('Drag the KeePass file into this window and press Enter: '), home);
  const problem = keepassProblem(path, { uid: o.uid, home, workspace });
  if (problem) throw new NotReady(problem);
  let v;
  try {
    v = createVaultFromPolicy({ vault: { backend: 'kdbx', path, read_only: true } }, { workspaceDirs: [workspace] });
  } catch (err) {
    throw new NotReady(err.message);
  }
  const password = await askOldPassword(ui, async (pw) => {
    await v.open(pw);
    v.lock();
    if (!isPlainText(pw)) throw new Error('its password has control characters');
  });
  return { kind: 'existing', path, password, text: `your file ${path}, read-only` };
}

/** Why this file cannot be used where it is, with the fix; null when it can. The setup never moves it. */
export function keepassProblem(path, { uid, home, workspace }) {
  const st = path.startsWith('/') ? lstatSync(path, { throwIfNoEntry: false }) : undefined;
  if (!st) return `there is no file ${path}`;
  if (!st.isFile()) return `${path} is not a plain file (a link does not work)`;
  if (st.uid !== uid) return `${path} belongs to another user`;
  const head = readFileSync(path).subarray(0, 12);
  if (head.length < 12 || head.readUInt32LE(0) !== 0x9aa2d903 || head.readUInt32LE(4) !== 0xb54bfb67) return `${path} is not a KeePass file`;
  if (head.readUInt16LE(10) !== 4) return 'this KeePass file has the old format KDBX 3. Save it as KDBX 4 in your KeePass app (in the database settings), then run the setup again';
  if ((st.mode & 0o077) !== 0) return `other users could read this file. Run: chmod 600 ${sh(path)}`;
  const dir = dirname(path);
  if (`${workspace}/`.startsWith(`${dir}/`) || `${dir}/`.startsWith(`${workspace}/`)) return 'the file is in Angelia\'s workspace, where agents work. Move it to a folder of its own, for example ~/Passwords';
  // The file tools of the agents cannot open the folder of the vault from now on, so nothing else may be in it.
  const others = readdirSync(dir).filter((n) => n !== '.DS_Store' && n !== basename(path) && !n.startsWith(`${basename(path)}.`) && n !== `.${basename(path)}.lock`);
  if (dir === home || others.length > 0) return `the setup closes the folder of the vault to the file tools of all agents, and ${dir} holds other files too. Move the KeePass file to a folder of its own, for example ~/Passwords, then run the setup again`;
  if ((lstatSync(dir).mode & 0o022) !== 0) return `other users could change the folder of this file. Run: chmod 700 ${sh(dir)}`;
  return null;
}

async function makeVault(journal, at, password, kdf) {
  journal.makeDir(at.vaultDir);
  const op = journal.add({ op: 'vault', path: at.vault, sha256: null });
  const v = new KdbxVault(at.vault, kdf ? { kdf } : {});
  await v.create(password);
  v.lock();
  op.sha256 = sha256(readFileSync(at.vault));
  journal.save();
}

/** Is it still the empty vault that the setup made? */
const isUntouched = (op) => !existsSync(op.path) || !op.sha256 || sha256(readFileSync(op.path)) === op.sha256;

function undoVault(op) {
  if (!isUntouched(op)) return `The vault has logins in it, so it stays: ${op.path}`;
  for (const n of existsSync(dirname(op.path)) ? readdirSync(dirname(op.path)) : []) if (n.includes(basename(op.path))) rmSync(join(dirname(op.path), n), { force: true });
  return null;
}

// ---- the Keychain ----

async function saveInKeychain({ journal, keychain, item, password }) {
  const found = await keychain.has(item);
  if (found.state !== 'missing') throw new Error(found.state === 'found' ? 'the Keychain has an item with this name already; run the setup again' : found.text);
  journal.add({ op: 'keychain', ...item });
  const r = await keychain.store(item, password);
  if (!r.ok) throw new Error(r.text);
}

/**
 * /secret auto-unlock can have stored the password after the setup, in an item that the journal does not know. It goes
 * back like the setup's own item. An item with a name of the owner's own is not touched.
 */
async function addChatItems(journal, { keychain, policy }) {
  if (journal.data.what !== 'setup') return;
  /** @type {any} */
  let vault;
  try {
    vault = parseYamlLite(readFileSync(policy, 'utf8'))?.vault;
  } catch {
    return; // no policy: the setup did not come that far, or an earlier try took it back
  }
  if (typeof vault?.path !== 'string') return;
  const named = { service: vault.keychain_service, account: vault.keychain_account };
  const items = named.service === KEYCHAIN_SERVICE && typeof named.account === 'string' ? [named] : [];
  const own = chatItem(vault.path);
  if (!sameItem(own, named) && (await keychain.has(own)).state === 'found') items.push(own);
  for (const item of items) {
    if (!journal.data.ops.some((x) => x.op === 'keychain' && sameItem(x, item))) journal.add({ op: 'keychain', ...item });
  }
}

async function undoKeychain(op, { journal }, keychain) {
  const vault = journal.data.ops.find((x) => x.op === 'vault');
  if (vault && !isUntouched(vault)) {
    // The owner can have turned it off since (/secret auto-unlock off).
    if ((await keychain.has(op)).state === 'missing') return null;
    return `The password of the vault stays in your Keychain, as the item "${op.service}" (account ${op.account})`;
  }
  const r = await keychain.remove(op);
  if (!r.gone) throw new Error(`the Keychain item "${op.service}" (account ${op.account}) could not be removed: ${r.text}. Remove it in the app Keychain Access`);
  return null;
}

// ---- the files ----

async function installPlugin({ journal, at, cli }) {
  journal.makeDir(dirname(at.plugin));
  journal.keepTree(at.plugin);
  const stage = join(journal.dir, 'plugin');
  copyItems(payloadItems(), stage);
  try {
    await cli.must(['plugin', 'install', stage, '--name', PLUGIN_ID, '--force'], { timeoutMs: 180_000 });
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

const wrapper = (node, dir) => `#!/bin/sh\n# Written by the setup of the Angelia secrets plugin.\nexec ${sh(node)} ${sh(join(dir, 'bin/angelia-secrets.mjs'))} "$@"\n`;

/** The agents cannot open the plugin's folder, so the command has its own copy. It holds no secret. */
function installCommand({ journal, at, node }) {
  if (existsSync(at.link) && !readFileSync(at.link, 'utf8').includes('Angelia secrets plugin')) throw new Error(`${at.link} is a program that this setup did not make; move it away first`);
  journal.makeDir(dirname(at.command), 0o755);
  journal.makeDir(dirname(at.link), 0o755);
  journal.keepTree(at.command);
  rmSync(at.command, { recursive: true, force: true });
  copyItems(COMMAND_ITEMS, at.command);
  journal.writeFile(at.link, wrapper(node, at.command), { mode: 0o755 });
}

/** Under Angelia's own lock, and only when the table is still the one that was read. */
function writeTable({ journal, angelia, table, checked, edited, changes }) {
  if (readFileSync(table, 'utf8') !== checked) throw new Error(CHANGED);
  journal.add({ op: 'table', path: table, before: checked, after: sha256(Buffer.from(edited)), changes });
  angelia.withTableLock(table, 'setting up the secrets plugin', () => {
    if (readFileSync(table, 'utf8') !== checked) throw new Error(CHANGED);
    angelia.writeTable(table, edited);
  });
}

const reversed = (c) => (c.set ? { drop: c.set } : { take: c.add, value: c.value });

function undoTable(op, angelia) {
  return angelia.withTableLock(op.path, 'undoing the setup of the secrets plugin', () => {
    const now = readFileSync(op.path, 'utf8');
    if (now === op.before) return null;
    if (sha256(Buffer.from(now)) === op.after) {
      angelia.writeTable(op.path, op.before);
      return null;
    }
    // The owner changed it since: only the setup's own lines go.
    const back = op.changes.map(reversed).reverse();
    const had = tableFacts(angelia.loadConfigText(op.before, op.path)).privatePaths;
    angelia.writeTable(op.path, editTable(angelia.yaml, now, back.filter((c) => !(c.take && had.includes(c.value)))));
    return 'The routing table was changed after the setup, so only the plugin was taken out of it';
  });
}

async function acceptAll(journal, cli, ours, unchanged) {
  const op = journal.add({ op: 'accept', compiled: [] });
  await cli.acceptOurs(ours, unchanged);
  await cli.compile({ before: (names) => { op.compiled = names; journal.save(); } });
}

async function restart({ ui, journal, cli, stateDir, oldPid, wantOpen, waitMs }) {
  if (!await ui.yes('Restart Angelia now? It ends the answers that your agents write at this moment.')) return 'Angelia uses the plugin after the next restart: send /restart in your chat';
  journal.add({ op: 'restart' });
  await cli.must(['restart'], { timeoutMs: 180_000 });
  const open = await waitForPlugin({ read: () => readStatus(stateDir), oldPid, wantOpen, ...(waitMs ? { timeoutMs: waitMs, everyMs: 50 } : {}) });
  if (wantOpen && !open) return 'Angelia runs with the plugin, but the vault did not open by itself: send /secret status in your chat, it says why';
  return `Angelia runs with the plugin${wantOpen ? ', and the vault is open' : '. Send /secret unlock in your chat to open the vault'}`;
}

// ---- a second run ----

/** The policy with the current login script and its pin; null when it is right already. Nothing else changes. */
function policyWithScript(text, script) {
  /** @type {any} */
  const doc = parseYamlLite(text);
  const files = new Map();
  for (const a of Object.values(doc.actions ?? {})) {
    if (typeof a?.script !== 'string') continue;
    let bytes;
    try {
      bytes = readFileSync(a.script);
    } catch {
      continue;
    }
    if (!isChromeLoginText(bytes.toString('utf8'))) continue;
    if (sha256(bytes) !== a.sha256 && sha256(bytes) !== sha256(script)) throw new NotReady(`somebody changed ${a.script}: it does not match its pin. Look at it first`);
    if (!bytes.equals(script)) files.set(a.script, script);
    if (a.sha256 !== sha256(script)) files.set('policy', true);
    a.sha256 = sha256(script);
    if (Number.isInteger(a.host_arg)) a.tab_arg ??= 1;
    a.secrets = [...a.secrets, ...BROKER_REFS.filter((r) => !a.secrets.includes(r))];
  }
  files.delete('policy');
  const next = JSON.stringify(doc) === JSON.stringify(parseYamlLite(text)) ? null : serializePolicyDoc(doc);
  if (next) parseAndValidatePolicy(next);
  return { next, scripts: [...files.keys()] };
}

async function updateMac({ o, at, cli, facts, script, undoRun, now, status, stateDir, node }) {
  const { ui, signal } = o;
  if (!facts.secrets.enabled) throw new NotReady('the secrets plugin is turned off in the routing table. Turn it on (angelia plugin enable secrets --accept), or take it out, then run the setup again');
  const { mode, policy_path: policyPath } = facts.secrets.config;
  if (mode !== 'local' || typeof policyPath !== 'string') throw new NotReady('the secrets plugin has a setup by hand that this setup does not know, so nothing was changed');
  let text;
  try {
    text = readFileSync(policyPath, 'utf8');
    parseAndValidatePolicy(text);
  } catch (err) {
    throw new NotReady(`the policy ${policyPath} cannot be used: ${err.message}`);
  }
  const oldVault = oldVaultNote({ file: policyPath, newVault: at.vault });
  if (oldVault) ui.say(oldVault);
  const { next, scripts } = policyWithScript(text, script);
  const items = payloadItems();
  const nodePath = status.nodePath ?? node.path;
  const pluginOld = itemsHash(at.plugin, items) !== itemsHash(PACKAGE_ROOT, items);
  const commandOld = itemsHash(at.command, COMMAND_ITEMS) !== itemsHash(PACKAGE_ROOT, COMMAND_ITEMS)
    || !existsSync(at.link) || readFileSync(at.link, 'utf8') !== wrapper(nodePath, at.command);
  const scriptOld = next !== null || scripts.length > 0;
  if (!pluginOld && !commandOld && !scriptOld) {
    ui.say('Already set up, nothing changed.');
    return;
  }
  const parts = [pluginOld && 'the plugin', commandOld && 'the command for your agents', scriptOld && 'the login script'].filter(Boolean);
  ui.say(`Secrets is set up. This run renews: ${parts.join(', ')}. Your rules, your vault and the routing table stay as they are.`);
  const oldPolicy = parseAndValidatePolicy(text);
  if (oldPolicy.vault.keychain_service) {
    ui.say('Warning: your vault opens by itself after a restart. So every program of your Mac user can read its password in your Keychain, and with it the whole vault, without asking you. '
      + 'That includes the shell commands of your agents, also in a sandbox. To turn it off, send /secret auto-unlock off in your chat.');
  }
  if (o.check) {
    ui.say('Nothing was changed (--check).');
    return;
  }
  if (!await ui.yes('Go?')) throw new Stopped();
  const journal = Journal.start(at.backup, { now: now(), what: 'update' });
  await runSteps({
    ui, journal, signal, undoRun,
    steps: [
      ...(pluginOld ? [/** @type {[string, () => any]} */ (['the plugin', () => installPlugin({ journal, at, cli })])] : []),
      ...(commandOld ? [/** @type {[string, () => any]} */ (['the command for your agents', () => installCommand({ journal, at, node: nodePath })])] : []),
      ...(scriptOld ? [/** @type {[string, () => any]} */ (['the login script', () => {
        for (const p of scripts) journal.writeFile(p, script);
        if (next) journal.writeFile(policyPath, next);
      }])] : []),
      ['accepted, and the profiles know the new rules', () => acceptAll(journal, cli)],
      ['Angelia', () => restart({ ui, journal, cli, stateDir, oldPid: status.pid, wantOpen: Boolean(oldPolicy.vault.keychain_service), waitMs: o.waitMs })],
    ],
  });
}
