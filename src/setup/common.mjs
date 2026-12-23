// The parts of the setup that both systems share: questions, an unfinished run, and the undo.

import { basename } from 'node:path';
import { isPlainText } from '../shared/keychain.mjs';
import { Stopped } from './ask.mjs';
import { isPluginCode } from './accept-lines.mjs';
import { PLUGIN_ID, isAlive } from './angelia.mjs';
import { Journal, startOf, undo } from './journal.mjs';
import { directChats, loginProfiles, ownersFor, secretsOffAt } from './people.mjs';

/** A reason to stop before anything was changed. */
export class NotReady extends Error {}

const MIN_PASSWORD = 8;

/** Asks which chat is the owner's; not when there is only one. */
export async function askChat(ui, facts) {
  const chats = directChats(facts);
  if (chats.length === 0) throw new NotReady('Angelia has no direct chat yet. Connect your own chat first (angelia init), then run the setup again.');
  const at = chats.length === 1 ? 0 : await ui.choose('Which chat is yours? Only this chat can say yes to a login.', chats.map((c) => c.label));
  if (chats.length === 1) ui.say(`Your chat: ${chats[0].label}. Only this chat can say yes to a login.`);
  const off = secretsOffAt(chats[at], facts);
  if (off) throw new NotReady(`the routing table turns the secrets plugin off for your chat ("secrets: false" at ${off}). Then you could not answer there. Take that line out, accept the change (angelia accept), and run the setup again`);
  const { owners, perhaps } = ownersFor(chats[at], facts);
  if (perhaps.length > 0) ui.say('WhatsApp knows one person by two ids: the phone number, and another long number. The routing table has more than one owner, so I have to ask.');
  for (const id of perhaps) {
    if (await ui.yes(`Is the owner id that ends in ${id.slice(-4)} also YOU? With "yes" it can say yes to logins, so answer "no" for another person.`, false)) owners.push(id);
  }
  return { ...chats[at], owners };
}

/**
 * The last step: the owner sends /secret status, and the plugin says if it knew the sender. Without this, a wrong owner id
 * shows only later, when nobody can say yes.
 * @param {{ ui: any, read: () => any, signal?: AbortSignal, everyMs?: number }} o read: status.json of the daemon
 */
export async function proveOwner({ ui, read, signal, everyMs = 1_000 }) {
  const heard = async () => (await read())?.plugins?.find((x) => x.id === PLUGIN_ID)?.detail?.secretCommand;
  for (let told = false; ;) {
    signal?.throwIfAborted();
    const was = await heard();
    if (was === 'accepted') return 'Angelia knows you: your command was accepted';
    if (was === 'refused') {
      ui.say('Your command was refused: it came from an id that is not in the list of owners. So nobody could say yes to a login.');
      if (await ui.yes('Put everything back now? Then run the setup again, and choose your own chat and ids.')) throw new Error('Angelia did not know you as the owner');
      return 'NOT ready: put your other WhatsApp id into "owners" of the secrets plugin, turn_origin and the policy';
    }
    if (!told) ui.say('Now send this in your chat, and look here again after some seconds:\n\n  /secret status\n\nI wait for it. To go on without this test, press Enter.');
    told = true;
    const seen = new AbortController();
    const timer = setInterval(async () => { if (await heard()) seen.abort(); }, everyMs);
    try {
      if (await ui.line('', { until: seen.signal }) !== null) return 'Not tested if Angelia knows you: send /secret status in your chat';
    } finally {
      clearInterval(timer);
    }
  }
}

/** How the owner says yes, for the last lines of the setup. */
export function sayHowToAnswer(ui, { canSwipe }) {
  ui.say(canSwipe
    ? '  To say yes: swipe the message about the login and answer "yes" or "no".'
    : '  To say yes: send the line "/secret approve ..." from the message about the login. Swiping the message and answering "yes" needs an Angelia newer than 0.4.48: it works after an "angelia update" to one, with no change here.');
}

/** Asks which profiles may log in. `refuse(name)` gives a reason why a profile cannot. */
export async function askProfiles(ui, facts, chat, refuse = (_name) => null) {
  const all = loginProfiles(facts, chat.owners);
  const possible = all.filter((p) => p.chats.length > 0 && !refuse(p.name));
  for (const p of all) {
    if (p.chats.length === 0) ui.say(`The profile "${p.name}" cannot log in: other people can talk to it, or it has no chat with only you.`);
    else if (refuse(p.name)) ui.say(`The profile "${p.name}" cannot log in: ${refuse(p.name)}.`);
  }
  if (possible.length === 0) throw new NotReady('no profile can log in');
  const mine = Math.max(0, possible.findIndex((p) => p.name === chat.profile));
  let picked = [mine];
  if (possible.length === 1) ui.say(`The profile "${possible[0].name}" gets all logins in the vault.`);
  else picked = await ui.chooseSome('Which profiles may ask for logins? Each one gets ALL logins in the vault.', possible.map((p) => p.name), [mine]);
  const chosen = picked.map((i) => possible[i]);
  for (const p of chosen) if (p.left > 0) ui.say(`"${p.name}" cannot ask for a login in ${p.left} of its groups, because other people can talk to it there.`);
  return chosen.map(({ name, chats }) => ({ name, chats }));
}

/** The path that a person typed or dragged into the terminal. */
export function draggedPath(text, home) {
  let s = text.trim();
  if (/^(['"]).*\1$/.test(s)) s = s.slice(1, -1);
  else s = s.replace(/\\(.)/g, '$1');
  return s.startsWith('~/') ? `${home}/${s.slice(2)}` : s;
}

export async function askNewPassword(ui) {
  ui.say('Choose the master password of the new vault. Nobody can recover it: write it down in a safe place.');
  for (;;) {
    const first = await ui.secret('Master password: ');
    if (first.length < MIN_PASSWORD) {
      first.fill(0);
      ui.say(`Please take at least ${MIN_PASSWORD} characters.`);
      continue;
    }
    if (!isPlainText(first)) {
      first.fill(0);
      ui.say('This password has a character that cannot be typed again safely. Please take another one.');
      continue;
    }
    const again = await ui.secret('The same again: ');
    const same = first.equals(again);
    again.fill(0);
    if (same) return first;
    first.fill(0);
    ui.say('The two are not the same.');
  }
}

/** Three tries. `open(password)` throws `{ invalidPassphrase: true }` for a wrong one. */
export async function askOldPassword(ui, open) {
  for (let n = 1; ; n++) {
    const pw = await ui.secret('Master password of this vault: ');
    try {
      await open(pw);
      return pw;
    } catch (err) {
      pw.fill(0);
      if (err?.invalidPassphrase !== true) throw new NotReady(`the vault cannot be opened: ${err.message}`);
      if (n === 3) throw new NotReady('the password does not open this vault');
      ui.say('This password does not open the vault.');
    }
  }
}

/** Is it still the process that wrote this journal? A number alone can belong to another program after a restart. */
function stillRuns({ pid, started }) {
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid || !isAlive(pid)) return false;
  const now = startOf(pid);
  return !started || !now || now === started;
}

/**
 * The accept of an undo. `ask` comes before the first change: it shows what the undo will accept, and stops without a
 * yes. `settle` accepts that, and asks again when something else is there by then. When the setup failed right now, there
 * was no `ask`: without a yes (or a terminal) the undo still ends, and `settle` returns what the owner has to look at.
 * @param {{ ui: any, cli: any, table: string, as?: string, ours?: (journal: Journal) => (line: string) => boolean,
 *   back?: (journal: Journal) => (line: string) => boolean, oursNow?: (journal: Journal) => ((line: string) => boolean) | Promise<(line: string) => boolean> }} o
 *   back: the lines that only take the setup's own changes back, to tell them from the others in the list;
 *   ours: the lines that need no question; oursNow: the same when the setup failed right now; as: who runs angelia
 */
export function acceptOnUndo({ ui, cli, table, as = '', ours = () => () => false, oursNow = ours, back = () => () => false }) {
  const seen = new Map();
  const did = (journal) => journal.data.ops.some((x) => x.op === 'accept');
  const agree = async (journal, lines, mine) => {
    const open = lines.filter((l) => !isPluginCode(l) && !mine(l) && !seen.get(journal.dir)?.includes(l));
    if (open.length > 0) {
      const own = back(journal);
      const [setups, others] = [open.filter(own), open.filter((l) => !own(l))];
      ui.say(`Going back accepts these changes of the routing table ${table}.`);
      if (setups.length > 0) ui.say('What the setup wrote goes away, or is again as before:');
      for (const l of setups) ui.say(`  ${l}`);
      if (others.length > 0) ui.say('These are NOT from the setup. You or an agent changed them since, so read each one:');
      for (const l of others) ui.say(`  ${l}`);
      if (!await ui.yes('Accept these changes?', false)) throw new Stopped(`you did not accept the changes of ${table}. Correct the table, then run the setup with --undo again`);
    }
    seen.set(journal.dir, lines);
  };
  return {
    ask: async (journal) => {
      if (did(journal)) await agree(journal, (await cli.pending()).lines, ours(journal));
    },
    settle: async (journal) => {
      if (!did(journal)) return null;
      const { lines, fingerprint } = await cli.pending();
      if (lines.length === 0) return null;
      if (seen.has(journal.dir)) {
        await agree(journal, lines, ours(journal));
      } else {
        const mine = await oursNow(journal);
        try {
          await agree(journal, lines, mine);
        } catch (err) {
          if (!(err instanceof Stopped)) throw err;
          journal.data.unaccepted = true;
          return `Changes wait that are not from this setup, and nobody accepted them, so Angelia does not use them. To see them${as}: angelia accept --check. `
            + 'Correct what is not yours, then run: angelia accept. After it, "angelia compile --check" says if a profile needs new rules';
        }
      }
      await cli.must(['accept', '--expect', fingerprint]);
      return null;
    },
  };
}

/** A run that did not end (a power cut): offers to put things back first. `ask(journal)`: questions before the first change. */
export async function finishOldRun(ui, root, undoRun, ask = async (_journal) => {}) {
  for (const j of Journal.list(root).filter((x) => x.data.state !== 'done').reverse()) {
    if (stillRuns(j.data)) {
      throw new NotReady(`the setup already runs in another window (process ${j.data.pid}). Is that process something else? Then set "pid" to 0 in ${j.dir}/journal.json and run this again`);
    }
    ui.say('An earlier run of the setup stopped half way.');
    if (!await ui.yes('Put everything back as it was before that run?')) throw new Stopped('the earlier run has to go back first');
    await ask(j);
    await report(ui, await undoRun(j));
  }
}

/** The time in the name of a run's folder (UTC), as the clock of this computer shows it. */
function whenOf(dir) {
  const name = basename(dir);
  const m = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z/.exec(name);
  if (!m) return name;
  const d = new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  const two = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
}

/** --undo: takes the last finished run back. */
export async function undoLast(ui, root, undoRun, ask = async (_journal) => {}) {
  const last = Journal.list(root).at(-1);
  if (!last) {
    ui.say('There is nothing to undo.');
    return;
  }
  if (!await ui.yes(`Take the setup of ${whenOf(last.dir)} back?`, false)) throw new Stopped();
  await ask(last);
  await report(ui, await undoRun(last));
}

async function report(ui, notes) {
  for (const n of notes) ui.say(`- ${n}`);
  ui.say(notes.length > 0 ? 'The rest is as it was before.' : 'Everything is as it was before.');
}

/**
 * Runs the steps with their `ok` lines. On an error or Ctrl-C it undoes all of them.
 * @param {{ ui: any, journal: Journal, signal?: AbortSignal, steps: [string, () => any][], undoRun: (j: Journal) => Promise<string[]> }} o
 */
export async function runSteps({ ui, journal, signal, steps, undoRun }) {
  try {
    for (const [name, step] of steps) {
      signal?.throwIfAborted();
      const said = await step();
      ui.say(`ok  ${typeof said === 'string' ? said : name}`);
    }
    signal?.throwIfAborted();
    journal.finish();
  } catch (err) {
    ui.say('It did not work. I put everything back.');
    for (const n of await undoRun(journal)) ui.say(`- ${n}`);
    throw err;
  }
}

export { undo };
