// The setup command: arguments, Ctrl-C, and the one line that says how it ended.

import { userInfo } from 'node:os';
import { Stopped, createUi, terminalInput } from './ask.mjs';
import { NotReady } from './common.mjs';
import { run } from './run.mjs';

export const SETUP_USAGE = [
  'usage: angelia-secrets-setup [setup] [--check | --undo]',
  'Sets up the secrets plugin of Angelia. On a Mac: run it as yourself. On Linux: with sudo.',
  '  --check   looks at this computer and shows the plan; changes nothing',
  '  --undo    takes the last setup back',
].join('\n');

/**
 * @param {string[]} argv
 * @param {any} [deps] for tests
 * @returns {Promise<number>} exit code
 */
export async function runSetup(argv, deps = {}) {
  const args = argv[0] === 'setup' ? argv.slice(1) : argv;
  const out = deps.out ?? ((s) => process.stdout.write(`${s}\n`));
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  if (args.includes('--help') || args.includes('-h')) {
    out(SETUP_USAGE);
    return 0;
  }
  if (args.length > 1 || (args[0] && !['--check', '--undo'].includes(args[0]))) {
    out(SETUP_USAGE);
    return 2;
  }
  // An agent must not set up its own guard.
  if (env.ANGELIA_SESSION_KEY || env.CLAUDECODE) {
    out('Nothing is set up: run this in a terminal of your own, not in an agent.');
    return 1;
  }
  // An undo without a terminal shows what it would accept, and stops at its first question.
  const noAnswer = async () => { throw new Stopped('it asks questions, so run it in a terminal'); };
  const input = deps.input ?? (process.stdin.isTTY && process.stdout.isTTY ? null : args[0] === '--undo' ? { line: noAnswer, secret: noAnswer } : undefined);
  if (input === undefined) {
    out('Nothing is set up: the setup asks questions, so run it in a terminal.');
    return 1;
  }

  const stop = new AbortController();
  const signal = deps.signal ?? stop.signal;
  // The first signal stops the setup, which then puts everything back; later ones do not cut that short.
  const onSignal = () => stop.abort(new Stopped());
  const signals = /** @type {const} */ (['SIGINT', 'SIGTERM', 'SIGHUP']);
  if (!deps.signal) for (const s of signals) process.on(s, onSignal);
  // A closed terminal must not end the setup in the middle of the undo.
  if (!deps.out) process.stdout.on('error', () => {});
  const ui = createUi({ input: input ?? terminalInput({ signal }), out });
  const o = {
    run, env, home: userInfo().homedir, uid: process.getuid?.() ?? -1, ...deps, ui, signal, check: args[0] === '--check', undoOnly: args[0] === '--undo',
  };
  try {
    if (platform === 'darwin') await (await import('./mac.mjs')).setUpMac(o);
    else if (platform === 'linux') await (await import('./linux.mjs')).setUpLinux(o);
    else throw new NotReady('the setup works on macOS and Linux');
    return 0;
  } catch (err) {
    out(`${args[0] === '--undo' ? 'Not undone' : 'Nothing is set up'}: ${err?.message ?? err}`);
    return 1;
  } finally {
    if (!deps.signal) for (const s of signals) process.off(s, onSignal);
  }
}
