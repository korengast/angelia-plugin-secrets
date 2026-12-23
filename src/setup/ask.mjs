// The questions of the setup, at a terminal. A password is never shown, and it comes back as a Buffer that
// the caller clears.

import { createInterface } from 'node:readline/promises';

/** The owner stopped the setup (Ctrl-C, or "no" to a question that it needs). */
export class Stopped extends Error {
  constructor(message = 'you stopped it') {
    super(message);
    this.name = 'Stopped';
  }
}

const MAX_SECRET = 512;

/** One line without echo. Backspace works; Ctrl-C stops. */
function readHidden(input, output, question) {
  return new Promise((resolve, reject) => {
    output.write(question);
    const bytes = [];
    const wasRaw = input.isRaw === true;
    const end = (err) => {
      input.off('data', onData);
      input.off('end', onEnd);
      if (input.isTTY) input.setRawMode(wasRaw);
      input.pause();
      output.write('\n');
      const value = Buffer.from(bytes);
      bytes.fill(0);
      if (err) {
        value.fill(0);
        reject(err);
      } else {
        resolve(value);
      }
    };
    const onEnd = () => end(new Stopped());
    const onData = (chunk) => {
      for (const b of chunk) {
        if (b === 0x0d || b === 0x0a) return end();
        if (b === 0x03 || b === 0x04) return end(new Stopped());
        if (b === 0x7f || b === 0x08) {
          // One character can be several bytes.
          while (bytes.length > 0 && (bytes.at(-1) & 0xc0) === 0x80) bytes.pop();
          bytes.pop();
        } else {
          bytes.push(b);
        }
        if (bytes.length > MAX_SECRET) return end(new Error(`a password has at most ${MAX_SECRET} bytes here`));
      }
    };
    if (input.isTTY) input.setRawMode(true);
    input.on('data', onData);
    input.on('end', onEnd);
    input.resume();
  });
}

/**
 * Real input. `signal` ends an open question with Stopped.
 * @param {{ input?: any, output?: any, signal?: AbortSignal }} [opts]
 */
export function terminalInput({ input = process.stdin, output = process.stdout, signal } = {}) {
  return {
    /** `until`: ends the question with null. @param {string} question @param {{ until?: AbortSignal }} [opts] */
    async line(question, { until } = {}) {
      const rl = createInterface({ input, output });
      const stop = new AbortController();
      const all = AbortSignal.any([stop.signal, ...[signal, until].filter((s) => s !== undefined)]);
      let closed = false;
      rl.on('SIGINT', () => stop.abort());
      rl.on('close', () => {
        closed = true;
        stop.abort();
      });
      try {
        return await rl.question(question, { signal: all });
      } catch (err) {
        if (until?.aborted) return null;
        if (closed || all.aborted) throw new Stopped();
        throw err;
      } finally {
        rl.close();
      }
    },
    secret: (question) => readHidden(input, output, question),
  };
}

/**
 * The questions on top of an input ({ line, secret }) and an output (one text per call).
 * @param {{ input: any, out: (s: string) => void }} deps
 */
export function createUi({ input, out }) {
  const ui = {
    say: (text = '') => out(text),
    line: async (question, opts) => {
      const v = await input.line(question, opts);
      return v === null ? null : v.trim();
    },
    secret: (question) => input.secret(question),
    /** Enter takes the default. */
    async yes(question, byDefault = true) {
      for (;;) {
        const v = (await ui.line(`${question} [${byDefault ? 'Y/n' : 'y/N'}] `)).toLowerCase();
        if (v === '') return byDefault;
        if (['y', 'yes'].includes(v)) return true;
        if (['n', 'no'].includes(v)) return false;
        out('Please answer yes or no.');
      }
    },
    /** One of `items` (texts) by its number. Returns the index. */
    async choose(question, items, byDefault = 0) {
      out(question);
      items.forEach((t, i) => out(`  ${i + 1}. ${t}`));
      for (;;) {
        const v = await ui.line(`Number [${byDefault + 1}]: `);
        if (v === '') return byDefault;
        if (/^[0-9]{1,4}$/.test(v) && Number(v) >= 1 && Number(v) <= items.length) return Number(v) - 1;
        out(`Please give a number from 1 to ${items.length}.`);
      }
    },
    /** Several of `items`. Returns the indexes, in order. */
    async chooseSome(question, items, byDefault) {
      out(question);
      items.forEach((t, i) => out(`  ${i + 1}. ${t}`));
      for (;;) {
        const v = await ui.line(`Numbers, with commas between them [${byDefault.map((i) => i + 1).join(',')}]: `);
        if (v === '') return byDefault;
        const picked = v.split(/[\s,]+/).filter(Boolean);
        if (picked.length > 0 && picked.every((x) => /^[0-9]{1,4}$/.test(x) && Number(x) >= 1 && Number(x) <= items.length)) {
          return [...new Set(picked.map((x) => Number(x) - 1))].sort((a, b) => a - b);
        }
        out(`Please give numbers from 1 to ${items.length}, for example 1,2.`);
      }
    },
  };
  return ui;
}
