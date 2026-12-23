import { randomBytes } from 'node:crypto';

// A small JSON text can become a very large value: 30 MB of "{},{},{}" takes more than 1 GB and stops
// this process for seconds. So the cost is estimated in the raw bytes, before JSON.parse.
//
// The limits against ordinary Playwright work: an accessibility snapshot has about 27 parts for each table cell
// with a link, so about 36,000 of these fit. 10,000 table rows of 10 named fields are 330,000 parts. Playwright
// sends the names of a page's objects as values, so its answers had at most 12 shapes.
//
// The cost under both limits and 32 MB (Node 26 on a Mac, about 130 shapes of JSON made to be slow): at most
// 0.8 s, and the process grew by at most 220 MB. Without the limit of shapes it was 3.2 s and 1 GB.
// The count itself takes up to 0.1 s for 32 MB.
export const MAX_JSON_PARTS = 1_000_000;
export const MAX_JSON_SHAPES = 20_000;

const [QUOTE, BACKSLASH, COMMA, LIST, OBJECT, LIST_END, OBJECT_END] = Buffer.from('"\\,[{]}');
const RANDOM = new Int32Array(new Uint8Array(randomBytes(1024)).buffer); // so that nobody can prepare names with the same hash
const SLOTS = 1 << 18; // 13 times MAX_JSON_SHAPES, so a free slot is always near
const seen = new Int32Array(SLOTS); // one table for all calls: no call waits in the middle
const mix = (/** @type {number} */ h, /** @type {number} */ byte) => {
  const x = Math.imul(h ^ RANDOM[byte], 0x9e3779b1);
  return x ^ (x >>> 15);
};

/**
 * Is this JSON text too costly to parse? Two counts, both outside strings:
 * - parts: each "{", "[" and ",".
 * - shapes: each different start of an object, up to and with a name. {"a":1,"b":2} has two: "a", and "a" then "b".
 *   V8 keeps one hidden class for each, and these are the slow and large part. A name with another spelling
 *   (an escape) counts again, and so does the same name in another order.
 * @param {Buffer} bytes
 */
export function isTooCostlyJson(bytes, maxParts = MAX_JSON_PARTS, maxShapes = MAX_JSON_SHAPES) {
  if (bytes.length <= maxParts && bytes.length < 4 * maxShapes) return false; // a new name has 4 bytes or more
  seen.fill(0);
  /** @type {number[]} */
  const outer = [];
  let shape = 0; // 0 in a list, 1 in an object without names, then the hash of its names
  let nameNext = false;
  let parts = 0;
  let shapes = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === QUOTE) {
      let h = shape;
      for (i++; i < bytes.length && bytes[i] !== QUOTE; i++) {
        if (nameNext) h = mix(h, bytes[i]);
        if (bytes[i] !== BACKSLASH) continue;
        i++;
        if (nameNext) h = mix(h, bytes[i]);
      }
      if (!nameNext) continue;
      nameNext = false;
      shape = mix(h, QUOTE) || 1;
      let at = shape & (SLOTS - 1);
      while (seen[at] !== 0 && seen[at] !== shape) at = (at + 1) & (SLOTS - 1);
      if (seen[at] === shape) continue;
      seen[at] = shape;
      if (++shapes > maxShapes) return true;
    } else if (b === COMMA) {
      nameNext = shape !== 0;
      if (++parts > maxParts) return true;
    } else if (b === LIST || b === OBJECT) {
      outer.push(shape);
      nameNext = b === OBJECT;
      shape = nameNext ? 1 : 0;
      if (++parts > maxParts) return true;
    } else if (b === LIST_END || b === OBJECT_END) {
      shape = outer.pop() ?? 0;
      nameNext = false;
    }
  }
  return false;
}
