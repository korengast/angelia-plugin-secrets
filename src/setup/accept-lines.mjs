// The lines of `angelia accept --check` that the setup's own edit of the routing table gives, to the value.
// Another value at the same place, or another place, is somebody else's change.

const J = (v) => JSON.stringify(v);
const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
/** A place in the table as Angelia writes it: an unusual name is in quotes, and so is a profile name with a dot. */
const placeOf = (path) => path.map((p, i) => ((i === 1 && path[0] === 'profiles' && p.includes('.')) || !/^[\p{L}\p{M}\p{N}_@:#()+ .-]+$/u.test(p) ? J(p) : p)).join('.');
const valueAt = (table, path) => path.reduce((v, k) => (isMap(v) ? v[k] : undefined), table);

/** The code of the plugin itself, which the setup has just installed. */
export const isPluginCode = (line) => line.startsWith('plugin secrets: ');

/**
 * @param {any[]} changes as in table-tool.mjs
 * @param {any} table the table after them, as data
 * @returns {(line: string) => boolean}
 */
export function linesOf(changes, table) {
  const whole = new Set();
  /** Place -> the ends that a line there may have. */
  const ends = new Map();
  /** Place -> the parts of a list that may come or go. */
  const parts = new Map();
  const put = (map, place, v) => map.set(place, [...(map.get(place) ?? []), v]);
  const walk = (path, value) => {
    if (isMap(value)) {
      whole.add(`${placeOf(path)}: new`);
      for (const [k, v] of Object.entries(value)) walk([...path, k], v);
    }
    put(ends, placeOf(path), J(value));
    if (Array.isArray(value)) for (const v of value) put(parts, placeOf(path), `+ ${J(v)}`);
  };
  for (const c of changes) {
    const path = c.set ?? c.add ?? c.drop ?? c.take;
    const now = valueAt(table, path);
    if (c.set) walk(path, c.value);
    if (c.add) {
      put(ends, placeOf(path), J(now));
      put(parts, placeOf(path), `+ ${J(c.value)}`);
    }
    if (c.take) put(parts, placeOf(path), `- ${J(c.value)}`);
    if ((c.drop || c.take) && now === undefined) whole.add(`${placeOf(path)}: removed`);
    // The block around it came or went with it. A profile never does: its name is in the table before the setup.
    for (let n = 1; path[0] !== 'profiles' && n < path.length; n++) {
      const block = path.slice(0, n);
      if (c.set || c.add) whole.add(`${placeOf(block)}: new`);
      else if (valueAt(table, block) === undefined) whole.add(`${placeOf(block)}: removed`);
    }
  }
  return (line) => {
    if (whole.has(line)) return true;
    for (const [place, values] of ends) if (line.startsWith(`${place}: `) && values.some((v) => line === `${place}: ${v}` || line.endsWith(` → ${v}`))) return true;
    for (const [place, values] of parts) if (line.startsWith(`${place}: `) && line.slice(place.length + 2).split(', ').every((x) => values.includes(x))) return true;
    return false;
  };
}
