// The lines of `angelia accept --check` that the setup's own edit of the routing table gives, to the value.
// Another value at the same place, or another place, is somebody else's change.

const J = (v) => JSON.stringify(v);
const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
/** A place in the table as Angelia writes it: an unusual name is in quotes, and so is a profile name with a dot. */
const placeOf = (path) => path.map((p, i) => ((i === 1 && path[0] === 'profiles' && p.includes('.')) || !/^[\p{L}\p{M}\p{N}_@:#()+ .-]+$/u.test(p) ? J(p) : p)).join('.');
const isJson = (text) => {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
};

/** The code of the plugin itself, which the setup has just installed. */
export const isPluginCode = (line) => line.startsWith('plugin secrets: ');

/**
 * The lines between two tables that the setup knows itself: the text that it read and checked, and the same text with
 * its own edit. Neither may come from a later look at the disk: what an agent wrote there would count as the setup's.
 * A block is listed as "new" only when it was not in the first table, and each field in it has a line of its own.
 * @param {any} was @param {any} now both as data, right from the YAML
 * @returns {(line: string) => boolean}
 */
export function linesOf(was, now) {
  const whole = new Set();
  /** Place -> the value at the end. The one before it can be a default of Angelia, which the text does not have. */
  const ends = new Map();
  const walk = (path, from, to) => {
    const a = from ?? undefined;
    const b = to ?? undefined;
    if (J(a) === J(b)) return;
    const place = placeOf(path);
    if ((isMap(a) || a === undefined) && isMap(b)) {
      if (a === undefined) whole.add(`${place}: new`);
      for (const k of new Set([...Object.keys(a ?? {}), ...Object.keys(b)])) walk([...path, k], a?.[k], b[k]);
      return;
    }
    if (Array.isArray(a ?? b) && Array.isArray(b ?? a)) {
      const parts = [...(b ?? []).filter((x) => !a?.includes(x)).map((x) => `+ ${J(x)}`), ...(a ?? []).filter((x) => !b?.includes(x)).map((x) => `- ${J(x)}`)];
      if (parts.length > 0) whole.add(`${place}: ${parts.join(', ')}`);
      if (a === undefined) whole.add(`${place}: ${J(b)}`);
      else whole.add(b === undefined ? `${place}: removed` : `${place}: ${J(a)} → ${J(b)}`);
      return;
    }
    if (b === undefined) {
      whole.add(`${place}: removed`);
      // Angelia can keep the block itself, as a default; then its fields have the lines.
      if (isMap(a)) for (const [k, v] of Object.entries(a)) walk([...path, k], v, undefined);
      return;
    }
    if (a === undefined) whole.add(`${place}: ${J(b)}`);
    ends.set(place, J(b));
  };
  for (const k of new Set([...Object.keys(was), ...Object.keys(now)])) walk([k], was[k], now[k]);
  return (line) => {
    if (whole.has(line)) return true;
    for (const [place, end] of ends) {
      if (line.startsWith(`${place}: `) && line.endsWith(` → ${end}`) && isJson(line.slice(place.length + 2, -(end.length + 3)))) return true;
    }
    return false;
  };
}
