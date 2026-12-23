// Reads and edits Angelia's routing table with the code of the installed Angelia, so comments stay and the
// rules are Angelia's own. This file imports nothing of the plugin: on Linux the setup sends its text to a
// node of the user that owns the table (root never runs code that this user can change).

import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const isMap = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** @returns {Promise<any>} Angelia's own functions, and its YAML parser */
export async function loadAngelia(root) {
  const api = await import(pathToFileURL(join(root, 'dist/plugin/index.js')).href);
  return { ...api, yaml: createRequire(join(root, 'package.json'))('yaml') };
}

/** What the setup has to know of a table, as plain data. */
export function tableFacts(cfg, features = []) {
  const entry = cfg.plugins?.secrets;
  const off = (x) => (x.plugins?.secrets === undefined ? null : x.plugins.secrets === false);
  return {
    // Can the installed Angelia give a swipe answer to the plugin?
    canSwipe: features.includes('reply-handler'),
    owners: cfg.owners ?? [],
    originOwners: cfg.turn_origin?.owners ?? [],
    privatePaths: cfg.defaults?.private_paths ?? [],
    secrets: entry === undefined ? null : isMap(entry) ? { enabled: entry.enabled !== false, config: isMap(entry.config) ? entry.config : {} } : { enabled: entry === true, config: {} },
    profiles: Object.entries(cfg.profiles ?? {}).map(([name, p]) => ({
      name,
      backend: p.backend ?? 'claude-code',
      cwd: String(p.cwd ?? '').replace(/^~(?=\/|$)/, homedir()),
      sandbox: p.sandbox ?? null,
      mode: p.permission_mode ?? null,
      bin: p.bin ?? null,
      secretsOff: off(p),
    })),
    routes: (cfg.routes ?? []).map((r) => ({
      platform: r.platform,
      chat: String(r.chat),
      thread: r.thread === undefined || r.thread === null ? null : String(r.thread),
      profile: r.profile,
      backend: r.backend ?? null,
      secretsOff: off(r),
      owners: (r.owners ?? []).map(String),
      allow_from: (r.allow_from ?? []).map(String),
    })),
  };
}

/** The value at `path` as an editable mapping; made when it is not there. */
function mapAt(yaml, doc, path) {
  const node = doc.getIn(path, true);
  if (yaml.isMap(node)) return;
  if (node !== undefined && !(yaml.isScalar(node) && node.value === null)) {
    throw new Error(`"${path.join('.')}" in the routing table has a form that this setup does not edit (an alias, for example)`);
  }
  doc.setIn(path, doc.createNode({}));
}

/**
 * The text of a table after `changes`: a list of { set: path, value }, { add: path, value } (to a list, once),
 * { drop: path } and { take: path, value } (from a list). Comments stay.
 */
export function editTable(yaml, text, changes) {
  const doc = yaml.parseDocument(text);
  if (doc.errors.length > 0) throw new Error(`the routing table has a YAML error: ${doc.errors[0].message.split('\n')[0]}`);
  if (!yaml.isMap(doc.contents)) throw new Error('the routing table is not a mapping');
  for (const c of changes) {
    const path = c.set ?? c.add ?? c.drop ?? c.take;
    if (c.set || c.add) for (let i = 1; i < path.length; i++) mapAt(yaml, doc, path.slice(0, i));
    if (c.set) {
      // A value that is right already keeps its form and its comments.
      const now = doc.getIn(path, true);
      if (JSON.stringify(yaml.isNode(now) ? now.toJS(doc) : now) !== JSON.stringify(c.value)) doc.setIn(path, doc.createNode(c.value));
    } else if (c.drop) {
      if (doc.hasIn(path)) doc.deleteIn(path);
      const parent = doc.getIn(path.slice(0, -1), true);
      if (path.length > 1 && yaml.isMap(parent) && parent.items.length === 0) doc.deleteIn(path.slice(0, -1));
    } else {
      const list = doc.getIn(path, true);
      if (list !== undefined && !yaml.isSeq(list) && !(yaml.isScalar(list) && list.value === null)) throw new Error(`"${path.join('.')}" in the routing table is not a plain list`);
      const at = yaml.isSeq(list) ? list.items.findIndex((x) => (yaml.isNode(x) ? x.toJS(doc) : x) === c.value) : -1;
      if (c.add && at < 0) {
        if (yaml.isSeq(list)) list.add(doc.createNode(c.value));
        else doc.setIn(path, doc.createNode([c.value]));
      }
      if (c.take && at >= 0) {
        list.delete(at);
        if (list.items.length === 0) doc.deleteIn(path);
      }
    }
  }
  return doc.toString({ lineWidth: 0, flowCollectionPadding: false });
}

// As a program: node --input-type=module - facts <root of Angelia> <table>
// The text of the table is in front of this program (setupTable), so that it is the one that the setup checks and edits.
if (process.argv[2] === 'facts' && process.argv.length === 5) {
  const angelia = await loadAngelia(process.argv[3]);
  const table = process.argv[4];
  const facts = tableFacts(angelia.loadConfigText(/** @type {any} */ (globalThis).setupTable, table), angelia.CORE_FEATURES);
  process.stdout.write(`${JSON.stringify({ home: homedir(), ...facts })}\n`);
}
