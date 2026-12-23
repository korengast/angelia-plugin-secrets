// Parse `/secret policy ...` (owner DM only). Returns { edit } for the broker's /owner/policy
// route, or { error } with the usage line.

export const POLICY_USAGE = [
  'Usage:',
  '/secret policy show',
  '/secret policy set action <name> <level>',
  '/secret policy set entry <title or title/username> <level>',
  '/secret policy set group <group> <level>',
  '/secret policy set default <level>   (also: set money <level>)',
  '/secret policy money-tags <tag,tag,...>',
  '/secret policy grant <profile> <action>   (a secret: grant <profile> secret <NAME>)',
  '/secret policy revoke <profile> <action>  (a secret: revoke <profile> secret <NAME>)',
  '/secret policy rm-action <name>',
  'Levels: none | window:<N>m|h|d (for example window:8h) | every | 2fa. Use "unset" to remove an override.',
].join('\n');

/** After a weaker default level: which money sites still ask each time, and which do not. '' for any other edit. */
export function weakDefaultNote(edit) {
  if (edit.op !== 'set' || edit.kind !== 'default' || !/^(?:none|window:)/i.test(edit.level)) return '';
  return 'A bank, card or broker that the plugin knows keeps its own level (money, see below). For any other, tag the vault entry "bank" or add the site to money_hosts in the policy file.';
}

function unquote(s) {
  const t = s.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) return t.slice(1, -1);
  return t;
}

/** `text` is everything after "/secret policy". */
export function parsePolicyCommand(text) {
  const raw = String(text ?? '').trim();
  const fail = (why) => ({ error: why ? `${why}\n${POLICY_USAGE}` : POLICY_USAGE });
  if (!raw || raw.toLowerCase() === 'show') return { edit: { op: 'show' } };
  const m = /^(\S+)\s*([\s\S]*)$/.exec(raw);
  const sub = m[1].toLowerCase();
  const rest = m[2].trim();
  const words = rest ? rest.split(/\s+/) : [];
  if (sub === 'set') {
    const kind = (words[0] ?? '').toLowerCase();
    if (kind === 'default' || kind === 'money') {
      if (words.length !== 2) return fail(`set ${kind} takes one level`);
      return { edit: { op: 'set', kind, level: words[1] } };
    }
    if (!['action', 'entry', 'group'].includes(kind)) return fail('set needs action, entry, group, default or money');
    if (words.length < 3) return fail(`set ${kind} needs a name and a level`);
    const afterKind = rest.slice(rest.indexOf(words[0]) + words[0].length);
    const lastSpace = afterKind.trimEnd().search(/\s\S+$/);
    const name = unquote(afterKind.slice(0, lastSpace));
    const level = words[words.length - 1];
    if (!name) return fail(`set ${kind} needs a name`);
    return { edit: { op: 'set', kind, name, level } };
  }
  if (sub === 'money-tags') {
    const tags = rest.split(',').map((t) => t.trim()).filter(Boolean);
    if (tags.length === 0) return fail('give the tags, comma separated');
    return { edit: { op: 'money-tags', tags } };
  }
  if (sub === 'grant' || sub === 'revoke') {
    if (words.length === 3 && words[1].toLowerCase() === 'secret') {
      return { edit: { op: sub, profile: words[0], name: words[2], secret: true } };
    }
    if (words.length !== 2) return fail(`${sub} takes a profile and an action name (or: secret <NAME>)`);
    return { edit: { op: sub, profile: words[0], name: words[1] } };
  }
  if (sub === 'rm-action') {
    if (words.length !== 1) return fail('rm-action takes one action name');
    return { edit: { op: 'rm-action', name: words[0] } };
  }
  return fail(`unknown policy command "${sub}"`);
}
