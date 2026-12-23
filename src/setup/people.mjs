// Which chat is the owner's, and which profiles may log in from where. Texts for the questions never show
// an id: a person knows a chat by its app and its profile.

const APP = { whatsapp: 'WhatsApp', telegram: 'Telegram' };
/** As Angelia names a sender: without the server, for a phone number and for a @lid id. */
const bareId = (id) => id.replace(/@(?:s\.whatsapp\.net|lid)$/, '');
const isGroup = (r) => (r.platform === 'telegram' ? r.chat.startsWith('-') : /@(?:g\.us|broadcast|newsletter)$/.test(r.chat));
const chatKey = (r) => `${r.platform}:${r.chat}`;
const fullKey = (r) => `${chatKey(r)}${r.thread ? `:${r.thread}` : ''}`;
const ownerId = (r) => `${r.platform}:${bareId(r.chat)}`;

/** The direct chats of a table, one per person and app. */
export function directChats(facts) {
  const seen = new Map();
  for (const r of facts.routes) if (!isGroup(r) && !seen.has(ownerId(r))) seen.set(ownerId(r), r);
  const list = [...seen.values()].map((r) => ({ id: ownerId(r), chat: chatKey(r), platform: r.platform, profile: r.profile, label: `${APP[r.platform] ?? r.platform}, the direct chat of the profile "${r.profile}"` }));
  // Two that read the same get the last digits.
  const same = (c) => list.filter((x) => x.label === c.label).length > 1;
  return list.map((c) => (same(c) ? { ...c, label: `${c.label} (the number that ends in ${c.id.replace(/@.*$/, '').slice(-3)})` } : c));
}

/** Is the secrets plugin turned off for this chat, by its route or its profile? Then where; else null. */
export function secretsOffAt(chat, facts) {
  const route = facts.routes.find((r) => chatKey(r) === chat.chat);
  if (route?.secretsOff !== null && route?.secretsOff !== undefined) return route.secretsOff ? 'its route' : null;
  return facts.profiles.find((p) => p.name === chat.profile)?.secretsOff ? `the profile "${chat.profile}"` : null;
}

/** Do the commands of this profile's agent run in a sandbox? */
export const isBoxed = (p) => (p.backend === 'claude-code' ? p.sandbox === true && p.mode === 'acceptEdits' : p.backend === 'codex' && p.sandbox !== false);

/** On a Mac: the profiles whose agent can run a command outside a sandbox. A chat can give its profile another program. */
export function openOnMac(facts) {
  // Angelia puts agy in a sandbox on macOS. The one of pi lets a command ask another app to act for it, so it does not count.
  const boxed = (p) => isBoxed(p) || (p.backend === 'agy' && p.sandbox !== false);
  return facts.profiles.filter((p) => [p.backend, ...facts.routes.filter((r) => r.profile === p.name && r.backend).map((r) => r.backend)]
    .some((backend) => !boxed({ ...p, backend }))).map((p) => p.name);
}

/** Why an agent of this profile counts as one without a sandbox, for a list of names. */
export const whyOpen = (p) => (p.sandbox === true && p.backend === 'claude-code' ? 'it has a sandbox, but its commands run without a question' : 'no sandbox');

/**
 * The owner ids for the chosen chat. WhatsApp names one person by a number or by a @lid id, and nobody but the owner
 * knows which belong together. When the table has exactly one WhatsApp owner, of the other kind, it is this person.
 * Any other owner that could be the second id of this person is in `perhaps`: ask, never guess, since an owner can say
 * yes to logins. The ids are written without "@lid": Angelia gives the plugin a sender without it.
 * @returns {{ owners: string[], perhaps: string[] }}
 */
export function ownersFor(chat, facts) {
  const raw = [...facts.owners, ...facts.originOwners].filter((o) => o.startsWith(`${chat.platform}:`));
  const listed = [...new Set(raw.map(bareId))];
  const others = listed.filter((id) => id !== chat.id);
  if (chat.platform !== 'whatsapp') return { owners: [chat.id], perhaps: [] };
  const isLid = (id) => raw.includes(`${id}@lid`);
  // Each person has one number and one @lid.
  const perhaps = others.filter((id) => chat.chat.endsWith('@lid') !== isLid(id));
  return perhaps.length === 1 && listed.length === 1 ? { owners: [chat.id, perhaps[0]], perhaps: [] } : { owners: [chat.id], perhaps };
}

/**
 * Where each profile may ask for a login: the owner's direct chat, and groups where nobody but the owner can
 * talk to the agent. Other groups are named, so the owner knows that they were left out.
 * @returns {{ name: string, chats: string[], groups: number, left: number }[]}
 */
export function loginProfiles(facts, owners) {
  const mine = new Set(owners);
  const alone = (r) => [...r.allow_from, ...r.owners].every((x) => mine.has(`${r.platform}:${bareId(x)}`));
  return facts.profiles.map(({ name }) => {
    const routes = facts.routes.filter((r) => r.profile === name);
    const direct = routes.filter((r) => !isGroup(r) && mine.has(ownerId(r)));
    const groups = routes.filter((r) => isGroup(r));
    const own = groups.filter((r) => r.owners.length > 0 && alone(r));
    return { name, chats: [...new Set([...direct, ...own].map(fullKey))], groups: own.length, left: groups.length - own.length };
  });
}
