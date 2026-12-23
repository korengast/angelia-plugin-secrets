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

/**
 * The owner ids for the chosen chat. WhatsApp can name one person by a number or by a @lid id: when the table
 * has exactly one WhatsApp owner and one of the two is a @lid, both are this person. The ids are written without
 * "@lid": Angelia gives the plugin a sender without it, so an owner written with it would never match.
 */
export function ownersFor(chat, facts) {
  const raw = [...facts.owners, ...facts.originOwners].filter((o) => o.startsWith(`${chat.platform}:`));
  const others = [...new Set(raw.map(bareId))];
  const isOther = others.length === 1 && others[0] !== chat.id;
  return isOther && chat.chat.endsWith('@lid') !== raw[0].endsWith('@lid') ? [chat.id, others[0]] : [chat.id];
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
