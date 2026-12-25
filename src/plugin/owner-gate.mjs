import { listedOwner } from '../broker/policy.mjs';

export { listedOwner };

export function effectiveOwners(cfg, pluginOwners) {
  if (Array.isArray(pluginOwners) && pluginOwners.length > 0) {
    return pluginOwners;
  }
  const cfgOwners = cfg?.turn_origin?.owners;
  return Array.isArray(cfgOwners) ? cfgOwners : [];
}

/** Typed by a person in the chat just now: not held, not handed over by another agent, not from the app. */
function isLiveMessage(inbound) {
  return Boolean(inbound) && typeof inbound === 'object' && inbound.heldAt === undefined && inbound.origin === undefined && inbound.surface !== 'app';
}

/** The full WhatsApp id of the sender, which says if it is a phone number or a lid; null when Angelia did not say it. */
function fullId({ sender, senderJid }) {
  const id = String(sender).includes('@') ? sender : senderJid;
  return typeof id === 'string' && /^[^@]+@(?:s\.whatsapp\.net|lid)$/.test(id) && id.split('@')[0] === String(sender).split('@')[0] ? id : null;
}

/**
 * The owner id of the sender in a chat that others are in too, or null. The owners are the plugin's own list: the
 * route of a group can name more. Strict: WhatsApp has two ids for one person, a phone number and a lid, and the digits
 * alone do not say which. Here an owner written as 123 or 123@s.whatsapp.net is a phone number, and only 123@lid is a lid.
 */
export function ownerIdInSharedChat(ctx, cfg, pluginOwners) {
  const inbound = ctx?.inbound;
  if (!isLiveMessage(inbound)) return null;
  const owners = effectiveOwners(cfg, pluginOwners);
  const id = inbound.platform === 'whatsapp' ? fullId(inbound) : inbound.sender;
  return id && listedOwner(owners, inbound.platform, id) ? `${inbound.platform}:${id}` : null;
}

/**
 * The owner id of the sender in a private chat, or null. An owner written as 123 counts as a phone number and as a lid
 * here, as always: lists are written so. One written with its server counts only as that.
 */
export function ownerIdInDm(ctx, cfg, pluginOwners) {
  const inbound = ctx?.inbound;
  if (!isLiveMessage(inbound)) return null;
  if (inbound.isGroup !== false) return null;

  const owners = effectiveOwners(cfg, pluginOwners);
  const id = [inbound.sender, inbound.platform === 'whatsapp' ? fullId(inbound) : null].find((x) => x && listedOwner(owners, inbound.platform, x));
  return id ? `${inbound.platform}:${id}` : null;
}

export function ownerIdFromInbound(inbound) {
  return `${inbound.platform}:${inbound.sender}`;
}

export const isInstanceOwnerDm = (ctx, cfg, pluginOwners) => ownerIdInDm(ctx, cfg, pluginOwners) !== null;
