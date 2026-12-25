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

/**
 * The owner id of the sender in a chat that others are in too, or null. The owners are the plugin's own list: the
 * route of a group can name more. WhatsApp has two ids for one person; Angelia gives the digits as `sender`, and says
 * in `senderJid` when they are a lid, so an owner written as ...@lid counts too.
 */
export function ownerIdInSharedChat(ctx, cfg, pluginOwners) {
  const inbound = ctx?.inbound;
  if (!isLiveMessage(inbound)) return null;
  const owners = effectiveOwners(cfg, pluginOwners);
  const ids = [inbound.sender, ...(inbound.senderJid === `${inbound.sender}@lid` ? [inbound.senderJid] : [])];
  const id = ids.find((x) => listedOwner(owners, inbound.platform, x));
  return id === undefined ? null : `${inbound.platform}:${id}`;
}

export function isInstanceOwnerDm(ctx, cfg, pluginOwners) {
  const inbound = ctx?.inbound;
  if (!isLiveMessage(inbound)) return false;
  if (inbound.isGroup !== false) return false;

  const owners = effectiveOwners(cfg, pluginOwners);
  if (owners.length === 0) return false;

  return listedOwner(owners, inbound.platform, inbound.sender);
}

export function ownerIdFromInbound(inbound) {
  return `${inbound.platform}:${inbound.sender}`;
}
