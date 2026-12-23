import { listedOwner } from '../broker/policy.mjs';

export { listedOwner };

export function effectiveOwners(cfg, pluginOwners) {
  if (Array.isArray(pluginOwners) && pluginOwners.length > 0) {
    return pluginOwners;
  }
  const cfgOwners = cfg?.turn_origin?.owners;
  return Array.isArray(cfgOwners) ? cfgOwners : [];
}

export function isInstanceOwnerDm(ctx, cfg, pluginOwners) {
  const inbound = ctx?.inbound;
  if (!inbound || typeof inbound !== 'object') return false;
  if (inbound.isGroup !== false) return false;
  if (inbound.heldAt !== undefined) return false;
  if (inbound.origin !== undefined) return false;
  if (inbound.surface === 'app') return false;

  const owners = effectiveOwners(cfg, pluginOwners);
  if (owners.length === 0) return false;

  return listedOwner(owners, inbound.platform, inbound.sender);
}

export function ownerIdFromInbound(inbound) {
  return `${inbound.platform}:${inbound.sender}`;
}
