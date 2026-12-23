/**
 * The scopes a flow asks for, and what the provider granted of them.
 */
import { isArray, isNonEmptyString } from '@exortek/shared/predicates';

/** @typedef {import('../providers/_base.js').ResolvedProvider} ResolvedProvider */

/**
 * @param {ResolvedProvider} provider
 * @param {string[] | undefined} override
 * @returns {string[]}
 */
export function resolveScopes(provider, override) {
  const base = override ?? provider.scope ?? provider.def.defaultScopes ?? [];
  // OIDC issues an id_token off the `openid` scope. A provider that
  // rejects an explicit `openid` (Apple) opts out with autoOpenidScope.
  if (provider.kind === 'oidc' && provider.def.autoOpenidScope !== false && !base.includes('openid')) {
    return ['openid', ...base];
  }
  return base;
}

/**
 * The requested scopes the provider did not grant. RFC 6749 §3.3 writes the
 * granted `scope` space-delimited; GitHub separates it with commas and Twitch
 * sends a JSON array, so all three are read. No scope name of a preset
 * contains a comma.
 *
 * @param {string[]} requested
 * @param {unknown} grantedScope  the token response `scope`
 * @returns {string[]}
 */
export function narrowedScopes(requested, grantedScope) {
  const granted = isArray(grantedScope)
    ? grantedScope.filter(isNonEmptyString)
    : isNonEmptyString(grantedScope)
      ? grantedScope.split(/[\s,]+/).filter(Boolean)
      : [];
  if (granted.length === 0) {
    return [];
  }
  const set = new Set(granted);
  return requested.filter(s => s !== 'openid' && !set.has(s));
}
