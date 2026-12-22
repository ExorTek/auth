/**
 * The scopes a flow asks for, and what the provider granted of them.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';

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
 * @param {string[]} requested
 * @param {unknown} grantedScope  the token response `scope` (space-delimited)
 * @returns {string[]}
 */
export function narrowedScopes(requested, grantedScope) {
  if (!isNonEmptyString(grantedScope)) {
    return [];
  }
  const granted = new Set(grantedScope.split(/\s+/));
  return requested.filter(s => s !== 'openid' && !granted.has(s));
}
