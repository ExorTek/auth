/**
 * Per-user revocation cut-off. revokeAllForUser() lists a user's sessions and
 * revokes them; a rotate() that had already spent its old session stores the
 * successor a moment later, after the list was read. The cut-off, written
 * before the list is read, lets that rotate() see the revocation and revoke
 * its own successor.
 */

import { isFunction } from '@exortek/shared/predicates';

// A cut-off only has to outlive a rotate() that is in flight.
export const USER_CUTOFF_TTL_MS = 5 * 60_000;

/**
 * How long a cut-off is kept. It also ends the impersonation sessions the
 * user started (see `verify()`), and those live up to `impersonationTtl`
 * from their start, so with impersonation on it is kept that long.
 *
 * @param {{ impersonationEnabled?: boolean, impersonationTtlMs?: number }} ctx
 * @returns {number}
 */
export function cutoffTtlMs(ctx) {
  return ctx.impersonationEnabled ? Math.max(USER_CUTOFF_TTL_MS, ctx.impersonationTtlMs ?? 0) : USER_CUTOFF_TTL_MS;
}

/**
 * @param {import('../stores/memory.js').SessionStore} store
 * @param {string} uid
 * @param {string | null} keep  sid whose lineage survives the revocation
 * @param {number} [ttlMs]
 */
export async function recordUserCutoff(store, uid, keep, ttlMs = USER_CUTOFF_TTL_MS) {
  if (isFunction(store.setUserCutoff)) {
    await store.setUserCutoff(uid, { at: Date.now(), keep }, ttlMs);
  }
}

/**
 * When a login happened: `authAt`, or `issuedAt` for a record written before
 * `authAt` existed.
 *
 * @param {Record<string, any>} record
 * @returns {number}
 */
export const loginTime = record => (typeof record.authAt === 'number' ? record.authAt : record.issuedAt);
