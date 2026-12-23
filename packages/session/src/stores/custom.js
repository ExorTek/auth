import { isFunction } from '@exortek/shared/predicates';
import { createCustomStoreValidator } from '@exortek/shared/custom-store';
import { invalidArgument } from '../internal/guards.js';

const validate = createCustomStoreValidator({
  required: ['get', 'put', 'update', 'revoke', 'revokeAllForUser', 'revokeAllExcept', 'listByUser', 'countActive'],
  optional: ['consume', 'setUserCutoff', 'getUserCutoff'],
  wrap: invalidArgument,
});

/**
 * Wrap a user-supplied store into the `SessionStore` interface. Validates the
 * required methods at construction time (not on first use) and promotes sync
 * implementations to the async interface.
 *
 * Required: `get`, `put`, `update`, `revoke`, `revokeAllForUser`,
 * `revokeAllExcept`, `listByUser`, `countActive`.
 * Optional: `consume` — atomic single-claim revoke used by `rotate()`;
 * `setUserCutoff` / `getUserCutoff` — the per-user cut-off that lets
 * `revokeAllForUser` catch a session a `rotate()` in flight stores after the
 * revocation listed the user's sessions, and ends the impersonation sessions
 * a revoked admin started; `_stop` — wrapped verbatim (a sync cleanup, not
 * promisified).
 *
 * @param {any} impl  A partial `SessionStore`; methods may be sync.
 * @returns {import('./memory.js').SessionStore}
 */
export function customStore(impl) {
  const store = validate(impl);
  // `_stop` clears a sweep timer; keep it a synchronous fire-and-forget rather
  // than promoting it to a Promise like the data methods.
  if (isFunction(impl._stop)) {
    /** @type {any} */ (store)._stop = () => /** @type {{ _stop: () => void }} */ (impl)._stop();
  }
  return /** @type {import('./memory.js').SessionStore} */ (/** @type {unknown} */ (store));
}
