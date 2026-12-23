/**
 * Secrets at rest. Authorization codes, refresh tokens and device codes are
 * bearer credentials: whoever reads one out of a store (a Redis dump, a
 * backup, a replica) can use it. The grant layer therefore keys every
 * record by `base64url(sha256(secret))` and hands the raw value only to the
 * client, so a leaked store yields digests that cannot be presented.
 *
 * The wrappers sit between the server and ANY store — built-in, Redis or
 * custom — so a custom store benefits without implementing anything. The
 * secrets are high-entropy random values, which is why a plain digest (no
 * salt, no key stretching) is the right tool here.
 */
import { createHash } from 'node:crypto';

/**
 * @param {string} secret
 * @returns {string}
 */
export function secretDigest(secret) {
  return createHash('sha256').update(secret).digest('base64url');
}

/**
 * @param {import('./stores.js').AuthCodeStore} store
 * @returns {import('./stores.js').AuthCodeStore}
 */
export function digestAuthCodeStore(store) {
  /** @type {import('./stores.js').AuthCodeStore} */
  const wrapped = {
    save: (code, record, ttlMs) => store.save(secretDigest(code), record, ttlMs),
    consume: code => store.consume(secretDigest(code)),
  };
  if (typeof store.peek === 'function') {
    wrapped.peek = code => store.peek?.(secretDigest(code));
  }
  if (typeof store.redeem === 'function') {
    wrapped.redeem = code => store.redeem?.(secretDigest(code));
  }
  return wrapped;
}

/**
 * @param {import('./stores.js').RefreshStore} store
 * @returns {import('./stores.js').RefreshStore}
 */
export function digestRefreshStore(store) {
  const keyed = (/** @type {import('./stores.js').RefreshRecord} */ record) => ({
    ...record,
    token: secretDigest(record.token),
  });
  return {
    save: record => store.save(keyed(record)),
    get: token => store.get(secretDigest(token)),
    rotate: (oldToken, next) => store.rotate(secretDigest(oldToken), keyed(next)),
    revokeFamily: (familyId, ttlMs) => store.revokeFamily(familyId, ttlMs),
  };
}
