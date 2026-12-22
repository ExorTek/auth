import { randomUUID } from 'node:crypto';

import { seal, unseal } from '@exortek/crypto';
import { isArray, isBytes, isFunction, isString } from '@exortek/shared/predicates';

import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';
import { assertSecretLength } from './internal/secret.js';
import { serialiseCookie, serialiseDeleteCookie } from './cookie.js';
import { parseDuration, sealTtlSeconds } from './internal/duration.js';
import { readCookie, splitCookieConfig } from './internal/request.js';

// Purpose tag: a session token must not pass as a device cookie, nor the reverse.
const TRUSTED_DEVICE_TYP = 'td';

/**
 * "Trusted device" cookie — long-lived, opaque, HMAC-authenticated
 * cookie separate from the session cookie. The classic use case is the
 * 2FA "remember this device for 30 days" tick-box: on subsequent logins
 * the caller can skip the TOTP prompt when this cookie is present and
 * valid.
 *
 * Deliberately kept independent from `createSessionManager` — the two
 * live at different scopes (the session cookie is per-session, the
 * trusted-device cookie is per-user across many sessions), so they
 * don't share config or a store.
 *
 * @param {{
 *   secret:   string | Buffer | Uint8Array | Array<string | Buffer | Uint8Array>,
 *   ttl:      string | number,           // e.g. '30d'
 *   cookie?:  Omit<import('./cookie.js').CookieOptions, 'maxAge' | 'expires'> & { name?: string },
 *   revokedBefore?: (userId: string) => number | undefined | null | Promise<number | undefined | null>,  // epoch ms; cookies issued earlier are refused. A Promise needs verifyAsync()
 *   isDeviceRevoked?: (userId: string, deviceId: string) => boolean | Promise<boolean>,  // only `false` keeps the device; cookies without a device id are refused. A Promise needs verifyAsync()
 * }} config
 */
export function createTrustedDeviceCookie(config) {
  assertObject(config, 'createTrustedDeviceCookie.config');
  const secret = isArray(config.secret) ? config.secret : [config.secret];
  if (secret.length === 0 || secret.some(s => !isString(s) && !isBytes(s))) {
    throw invalidArgument(
      'createTrustedDeviceCookie.config.secret must be a non-empty string / Buffer / Uint8Array (or an array of those)',
    );
  }
  for (const s of secret) {
    assertSecretLength(s, 'createTrustedDeviceCookie.config.secret');
  }
  const ttlMs = parseDuration(config.ttl, 'ttl');
  // A sealed cookie is otherwise valid until it expires, wherever it was
  // copied to. `revokedBefore` lets the app invalidate a user's devices
  // server-side ("forget all devices", password change) by recording a
  // timestamp — every cookie issued before it stops verifying.
  const revokedBefore = config.revokedBefore;
  if (revokedBefore !== undefined && !isFunction(revokedBefore)) {
    throw invalidArgument('createTrustedDeviceCookie.config.revokedBefore must be a function');
  }
  const isDeviceRevoked = config.isDeviceRevoked;
  if (isDeviceRevoked !== undefined && !isFunction(isDeviceRevoked)) {
    throw invalidArgument('createTrustedDeviceCookie.config.isDeviceRevoked must be a function');
  }
  const { name: cookieName, options: cookieOptions } = splitCookieConfig(config.cookie, '__Host-td');

  // The cookie checks that need no revocation lookup. Returns the payload
  // of a valid, unexpired cookie that belongs to `userId`, else null.
  /**
   * @param {any} req
   * @param {string} userId
   * @param {number} now
   * @returns {Record<string, any> | null}
   */
  function readPayload(req, userId, now) {
    if (typeof userId !== 'string' || userId.length === 0) {
      return null;
    }
    const token = readCookie(req, cookieName);
    if (!token) {
      return null;
    }
    try {
      const { payload } = unseal(token, secret, { now });
      const claims = /** @type {Record<string, any> | undefined} */ (payload);
      return claims && claims.typ === TRUSTED_DEVICE_TYP && claims.uid === userId ? claims : null;
    } catch {
      return null;
    }
  }

  // `null` / `undefined` mean "no cutoff". Anything else must be a finite
  // number; a value we cannot read counts as revoked rather than skipped.
  /**
   * @param {unknown} cutoff
   * @param {Record<string, any>} payload
   */
  function isRevoked(cutoff, payload) {
    if (cutoff === undefined || cutoff === null) {
      return false;
    }
    if (typeof cutoff !== 'number' || !Number.isFinite(cutoff)) {
      return true;
    }
    return typeof payload.iat !== 'number' || payload.iat < cutoff;
  }

  // Sync path: a Promise is truthy and unreadable, so it is a programmer error.
  /**
   * @template T
   * @param {T} value
   * @param {string} hook
   */
  function settled(value, hook) {
    if (!isPromiseLike(value)) {
      return value;
    }
    // Observe it so the discarded promise cannot surface as an unhandled
    // rejection on top of the error below.
    Promise.resolve(value).catch(() => {});
    throw invalidArgument(
      `createTrustedDeviceCookie.config.${hook} returned a Promise — use trustedDevice.verifyAsync()`,
    );
  }

  /** @param {Record<string, any>} payload */
  function hasDeviceId(payload) {
    return isString(payload.did) && payload.did.length > 0;
  }

  return {
    /**
     * Mint a trusted-device cookie for a user. Call this at 2FA completion
     * when the user ticked "remember me on this device".
     *
     * `deviceId` names this device for `isDeviceRevoked`; a random one is
     * generated when omitted.
     *
     * `extraClaims` keys named `uid`, `did`, `iat`, or `exp` are ignored —
     * the reserved fields always win.
     *
     * @param {string} userId
     * @param {{ now?: number, deviceId?: string, extraClaims?: object }} [options]
     * @returns {string}   Set-Cookie header value.
     */
    issue(userId, options = {}) {
      assertNonEmptyString(userId, 'trustedDevice.issue.userId');
      const now = options.now ?? Date.now();
      const deviceId = options.deviceId ?? randomUUID();
      assertNonEmptyString(deviceId, 'trustedDevice.issue.options.deviceId');
      // Reserved fields are written AFTER the extraClaims spread so a
      // caller-supplied (possibly user-influenced) claims object can
      // never clobber uid/did/iat/exp — extraClaims.uid overriding the
      // userId argument would let one user's cookie verify as another's.
      const payload = {
        ...(options.extraClaims ?? {}),
        uid: userId,
        did: deviceId,
        iat: now,
        exp: now + ttlMs,
        typ: TRUSTED_DEVICE_TYP,
      };
      const token = seal(payload, secret[0], { ttlSeconds: sealTtlSeconds(ttlMs), now });
      return serialiseCookie(cookieName, token, {
        ...cookieOptions,
        maxAge: Math.floor(ttlMs / 1000),
      });
    },

    /**
     * Check whether the incoming request carries a trusted-device
     * cookie belonging to `userId`. Returns `true` on a valid,
     * unexpired, correctly-scoped cookie; `false` otherwise.
     *
     * Synchronous, so `revokedBefore` must be too. A `revokedBefore` that
     * returns a Promise is a programmer error and throws `INVALID_ARGUMENT`
     * (a Promise is truthy, so ignoring it would let revoked devices
     * through) — use {@link verifyAsync} for an async lookup. Any other
     * failure, including a `revokedBefore` that returns something other
     * than a finite number, `null` or `undefined`, yields `false`.
     *
     * @param {any} req
     * @param {string} userId
     * @param {{ now?: number }} [options]
     * @returns {boolean}
     */
    verify(req, userId, options = {}) {
      const payload = readPayload(req, userId, options.now ?? Date.now());
      if (!payload) {
        return false;
      }
      let cutoff;
      if (revokedBefore) {
        try {
          cutoff = revokedBefore(userId);
        } catch {
          return false;
        }
        cutoff = settled(cutoff, 'revokedBefore');
      }
      if (isRevoked(cutoff, payload)) {
        return false;
      }
      if (!isDeviceRevoked) {
        return true;
      }
      if (!hasDeviceId(payload)) {
        return false;
      }
      let revoked;
      try {
        revoked = isDeviceRevoked(userId, payload.did);
      } catch {
        return false;
      }
      return settled(revoked, 'isDeviceRevoked') === false;
    },

    /**
     * Same as {@link verify}, but awaits `revokedBefore` so it can read a
     * database or Redis ("forget all devices" timestamp), and `isDeviceRevoked`.
     * Never throws: a rejecting or malformed hook fails closed with `false`.
     *
     * @param {any} req
     * @param {string} userId
     * @param {{ now?: number }} [options]
     * @returns {Promise<boolean>}
     */
    async verifyAsync(req, userId, options = {}) {
      const payload = readPayload(req, userId, options.now ?? Date.now());
      if (!payload) {
        return false;
      }
      let cutoff;
      if (revokedBefore) {
        try {
          cutoff = await revokedBefore(userId);
        } catch {
          return false;
        }
      }
      if (isRevoked(cutoff, payload)) {
        return false;
      }
      if (!isDeviceRevoked) {
        return true;
      }
      if (!hasDeviceId(payload)) {
        return false;
      }
      try {
        return (await isDeviceRevoked(userId, payload.did)) === false;
      } catch {
        return false;
      }
    },

    /**
     * The device id in the request's cookie, for listing or forgetting
     * devices. Checks the seal, expiry and owner, not revocation: use
     * {@link verify} to decide anything.
     *
     * @param {any} req
     * @param {string} userId
     * @param {{ now?: number }} [options]
     * @returns {string | null}
     */
    readDeviceId(req, userId, options = {}) {
      const payload = readPayload(req, userId, options.now ?? Date.now());
      return payload && hasDeviceId(payload) ? payload.did : null;
    },

    /**
     * Produce a delete-cookie header value — call this on explicit
     * logout / "forget this device" flows.
     * @returns {string}
     */
    revoke() {
      return serialiseDeleteCookie(cookieName, cookieOptions);
    },

    get cookieName() {
      return cookieName;
    },
  };
}

/**
 * @param {unknown} value
 * @returns {value is PromiseLike<unknown>}
 */
function isPromiseLike(value) {
  return value !== null && typeof value === 'object' && isFunction(/** @type {{ then?: unknown }} */ (value).then);
}
