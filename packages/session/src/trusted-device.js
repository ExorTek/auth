import { seal, unseal } from '@exortek/crypto';
import { isArray, isBytes, isFunction, isString } from '@exortek/shared/predicates';

import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';
import { assertSecretLength } from './internal/secret.js';
import { parseCookies, serialiseCookie, serialiseDeleteCookie } from './cookie.js';
import { parseDuration } from './internal/duration.js';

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
  const cookieName = config.cookie?.name ?? '__Host-td';
  const cookieOptions = { ...config.cookie };
  delete cookieOptions.name;

  // The cookie checks that need no revocation lookup. Returns the payload
  // of a valid, unexpired cookie that belongs to `userId`, else null.
  function readPayload(req, userId, now) {
    if (typeof userId !== 'string' || userId.length === 0) {
      return null;
    }
    const headers = req?.headers;
    if (!headers) {
      return null;
    }
    const cookieHeader = isFunction(headers.get) ? headers.get('cookie') : (headers.cookie ?? headers.Cookie);
    if (!cookieHeader) {
      return null;
    }
    const token = parseCookies(cookieHeader)[cookieName];
    if (!token) {
      return null;
    }
    try {
      const { payload } = unseal(token, secret, { now });
      return payload && payload.typ === TRUSTED_DEVICE_TYP && payload.uid === userId ? payload : null;
    } catch {
      return null;
    }
  }

  // `null` / `undefined` mean "no cutoff". Anything else must be a finite
  // number; a value we cannot read counts as revoked rather than skipped.
  function isRevoked(cutoff, payload) {
    if (cutoff === undefined || cutoff === null) {
      return false;
    }
    if (typeof cutoff !== 'number' || !Number.isFinite(cutoff)) {
      return true;
    }
    return typeof payload.iat !== 'number' || payload.iat < cutoff;
  }

  return {
    /**
     * Mint a trusted-device cookie for a user. Call this at 2FA completion
     * when the user ticked "remember me on this device".
     *
     * `extraClaims` keys named `uid`, `iat`, or `exp` are ignored — the
     * reserved fields always win.
     *
     * @param {string} userId
     * @param {{ now?: number, extraClaims?: object }} [options]
     * @returns {string}   Set-Cookie header value.
     */
    issue(userId, options = {}) {
      assertNonEmptyString(userId, 'trustedDevice.issue.userId');
      const now = options.now ?? Date.now();
      // Reserved fields are written AFTER the extraClaims spread so a
      // caller-supplied (possibly user-influenced) claims object can
      // never clobber uid/iat/exp — extraClaims.uid overriding the
      // userId argument would let one user's cookie verify as another's.
      const payload = {
        ...(options.extraClaims ?? {}),
        uid: userId,
        iat: now,
        exp: now + ttlMs,
        typ: TRUSTED_DEVICE_TYP,
      };
      const token = seal(payload, secret[0], { ttl: Math.max(1, Math.ceil(ttlMs / 1000)), now });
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
      }
      if (isPromiseLike(cutoff)) {
        // Observe it so the discarded promise cannot surface as an
        // unhandled rejection on top of the error below.
        Promise.resolve(cutoff).catch(() => {});
        throw invalidArgument(
          'createTrustedDeviceCookie.config.revokedBefore returned a Promise — use trustedDevice.verifyAsync()',
        );
      }
      return !isRevoked(cutoff, payload);
    },

    /**
     * Same as {@link verify}, but awaits `revokedBefore` so it can read a
     * database or Redis ("forget all devices" timestamp). Never throws: a
     * rejecting or malformed `revokedBefore` fails closed with `false`.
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
      return !isRevoked(cutoff, payload);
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

function isPromiseLike(value) {
  return value !== null && typeof value === 'object' && isFunction(value.then);
}
