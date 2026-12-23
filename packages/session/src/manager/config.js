/**
 * Configuration parsing: validates the `createSessionManager` options once and
 * turns them into the context the lifecycle modules work from.
 */

import { any, array, boolean, duration, number, object, oneOf, optional } from '@exortek/shared/validate';
import { isArray, isBytes, isFunction, isObject, isString } from '@exortek/shared/predicates';
import { createKeyMutex } from '@exortek/shared/mutex';

import { invalidArgument, parse } from '../internal/guards.js';
import { assertSecretLength } from '../internal/secret.js';
import { splitCookieConfig } from '../internal/request.js';
import { guardStore } from '../internal/store-call.js';
import { parseDuration } from '../internal/duration.js';
import { serialiseCookie, serialiseDeleteCookie } from '../cookie.js';
import { memoryStore } from '../stores/memory.js';
import { deriveDeviceLabel } from '../device-label.js';
import { DEFAULT_MAX_CLAIMS_BYTES } from '../internal/claims.js';

const SessionManagerConfigSchema = object({
  // `secret` and `store` are structural — normalisation and duck-typing
  // happen at the call site because the schema can't express the shape
  // they need to satisfy.
  secret: any(),
  store: optional(any()),
  ttl: duration(),
  idleTtl: duration(),
  touchEvery: optional(duration()),
  cookie: optional(any()),
  anonymous: optional(boolean()),
  concurrentLimit: optional(
    number().refine(v => Number.isInteger(v) && /** @type {number} */ (v) >= 1, 'must be a positive integer'),
  ),
  bindTo: optional(array(oneOf(['ip', 'ua']))),
  bindStrictness: optional(oneOf(['strict', 'soft'])),
  impersonation: optional(boolean()),
  impersonationTtl: optional(duration()),
  impersonationAuthorize: optional(any()),
  maxClaimsBytes: optional(
    number().refine(v => Number.isInteger(v) && /** @type {number} */ (v) >= 1, 'must be a positive integer'),
  ),
  deviceLabels: optional(boolean()),
  deviceLabel: optional(any()),
  events: optional(any()),
  suspiciousActivity: optional(any()),
});

/** @param {import('./types.js').SessionManagerConfig} config */
export function createContext(config) {
  parse(SessionManagerConfigSchema, config, 'createSessionManager.config');
  const secret = normaliseSecret(config.secret);
  const ttlMs = parseDuration(config.ttl, 'ttl');
  const idleTtlMs = parseDuration(config.idleTtl, 'idleTtl');
  if (idleTtlMs > ttlMs) {
    throw invalidArgument(`createSessionManager: idleTtl (${idleTtlMs}ms) cannot exceed ttl (${ttlMs}ms)`);
  }
  const { name: cookieName, options: cookieOptions } = splitCookieConfig(config.cookie, '__Host-sid');
  // Serialise once now: a prefix rule the options break (`__Host-` with a
  // Domain, no Secure or another Path) fails at start-up, not at the first login.
  serialiseCookie(cookieName, '', cookieOptions);
  // `sessions.store` hands back the caller's object; the manager itself only
  // talks to the guarded view.
  const userStore = config.store ?? memoryStore();
  const store = guardStore(userStore);
  const anonymousAllowed = config.anonymous === true;
  // Rolling-touch sampling: writing lastSeenAt on every request is one
  // store write per request for information the idle-TTL check only
  // needs at `touchEvery` granularity. Default: 60s, clamped to half
  // the idleTtl so short idle windows still get enough resolution.
  const touchEveryMs =
    config.touchEvery !== undefined
      ? parseDuration(config.touchEvery, 'touchEvery')
      : Math.min(60_000, Math.max(1, Math.floor(idleTtlMs / 2)));
  if (touchEveryMs >= idleTtlMs) {
    throw invalidArgument(
      `createSessionManager: touchEvery (${touchEveryMs}ms) must be shorter than idleTtl (${idleTtlMs}ms) — otherwise active sessions idle out between touches`,
    );
  }
  const concurrentLimit = config.concurrentLimit;
  /** @type {ReadonlyArray<'ip' | 'ua'> | null} */
  const bindTo = isArray(config.bindTo) ? Object.freeze([...config.bindTo]) : null;
  const bindStrictness = config.bindStrictness ?? 'strict';
  const impersonationEnabled = config.impersonation === true;
  const impersonationAuthorize = config.impersonationAuthorize;
  if (impersonationEnabled && !isFunction(impersonationAuthorize)) {
    throw invalidArgument(
      'createSessionManager.config.impersonationAuthorize is required with impersonation: true — decide which sessions may impersonate whom',
    );
  }
  const impersonationTtlMs = impersonationEnabled
    ? parseDuration(config.impersonationTtl ?? '30m', 'impersonationTtl')
    : 0;
  if (config.deviceLabel !== undefined && !isFunction(config.deviceLabel)) {
    throw invalidArgument('createSessionManager.config.deviceLabel must be a function');
  }
  const labelDevice = config.deviceLabel ?? (config.deviceLabels === true ? deriveDeviceLabel : null);
  const events = config.events ?? {};
  const suspiciousActivity = normaliseSuspicious(config.suspiciousActivity, events);
  // Soft binding lets a mismatched request through and only reports it. With
  // nothing to report to, binding would be off without a word.
  if (bindTo && bindStrictness === 'soft' && !isFunction(suspiciousActivity?.onDetected)) {
    throw invalidArgument(
      "createSessionManager: bindStrictness: 'soft' reports a mismatch through suspiciousActivity — set suspiciousActivity: { onDetected } (or true with events.onSuspicious), or use 'strict'",
    );
  }
  // Per-key mutex used to serialise the concurrent-limit check and the
  // rotate flow — both are read-modify-write cycles on a shared record
  // that would otherwise be prone to `active === limit` and
  // "same-token rotated twice" races. Only meaningful for the memory
  // store; distributed stores need their own atomic primitives.
  const mutex = createKeyMutex();

  /**
   * @param {string} value
   * @param {import('../cookie.js').CookieOptions} [options]
   */
  function cookieFor(value, options = {}) {
    return serialiseCookie(cookieName, value, { ...cookieOptions, ...options });
  }
  function deleteCookie() {
    return serialiseDeleteCookie(cookieName, cookieOptions);
  }

  return {
    secret,
    ttlMs,
    idleTtlMs,
    touchEveryMs,
    cookieName,
    cookieFor,
    deleteCookie,
    store,
    userStore,
    anonymousAllowed,
    concurrentLimit,
    bindTo,
    bindStrictness,
    impersonationEnabled,
    impersonationAuthorize,
    impersonationTtlMs,
    maxClaimsBytes: config.maxClaimsBytes ?? DEFAULT_MAX_CLAIMS_BYTES,
    labelDevice,
    events,
    suspiciousActivity,
    mutex,
  };
}

/** @param {import('./types.js').SessionManagerConfig['secret']} input */
function normaliseSecret(input) {
  if (input === undefined || input === null) {
    throw invalidArgument('createSessionManager.config.secret is required');
  }
  const list = isArray(input) ? input : [input];
  if (list.length === 0) {
    throw invalidArgument('createSessionManager.config.secret must include at least one entry');
  }
  for (const s of list) {
    if (!isString(s) && !isBytes(s)) {
      throw invalidArgument(
        `createSessionManager.config.secret entries must be string / Buffer / Uint8Array; got ${typeof s}`,
      );
    }
    assertSecretLength(s, 'createSessionManager.config.secret');
  }
  return list;
}

/**
 * @param {import('./types.js').SessionManagerConfig['suspiciousActivity']} input
 * @param {import('./types.js').SessionEvents} events
 */
function normaliseSuspicious(input, events) {
  if (!input) {
    return null;
  }
  if (input === true) {
    return { onDetected: events.onSuspicious };
  }
  if (isObject(input)) {
    return { onDetected: input.onDetected ?? events.onSuspicious };
  }
  return null;
}
