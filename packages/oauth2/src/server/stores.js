/**
 * In-memory default stores for the authorization server. Each is a thin
 * domain wrapper over a small TTL map (short-lived single-use records) or
 * `@exortek/shared/record-store` (the refresh family with reuse
 * detection) — the same store idioms the token-family packages already
 * use, no new shape invented. Every store is swappable: `createServer`
 * accepts `{ stores: { authCode, refresh, par, device, revocation } }` so a
 * deployment can back them with Redis behind the identical contract.
 *
 * The four contracts:
 *   - auth-code — short-TTL, single-use `consume` (RFC 6749 §4.1.2, one
 *     redemption only; a replayed code is rejected AND, per §4.1.2, the
 *     caller SHOULD revoke tokens already issued for it).
 *   - refresh — rotating family with reuse detection (RFC 9700 §4.14): a
 *     presented-but-already-rotated token revokes the whole family.
 *   - PAR — short-TTL, single-use `request_uri` → pushed parameters
 *     (RFC 9126).
 *   - device — `device_code` / `user_code` pending authorization
 *     (RFC 8628), approved or denied out of band.
 */
import { createMemoryRecordStore } from '@exortek/shared/record-store';
import { createSweeper } from '@exortek/shared/sweeper';
import { isNumber } from '@exortek/shared/predicates';
import { createBoundedMap } from '@exortek/shared/bounded-map';

import { invalidArgument } from '../internal/guards.js';

export { isStoreShaped } from '../internal/store-shape.js';

const DEFAULT_MAX_KEYS = 100_000;

// TTL PRIMITIVE

/** @typedef {{ start: () => void, stop: () => void }} Sweeper */

/**
 * A minimal expiring key→value map. `get` treats an expired entry as
 * absent (and evicts it); `consume` additionally deletes on a hit so a
 * record can be redeemed at most once.
 *
 * A background sweep evicts expired entries so an unredeemed record (a
 * code/PAR/device request that is never presented) cannot accumulate — a
 * lazy-only map would leak those forever. The sweep timer is `unref()`ed
 * so it never keeps the process alive.
 *
 * These in-memory maps are single-process by design: they are the
 * batteries-included default, not the production backing store. A
 * multi-node deployment injects Redis-backed stores behind the identical
 * contract (`createServer({ stores })`).
 *
 * @template V
 * @param {{ sweepIntervalMs?: number, maxKeys?: number, sweepers?: Sweeper[] }} [options]
 *   the map's sweep timer is added to `sweepers`, so its owner can stop it
 * @returns {{ set: (k: string, v: V, ttlMs: number) => void, get: (k: string) => V | undefined, consume: (k: string) => V | undefined, delete: (k: string) => void, redeem: (k: string) => { record: V, replayed: boolean } | undefined }}
 */
function createTtlMap({ sweepIntervalMs = 60_000, maxKeys = DEFAULT_MAX_KEYS, sweepers } = {}) {
  // Every live entry is protected (a pending code / PAR record / device
  // grant): when the map is full of unexpired entries a NEW key is refused
  // with a StoreFullError instead of evicting someone else's grant.
  const map = createBoundedMap(
    {
      name: 'oauth2 store',
      maxKeys,
      isExpired: (entry, now) => entry.expiresAt <= now,
    },
    invalidArgument,
  );

  const sweeper = createSweeper(() => map.sweep(), sweepIntervalMs);
  sweeper.start();
  sweepers?.push(sweeper);

  return {
    set(key, value, ttlMs) {
      map.set(key, { value, expiresAt: Date.now() + ttlMs });
    },
    get(key) {
      return map.get(key)?.value;
    },
    consume(key) {
      const entry = map.get(key);
      if (!entry) {
        return undefined;
      }
      map.delete(key);
      return entry.value;
    },
    delete(key) {
      map.delete(key);
    },
    // Single-use claim that keeps the record: the first call flips the
    // `redeemed` marker in one synchronous step, every later call sees it.
    redeem(key) {
      const entry = map.get(key);
      if (!entry) {
        return undefined;
      }
      const replayed = entry.value.redeemed === true;
      if (!replayed) {
        entry.value = { ...entry.value, redeemed: true };
      }
      return { record: entry.value, replayed };
    },
  };
}

// AUTH-CODE STORE

/**
 * @typedef {Object} AuthCodeRecord
 * @property {string} clientId
 * @property {string} redirectUri
 * @property {string} codeChallenge
 * @property {string[]} scope
 * @property {string} [nonce]
 * @property {string} [subject]
 * @property {number} [authTime]             unix seconds of the authentication event → OIDC `auth_time`
 * @property {string} [acr]                 authentication context class reference → id_token `acr`
 * @property {string[]} [amr]               authentication methods references → id_token `amr`
 * @property {string} [sid]                 session identifier → id_token `sid`
 * @property {string | string[]} [resource]
 * @property {unknown} [authorizationDetails]
 * @property {string} [dpopJkt]              DPoP `jkt` bound at the authorize step (RFC 9449 §10)
 * @property {boolean} [redeemed]            marker left after redemption so a replay can revoke the family
 * @property {string} [familyId]             the token family minted for this code; set at the authorize step so a replay can revoke it
 *
 * @typedef {Object} AuthCodeStore
 * @property {(code: string, record: AuthCodeRecord, ttlMs: number) => void | Promise<void>} save
 * @property {(code: string) => (AuthCodeRecord | undefined) | Promise<AuthCodeRecord | undefined>} consume
 * @property {(code: string) => (AuthCodeRecord | undefined) | Promise<AuthCodeRecord | undefined>} [peek]
 *   Read without consuming. Optional: when present, the code grant checks the
 *   presenting client and `redirect_uri` before burning the code, so another
 *   client cannot invalidate it. Stores without it consume first.
 * @property {(code: string) => ({ record: AuthCodeRecord, replayed: boolean } | undefined) | Promise<{ record: AuthCodeRecord, replayed: boolean } | undefined>} [redeem]
 *   Atomically claim the code and KEEP the record behind a `redeemed` marker
 *   until its TTL: `replayed` is false for exactly one caller and true for
 *   every later one, which still receives the record (and its `familyId`) so
 *   the replay can revoke what the first redemption issued. Optional: stores
 *   without it fall back to `consume` plus a marker written after issuing.
 */

/** @param {{ maxKeys?: number, sweepers?: Sweeper[] }} [options]  cap on live entries, default 100000 @returns {AuthCodeStore} */
export function createAuthCodeStore(options) {
  const map = createTtlMap(options);
  return {
    save(code, record, ttlMs) {
      map.set(code, record, ttlMs);
    },
    consume(code) {
      return /** @type {AuthCodeRecord | undefined} */ (map.consume(code));
    },
    peek(code) {
      return /** @type {AuthCodeRecord | undefined} */ (map.get(code));
    },
    redeem(code) {
      return /** @type {{ record: AuthCodeRecord, replayed: boolean } | undefined} */ (map.redeem(code));
    },
  };
}

// ATTEMPT STORE (failed user_code lookups)

/**
 * @typedef {Object} AttemptStore
 * @property {(key: string, windowMs: number) => number | Promise<number>} incr
 *   Count one failure for `key`; the window starts at the first failure and
 *   is not extended by later ones. Returns the new count.
 * @property {(key: string) => number | Promise<number>} peek  current count, 0 when none
 */

/** @param {{ maxKeys?: number, sweepers?: Sweeper[] }} [options]  cap on live entries, default 100000 @returns {AttemptStore} */
export function createAttemptStore(options) {
  const map = createTtlMap(options);
  return {
    incr(key, windowMs) {
      const entry = /** @type {{ count: number, expiresAt: number } | undefined} */ (map.get(key));
      const now = Date.now();
      if (entry && entry.expiresAt > now) {
        const next = { count: entry.count + 1, expiresAt: entry.expiresAt };
        map.set(key, next, entry.expiresAt - now);
        return next.count;
      }
      map.set(key, { count: 1, expiresAt: now + windowMs }, windowMs);
      return 1;
    },
    peek(key) {
      const entry = /** @type {{ count: number, expiresAt: number } | undefined} */ (map.get(key));
      return entry && entry.expiresAt > Date.now() ? entry.count : 0;
    },
  };
}

// REVOCATION STORE (access-token deny-list)

/**
 * @typedef {Object} RevocationStore
 * @property {(key: string, ttlMs: number) => void | Promise<void>} revoke
 *   Deny-list `key` (`jti:<id>` or `fid:<familyId>`) for `ttlMs`.
 * @property {(key: string) => boolean | Promise<boolean>} isRevoked
 * @property {(keys: readonly string[]) => boolean | Promise<boolean>} [isAnyRevoked]
 *   Batch check: whether any of `keys` is deny-listed. Optional: when absent,
 *   callers fall back to sequential `isRevoked` calls.
 */

/** @param {{ maxKeys?: number, sweepers?: Sweeper[] }} [options]  cap on live entries, default 100000 @returns {RevocationStore} */
export function createRevocationStore(options) {
  const map = createTtlMap(options);
  return {
    revoke(key, ttlMs) {
      map.set(key, true, ttlMs);
    },
    isRevoked(key) {
      return map.get(key) === true;
    },
    isAnyRevoked(keys) {
      return keys.some(key => map.get(key) === true);
    },
  };
}

// REFRESH STORE (rotating family + reuse detection)

/**
 * @typedef {Object} RefreshRecord
 * @property {string} token          the opaque refresh token (primary key)
 * @property {string} familyId       shared across every rotation of one grant
 * @property {string} clientId
 * @property {string[]} scope
 * @property {string} [subject]
 * @property {string | string[]} [resource]
 * @property {string} [dpopJkt]
 * @property {unknown} [authorizationDetails]  RFC 9396 details granted with the family
 * @property {number} [expiresAt]    epoch ms after which the token is expired
 * @property {boolean} [used]        set when rotated away — a later presentation is reuse
 * @property {boolean} [revoked]     set when the whole family was burned (reuse detected)
 *
 * @typedef {Object} RefreshStore
 * @property {(record: RefreshRecord) => Promise<void>} save
 * @property {(token: string) => Promise<RefreshRecord | null>} get
 * @property {(oldToken: string, next: RefreshRecord) => Promise<boolean | void>} rotate
 *   Atomically claim `oldToken` and persist `next`. Resolve `false` when the
 *   token was already rotated or revoked (a concurrent redemption won), so the
 *   grant treats it as reuse. A store that resolves nothing is treated as a
 *   successful rotation (pre-CAS custom stores).
 * @property {(familyId: string, ttlMs?: number) => Promise<void>} revokeFamily
 *   Burn the family. `ttlMs` is how long a token of the family can still be
 *   presented; a store that marks the family as a whole keeps the mark that long.
 */

/**
 * @param {{ sweepIntervalMs?: number, maxKeys?: number, sweepers?: Sweeper[] }} [options]
 *   `maxKeys` caps the records held, rotated ones included (default 100000);
 *   past it, after expired records are reclaimed, a new token is refused with
 *   a `StoreFullError` (503) and the presented one stays usable
 * @returns {RefreshStore}
 */
export function createRefreshStore({ sweepIntervalMs = 60_000, maxKeys = DEFAULT_MAX_KEYS, sweepers } = {}) {
  /** @type {(record: Record<string, unknown>, now: number) => boolean} */
  const expired = (record, now) => isNumber(record.expiresAt) && record.expiresAt <= now;
  const store = createMemoryRecordStore({
    idField: 'token',
    indexField: 'familyId',
    capacity: { max: maxKeys, isReclaimable: expired, name: 'oauth2 refresh store' },
  });

  // The record store has no TTL of its own: evict expired tokens in the
  // background so a family that is never presented again cannot leak.
  const sweeper = createSweeper(() => store.sweep(expired), sweepIntervalMs);
  sweeper.start();
  sweepers?.push(sweeper);

  return {
    async save(record) {
      await store.put(record);
    },
    async get(token) {
      const record = /** @type {RefreshRecord | null} */ (await store.getById(token));
      // An expired refresh token is treated as absent.
      if (record && isNumber(record.expiresAt) && record.expiresAt <= Date.now()) {
        return null;
      }
      return record;
    },
    // Compare-and-set: the check and the `used` flip happen in one
    // synchronous step, so of two concurrent redemptions exactly one wins.
    async rotate(oldToken, next) {
      // `next` is written before the claim: a full store refuses it while
      // the presented token is still unused, and a family revocation that
      // runs in between marks `next` too. A lost claim removes `next`.
      await store.put(next);
      const claimed = await store.mutate(oldToken, existing => {
        if (existing.used === true || existing.revoked === true) {
          return false;
        }
        existing.used = true;
        return true;
      });
      if (!claimed) {
        await store.delete(/** @type {string} */ (next.token));
      }
      return claimed;
    },
    async revokeFamily(familyId) {
      await store.mutateByIndex(familyId, member => {
        member.used = true;
        member.revoked = true;
        return true;
      });
    },
  };
}

// PAR STORE (RFC 9126)

/**
 * @typedef {Object} ParStore
 * @property {(requestUri: string, params: Record<string, unknown>, ttlMs: number) => void | Promise<void>} save
 * @property {(requestUri: string) => (Record<string, unknown> | undefined) | Promise<Record<string, unknown> | undefined>} consume
 * @property {(requestUri: string) => (Record<string, unknown> | undefined) | Promise<Record<string, unknown> | undefined>} [peek]
 *   Read without consuming, so the `client_id` can be checked before the
 *   single-use `request_uri` is burned. Optional; stores without it consume first.
 */

/** @param {{ maxKeys?: number, sweepers?: Sweeper[] }} [options]  cap on live entries, default 100000 @returns {ParStore} */
export function createParStore(options) {
  const map = createTtlMap(options);
  return {
    save(requestUri, params, ttlMs) {
      map.set(requestUri, params, ttlMs);
    },
    consume(requestUri) {
      return /** @type {Record<string, unknown> | undefined} */ (map.consume(requestUri));
    },
    peek(requestUri) {
      return /** @type {Record<string, unknown> | undefined} */ (map.get(requestUri));
    },
  };
}

// DEVICE STORE (RFC 8628)

/**
 * @typedef {Object} DeviceRecord
 * @property {string} deviceCode
 * @property {string} userCode
 * @property {string} clientId
 * @property {string[]} scope
 * @property {string | string[]} [resource]  RFC 8707 resource bound at request time
 * @property {string} [familyId]          token family the redeemed tokens belong to
 * @property {'pending' | 'approved' | 'denied' | 'redeemed'} status
 * @property {string} [subject]           set on approval
 * @property {number} [lastPolledAt]      for slow_down enforcement
 * @property {number} [expiresAt]         epoch ms; set by the store on save and never extended
 *
 * @typedef {Object} DeviceStore
 * @property {(record: DeviceRecord, ttlMs: number) => void | Promise<void>} save
 * @property {(deviceCode: string) => (DeviceRecord | undefined) | Promise<DeviceRecord | undefined>} getByDeviceCode
 * @property {(userCode: string) => (DeviceRecord | undefined) | Promise<DeviceRecord | undefined>} getByUserCode
 * @property {(deviceCode: string, patch: Partial<DeviceRecord>) => void | Promise<void>} update
 *   Patch a record without extending its lifetime.
 * @property {(deviceCode: string) => boolean | Promise<boolean>} [redeem]
 *   Atomically flip an `approved` record to `redeemed`; resolve whether this
 *   call did it. Optional for custom stores (the grant then falls back to a
 *   non-atomic `update`), implemented by the built-in stores.
 * @property {(deviceCode: string) => void | Promise<void>} [delete]
 *   Remove a spent record and its `user_code` index. Optional: without it the
 *   `redeemed` marker stays until the TTL.
 */

/** @param {{ maxKeys?: number, sweepers?: Sweeper[] }} [options]  cap on live entries, default 100000 @returns {DeviceStore} */
export function createDeviceStore(options) {
  const byDeviceCode = createTtlMap(options);
  // user_code → device_code, on the same TTL as the record it points at.
  const userToDevice = createTtlMap(options);

  const getByDeviceCode = (/** @type {string} */ deviceCode) =>
    /** @type {DeviceRecord | undefined} */ (byDeviceCode.get(deviceCode));
  const update = (/** @type {string} */ deviceCode, /** @type {Partial<DeviceRecord>} */ patch) => {
    const existing = getByDeviceCode(deviceCode);
    if (!existing) {
      return;
    }
    // Keep the original expiry: polling must never extend a device code.
    const remaining = /** @type {number} */ (existing.expiresAt) - Date.now();
    byDeviceCode.set(deviceCode, { ...existing, ...patch }, remaining);
    // Once the code is spent (redeemed/denied), the one-time `user_code`
    // is done — free the reverse index eagerly rather than waiting for
    // TTL, so a verified device flow leaves nothing behind.
    if (patch.status === 'redeemed' || patch.status === 'denied') {
      userToDevice.delete(existing.userCode);
    }
  };

  return {
    save(record, ttlMs) {
      const expiresAt = Date.now() + ttlMs;
      byDeviceCode.set(record.deviceCode, { ...record, expiresAt }, ttlMs);
      try {
        userToDevice.set(record.userCode, record.deviceCode, ttlMs);
      } catch (err) {
        // Full: leave no half-registered grant behind.
        byDeviceCode.delete(record.deviceCode);
        throw err;
      }
    },
    getByDeviceCode,
    getByUserCode(userCode) {
      const deviceCode = /** @type {string | undefined} */ (userToDevice.get(userCode));
      return deviceCode ? getByDeviceCode(deviceCode) : undefined;
    },
    update,
    delete(deviceCode) {
      const existing = /** @type {DeviceRecord | undefined} */ (byDeviceCode.get(deviceCode));
      byDeviceCode.delete(deviceCode);
      if (existing) {
        userToDevice.delete(existing.userCode);
      }
    },
    // Check-and-flip in one synchronous step: exactly one poll redeems.
    redeem(deviceCode) {
      const existing = /** @type {DeviceRecord | undefined} */ (byDeviceCode.get(deviceCode));
      if (!existing || existing.status !== 'approved') {
        return false;
      }
      update(deviceCode, { status: 'redeemed' });
      return true;
    },
  };
}
