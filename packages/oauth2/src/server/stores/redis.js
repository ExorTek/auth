/**
 * Redis-backed authorization-server stores — the production backing for
 * every store contract `createServer` consumes, cluster-safe behind the
 * identical shape as the in-memory defaults. Inject them per store:
 *
 *   createServer({
 *     stores: {
 *       authCode: createRedisAuthCodeStore(client),
 *       refresh:  createRedisRefreshStore(client),
 *       par:      createRedisParStore(client),
 *       device:   createRedisDeviceStore(client),
 *       revocation: createRedisRevocationStore(client),
 *       attempts: createRedisAttemptStore(client),
 *       replay:   createRedisReplayStore(client),
 *     },
 *   });
 *
 * `revocation` is required as soon as `authCode` or `refresh` is shared:
 * otherwise a revoked access token or token family is only refused by the
 * node that handled the revocation. `attempts` makes the user_code attempt
 * limit and the per-client PAR cap count across nodes, and `replay` the
 * DPoP proof, client assertion and request object jti checks.
 *
 * State lives in Redis, so a code issued on one node redeems on any other
 * and the in-memory single-process caveat is gone. Takes an `ioredis` or
 * `node-redis` 4.6+ client; any other client is refused.
 *
 * The short-lived single-use records (auth code / PAR / device) ride
 * Redis key TTLs, so eviction is the server's job, not ours. The refresh
 * family reuses the token-family record-store idiom (rotation + a
 * revocation tombstone that a concurrent rotation can never lose).
 */
import { createRedisHelpers, resolveGetDel } from '@exortek/shared/redis-helpers';
import { createRedisRecordStore } from '@exortek/shared/record-store';
import { createRedisIncrStore } from '@exortek/shared/incr-store';
import { assertRedisClient } from '@exortek/shared/redis-guard';
import { isFunction } from '@exortek/shared/predicates';
import { runStoreOp } from '@exortek/shared/store-error';

import { ErrorCode, OAuth2Error } from '../../internal/errors.js';
import { invalidArgument } from '../../internal/guards.js';

/** @type {import('@exortek/shared/store-error').WrapRuntimeFn} */
const storeError = (message, extra) => new OAuth2Error(ErrorCode.STORE_ERROR, message, extra);

// Every direct command goes through this, so no driver error leaves a store raw.
/**
 * @template T
 * @param {string} label
 * @param {() => T | Promise<T>} operation
 * @returns {Promise<T>}
 */
const guard = (label, operation) => runStoreOp(label, storeError, /** @type {() => Promise<T>} */ (operation));

const DEFAULT_PREFIX = 'oauth2:';
// Claim-key lifetime for a family that carries no expiry (legacy records).
const REDEEM_FALLBACK_TTL_MS = 10 * 60 * 1000;
const CLAIM_FALLBACK_TTL_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * @param {any} client
 * @returns {(key: string) => Promise<string | null>}
 */
function requireGetDel(client) {
  const getDel = resolveGetDel(client);
  if (!getDel) {
    throw invalidArgument(
      'the Redis client must expose GETDEL (Redis >= 6.2) or EVAL — single-use codes cannot be redeemed atomically otherwise',
    );
  }
  return getDel;
}

/**
 * A short-TTL single-use record store (auth code / PAR share this shape):
 * `save` writes with a Redis TTL, `consume` redeems exactly once.
 *
 * @param {any} client
 * @param {string} prefix
 * @returns {{
 *   save: (key: string, record: unknown, ttlMs: number) => Promise<void>,
 *   consume: (key: string) => Promise<any>,
 *   peek: (key: string) => Promise<any>,
 *   redeem: (key: string) => Promise<{ record: any, replayed: boolean } | undefined>,
 * }}
 */
function singleUseStore(client, prefix) {
  assertRedisClient(client, ['get', 'set'], invalidArgument);
  const helpers = createRedisHelpers(client, undefined, invalidArgument);
  const getDel = requireGetDel(client);
  return {
    async save(key, record, ttlMs) {
      const value = JSON.stringify(record);
      await guard('single-use.save: SET', () => helpers.setWithTTL(prefix + key, value, ttlMs));
    },
    async consume(key) {
      const raw = await guard('single-use.consume: GETDEL', () => getDel(prefix + key));
      return helpers.parseRecord(raw) ?? undefined;
    },
    async peek(key) {
      return helpers.parseRecord(await guard('single-use.peek: GET', () => client.get(prefix + key))) ?? undefined;
    },
    // Claim without deleting: the record stays until its TTL, and a
    // `SET NX` marker decides which caller is first — a replay still reads
    // the record (and its familyId) so it can revoke what was issued.
    async redeem(key) {
      const record = helpers.parseRecord(await guard('single-use.redeem: GET', () => client.get(prefix + key)));
      if (!record) {
        return undefined;
      }
      const ttl = await remainingTtlMs(client, prefix + key);
      const first = await guard('single-use.redeem: SET NX', () => helpers.claimOnce(`${prefix}redeemed:${key}`, ttl));
      return { record, replayed: !first };
    },
  };
}

// Remaining lifetime of `key` in ms; a short fallback when the client cannot
// report one (the marker only needs to outlive the record).
async function remainingTtlMs(/** @type {any} */ client, /** @type {string} */ key) {
  const pttl = isFunction(client.pttl) ? client.pttl.bind(client) : client.pTTL?.bind(client);
  const ms = pttl ? await guard('single-use.redeem: PTTL', () => pttl(key)) : -1;
  return Number.isFinite(ms) && ms > 0 ? ms : REDEEM_FALLBACK_TTL_MS;
}

/**
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').AuthCodeStore}
 */
export function createRedisAuthCodeStore(client, options = {}) {
  return singleUseStore(client, `${options.keyPrefix ?? DEFAULT_PREFIX}code:`);
}

/**
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').ParStore}
 */
export function createRedisParStore(client, options = {}) {
  return singleUseStore(client, `${options.keyPrefix ?? DEFAULT_PREFIX}par:`);
}

/**
 * Refresh family with rotation + reuse detection over the shared
 * record-store idiom. A revocation is a tombstone (never a plain update)
 * so a concurrent rotation on another node cannot silently un-revoke the
 * family. Records carry `expiresAt`, mirrored to a Redis TTL.
 *
 * `revokeFamily` first writes a family marker, then tombstones the members,
 * and `get` reads every record of a marked family as revoked: a successor
 * that a concurrent rotation writes after the members were listed, or the
 * first token of a family burned before it was minted, is covered too.
 *
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').RefreshStore}
 */
export function createRedisRefreshStore(client, options = {}) {
  const store = createRedisRecordStore(client, {
    kind: 'refresh',
    idField: 'token',
    indexField: 'familyId',
    keyPrefix: `${options.keyPrefix ?? DEFAULT_PREFIX}refresh:`,
    ttl: true,
    tombstones: true,
    wrap: invalidArgument,
    wrapRuntime: storeError,
    applyTombstone(record, tomb) {
      record.used = record.used || tomb.used === true;
      record.revoked = record.revoked || tomb.revoked === true;
      return record;
    },
  });

  /** @param {{ expiresAt?: number }} record */
  const ttlOf = record =>
    typeof record.expiresAt === 'number' ? Math.max(1, record.expiresAt - Date.now()) : undefined;
  const claimKey = (/** @type {string} */ token) => `${options.keyPrefix ?? DEFAULT_PREFIX}refresh:claim:${token}`;
  const familyKey = (/** @type {string} */ familyId) => `${options.keyPrefix ?? DEFAULT_PREFIX}refresh:fam:${familyId}`;

  return {
    async save(record) {
      await store.put(record, ttlOf(record));
    },
    async get(token) {
      const record = /** @type {any} */ (await store.getById(token));
      if (record && typeof record.expiresAt === 'number' && record.expiresAt <= Date.now()) {
        return null;
      }
      if (record && !record.revoked && typeof record.familyId === 'string') {
        const burned = await guard('refresh.get: GET family', () => client.get(familyKey(record.familyId)));
        if (burned !== null && burned !== undefined) {
          record.used = true;
          record.revoked = true;
        }
      }
      return record;
    },
    // Compare-and-set across nodes: the first redemption creates the claim
    // key (SET NX) and wins; a concurrent one finds it and resolves false,
    // which the grant treats as reuse. The claim lives as long as the
    // family, so a late replay is still caught after the record is gone.
    async rotate(oldToken, next) {
      const won = await store.helpers.claimOnce(claimKey(oldToken), ttlOf(next) ?? CLAIM_FALLBACK_TTL_MS);
      if (!won) {
        return false;
      }
      // No record to rotate away (unknown or already expired): as in the
      // memory store, nothing is issued.
      if (!(await store.update(oldToken, { used: true }))) {
        return false;
      }
      await store.put(next, ttlOf(next));
      return true;
    },
    async revokeFamily(familyId, ttlMs) {
      // Marker first, so a token written while the members are walked is covered.
      await guard('refresh.revokeFamily: SET family', () =>
        store.helpers.setWithTTL(familyKey(familyId), '1', ttlMs ?? CLAIM_FALLBACK_TTL_MS),
      );
      const members = await store.listByIndex(familyId);
      for (const member of members) {
        // A tombstone can never be lost to an in-flight rotation.
        await store.writeTombstone(member.token, { used: true, revoked: true }, ttlOf(member));
      }
    },
  };
}

/**
 * Device flow (RFC 8628): the `device_code` record plus a `user_code` →
 * `device_code` reverse pointer, each on its own Redis TTL.
 *
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').DeviceStore}
 */
export function createRedisDeviceStore(client, options = {}) {
  assertRedisClient(client, ['get', 'set', 'del'], invalidArgument);
  const prefix = `${options.keyPrefix ?? DEFAULT_PREFIX}device:`;
  const dk = (/** @type {string} */ deviceCode) => `${prefix}d:${deviceCode}`;
  const uk = (/** @type {string} */ userCode) => `${prefix}u:${userCode}`;
  const pk = (/** @type {string} */ deviceCode) => `${prefix}d:${deviceCode}:polled`;
  const helpers = createRedisHelpers(client, undefined, invalidArgument);
  const get = (/** @type {string} */ key) => guard('device: GET', () => client.get(key));
  const del = (/** @type {string} */ key) => guard('device: DEL', () => client.del(key));
  const setWithTTL = (/** @type {string} */ key, /** @type {string} */ value, /** @type {number} */ ttlMs) =>
    guard('device: SET', () => helpers.setWithTTL(key, value, ttlMs));

  /** @type {Required<import('../stores.js').DeviceStore>} */
  const self = {
    async save(record, ttlMs) {
      const expiresAt = Date.now() + ttlMs;
      await setWithTTL(dk(record.deviceCode), JSON.stringify({ ...record, expiresAt }), ttlMs);
      await setWithTTL(uk(record.userCode), record.deviceCode, ttlMs);
    },
    async getByDeviceCode(deviceCode) {
      const record = /** @type {import('../stores.js').DeviceRecord | undefined} */ (
        helpers.parseRecord(await get(dk(deviceCode))) ?? undefined
      );
      // The key TTL is the expiry, but a key can outlive it (written back by
      // an update that raced the expiry); the record's own deadline decides.
      if (!record || (typeof record.expiresAt === 'number' && record.expiresAt <= Date.now())) {
        return undefined;
      }
      // `lastPolledAt` lives on its own key so a poll never rewrites the
      // record a concurrent approve / deny is updating.
      const polled = Number(await get(pk(deviceCode)));
      return polled ? { ...record, lastPolledAt: polled } : record;
    },
    async getByUserCode(userCode) {
      const deviceCode = await get(uk(userCode));
      if (deviceCode == null) {
        return undefined;
      }
      return self.getByDeviceCode(deviceCode);
    },
    // KEEPTTL: an update (every poll writes lastPolledAt) never extends the
    // code's life.
    async update(deviceCode, patch) {
      const existing = await self.getByDeviceCode(deviceCode);
      if (!existing) {
        return;
      }
      const { lastPolledAt, ...rest } = patch;
      if (lastPolledAt !== undefined) {
        const remaining = Math.max(1, (existing.expiresAt ?? Date.now() + 1000) - Date.now());
        await setWithTTL(pk(deviceCode), String(lastPolledAt), remaining);
      }
      if (Object.keys(rest).length === 0) {
        return;
      }
      // A spent grant stays spent: a late approve cannot resurrect it.
      if ((existing.status === 'redeemed' || existing.status === 'denied') && rest.status !== existing.status) {
        return;
      }
      const { lastPolledAt: _drop, ...stored } = existing;
      const value = JSON.stringify({ ...stored, ...rest });
      // `XX`: a code that expired after the read stays gone.
      await guard('device: SET KEEPTTL', () => helpers.setKeepTTL(dk(deviceCode), value));
      if (rest.status === 'redeemed' || rest.status === 'denied') {
        await del(uk(existing.userCode));
      }
    },
    async delete(deviceCode) {
      const existing = await self.getByDeviceCode(deviceCode);
      await del(dk(deviceCode));
      await del(pk(deviceCode));
      if (existing) {
        await del(uk(existing.userCode));
      }
    },
    // Single redemption across nodes: the first poll to create the redeem
    // claim (SET NX) wins; any concurrent poll resolves false.
    async redeem(deviceCode) {
      const existing = await self.getByDeviceCode(deviceCode);
      if (!existing || existing.status !== 'approved') {
        return false;
      }
      const ttlMs = Math.max(1, (existing.expiresAt ?? Date.now() + 1000) - Date.now());
      const claim = () => helpers.claimOnce(`${dk(deviceCode)}:redeemed`, ttlMs);
      if (!(await guard('device: SET NX', claim))) {
        return false;
      }
      await self.update(deviceCode, { status: 'redeemed' });
      return true;
    },
  };
  return self;
}

/**
 * Access-token deny-list (`stores.revocation`): a revoked `jti` or token
 * family, held until the longest access token it could cover has expired.
 *
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').RevocationStore}
 */
export function createRedisRevocationStore(client, options = {}) {
  assertRedisClient(client, ['get', 'set'], invalidArgument);
  const prefix = `${options.keyPrefix ?? DEFAULT_PREFIX}revoked:`;
  const helpers = createRedisHelpers(client, undefined, invalidArgument);
  return {
    async revoke(key, ttlMs) {
      await guard('revocation.revoke: SET', () => helpers.setWithTTL(prefix + key, '1', ttlMs));
    },
    async isRevoked(key) {
      return (await guard('revocation.isRevoked: GET', () => client.get(prefix + key))) !== null;
    },
    // One round trip for every key an access token can be revoked through
    // (its jti, its family, its parent); MGET, or parallel GETs on a cluster.
    async isAnyRevoked(keys) {
      if (keys.length === 0) {
        return false;
      }
      const values = await guard('revocation.isAnyRevoked: MGET', () => helpers.mget(keys.map(key => prefix + key)));
      return values.some(value => value !== null && value !== undefined);
    },
  };
}

/**
 * Failed-attempt counter (`stores.attempts`): user_code guesses per caller
 * and pushed requests per client, counted across nodes. Each key is an INCR
 * whose window starts at the first hit.
 *
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').AttemptStore}
 */
export function createRedisAttemptStore(client, options = {}) {
  const keyPrefix = `${options.keyPrefix ?? DEFAULT_PREFIX}attempts:`;
  const counter = createRedisIncrStore(client, { keyPrefix, wrapRuntime: storeError }, invalidArgument);
  return {
    async incr(key, windowMs) {
      return (await counter.incr(key, windowMs)).count;
    },
    async peek(key) {
      const raw = await guard('attempts.peek: GET', () => client.get(keyPrefix + key));
      const count = Number(raw);
      return raw !== null && raw !== undefined && Number.isFinite(count) ? count : 0;
    },
  };
}

/**
 * Shared jti replay store (`stores.replay`) — DPoP proofs, client assertions
 * and request objects replayed against a different node are caught. Each id
 * is an INCR with a TTL; the first sighting counts 1.
 *
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../security/replay.js').ReplayStore}
 */
export function createRedisReplayStore(client, options = {}) {
  const keyPrefix = `${options.keyPrefix ?? DEFAULT_PREFIX}replay:`;
  return createRedisIncrStore(client, { keyPrefix, wrapRuntime: storeError }, invalidArgument);
}
