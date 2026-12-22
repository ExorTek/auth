/**
 * Redis-backed authorization-server stores — the production backing for
 * the four store contracts `createServer` consumes, cluster-safe behind
 * the identical shape as the in-memory defaults. Inject them per store:
 *
 *   createServer({
 *     stores: {
 *       authCode: createRedisAuthCodeStore(client),
 *       refresh:  createRedisRefreshStore(client),
 *       par:      createRedisParStore(client),
 *       device:   createRedisDeviceStore(client),
 *     },
 *   });
 *
 * State lives in Redis, so a code issued on one node redeems on any other
 * and the in-memory single-process caveat is gone. Works with any client
 * exposing `get / set / del / mget / sadd / srem / smembers` — `ioredis`,
 * `node-redis@4+`, and `@upstash/redis` are the verified targets.
 *
 * The short-lived single-use records (auth code / PAR / device) ride
 * Redis key TTLs, so eviction is the server's job, not ours. The refresh
 * family reuses the token-family record-store idiom (rotation + a
 * revocation tombstone that a concurrent rotation can never lose).
 */
import { createRedisHelpers, evalScript } from '@exortek/shared/redis-helpers';
import { createRedisRecordStore } from '@exortek/shared/record-store';
import { createRedisIncrStore } from '@exortek/shared/incr-store';
import { isFunction } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../../internal/errors.js';
import { invalidArgument } from '../../internal/guards.js';

const storeError = (message, extra) => new OAuth2Error(ErrorCode.STORE_ERROR, message, extra);

const DEFAULT_PREFIX = 'oauth2:';
// Claim-key lifetime for a family that carries no expiry (legacy records).
const REDEEM_FALLBACK_TTL_MS = 10 * 60 * 1000;
const CLAIM_FALLBACK_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const GETDEL_SCRIPT = `
local v = redis.call('GET', KEYS[1])
if v then redis.call('DEL', KEYS[1]) end
return v
`;

/**
 * Resolve an atomic get-and-delete for single-use redemption of a code /
 * request_uri: native `GETDEL` (node-redis `getDel`, ioredis/Upstash
 * `getdel`), else a Lua script through `eval`. A client with neither would
 * fall back to GET + DEL, where two concurrent redemptions both read the
 * value and both mint tokens — so construction fails instead.
 *
 * @param {any} client
 * @returns {(key: string) => Promise<string | null>}
 */
function resolveGetDel(client) {
  if (isFunction(client.getdel)) {
    return key => client.getdel(key);
  }
  if (isFunction(client.getDel)) {
    return key => client.getDel(key);
  }
  if (isFunction(client.eval)) {
    return key => evalScript(client, GETDEL_SCRIPT, [key], []);
  }
  throw new OAuth2Error(
    ErrorCode.INVALID_ARGUMENT,
    'the Redis client must expose GETDEL (Redis >= 6.2) or EVAL — single-use codes cannot be redeemed atomically otherwise',
  );
}

/**
 * A short-TTL single-use record store (auth code / PAR share this shape):
 * `save` writes with a Redis TTL, `consume` redeems exactly once.
 *
 * @param {any} client
 * @param {string} prefix
 * @returns {{ save: Function, consume: Function, peek: Function }}
 */
function singleUseStore(client, prefix) {
  const helpers = createRedisHelpers(client);
  const getDel = resolveGetDel(client);
  return {
    async save(key, record, ttlMs) {
      await helpers.setWithTTL(prefix + key, JSON.stringify(record), ttlMs);
    },
    async consume(key) {
      const raw = await getDel(prefix + key);
      return helpers.parseRecord(raw) ?? undefined;
    },
    async peek(key) {
      return helpers.parseRecord(await client.get(prefix + key)) ?? undefined;
    },
    // Claim without deleting: the record stays until its TTL, and a
    // `SET NX` marker decides which caller is first — a replay still reads
    // the record (and its familyId) so it can revoke what was issued.
    async redeem(key) {
      const record = helpers.parseRecord(await client.get(prefix + key));
      if (!record) {
        return undefined;
      }
      const ttl = await remainingTtlMs(client, prefix + key);
      const first = await helpers.setIfAbsent(`${prefix}redeemed:${key}`, '1', ttl);
      return { record, replayed: !first };
    },
  };
}

// Remaining lifetime of `key` in ms; a short fallback when the client cannot
// report one (the marker only needs to outlive the record).
async function remainingTtlMs(client, key) {
  const pttl = isFunction(client.pttl) ? client.pttl.bind(client) : client.pTTL?.bind(client);
  const ms = pttl ? await pttl(key) : -1;
  return Number.isFinite(ms) && ms > 0 ? ms : REDEEM_FALLBACK_TTL_MS;
}

/**
 * @param {any} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').AuthCodeStore}
 */
export function createRedisAuthCodeStore(client, options = {}) {
  return singleUseStore(client, `${options.keyPrefix ?? DEFAULT_PREFIX}code:`);
}

/**
 * @param {any} client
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
 * @param {any} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').RefreshStore}
 */
export function createRedisRefreshStore(client, options = {}) {
  const store = createRedisRecordStore(client, {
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
  const claimKey = token => `${options.keyPrefix ?? DEFAULT_PREFIX}refresh:claim:${token}`;

  return {
    async save(record) {
      await store.put(record, ttlOf(record));
    },
    async get(token) {
      const record = /** @type {any} */ (await store.getById(token));
      if (record && typeof record.expiresAt === 'number' && record.expiresAt <= Date.now()) {
        return null;
      }
      return record;
    },
    // Compare-and-set across nodes: the first redemption creates the claim
    // key (SET NX) and wins; a concurrent one finds it and resolves false,
    // which the grant treats as reuse. The claim lives as long as the
    // family, so a late replay is still caught after the record is gone.
    async rotate(oldToken, next) {
      const won = await store.helpers.setIfAbsent(claimKey(oldToken), '1', ttlOf(next) ?? CLAIM_FALLBACK_TTL_MS);
      if (!won) {
        return false;
      }
      await store.update(oldToken, { used: true });
      await store.put(next, ttlOf(next));
      return true;
    },
    async revokeFamily(familyId) {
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
 * @param {any} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').DeviceStore}
 */
export function createRedisDeviceStore(client, options = {}) {
  const prefix = `${options.keyPrefix ?? DEFAULT_PREFIX}device:`;
  const dk = deviceCode => `${prefix}d:${deviceCode}`;
  const uk = userCode => `${prefix}u:${userCode}`;
  const pk = deviceCode => `${prefix}d:${deviceCode}:polled`;
  const helpers = createRedisHelpers(client);

  const self = {
    async save(record, ttlMs) {
      const expiresAt = Date.now() + ttlMs;
      await helpers.setWithTTL(dk(record.deviceCode), JSON.stringify({ ...record, expiresAt }), ttlMs);
      await helpers.setWithTTL(uk(record.userCode), record.deviceCode, ttlMs);
    },
    async getByDeviceCode(deviceCode) {
      const record = helpers.parseRecord(await client.get(dk(deviceCode))) ?? undefined;
      if (!record) {
        return undefined;
      }
      // `lastPolledAt` lives on its own key so a poll never rewrites the
      // record a concurrent approve / deny is updating.
      const polled = Number(await client.get(pk(deviceCode)));
      return polled ? { ...record, lastPolledAt: polled } : record;
    },
    async getByUserCode(userCode) {
      const deviceCode = await client.get(uk(userCode));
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
        await helpers.setWithTTL(pk(deviceCode), String(lastPolledAt), remaining);
      }
      if (Object.keys(rest).length === 0) {
        return;
      }
      // A spent grant stays spent: a late approve cannot resurrect it.
      if ((existing.status === 'redeemed' || existing.status === 'denied') && rest.status !== existing.status) {
        return;
      }
      const { lastPolledAt: _drop, ...stored } = existing;
      await helpers.setKeepTTL(dk(deviceCode), JSON.stringify({ ...stored, ...rest }));
      if (rest.status === 'redeemed' || rest.status === 'denied') {
        await client.del(uk(existing.userCode));
      }
    },
    async delete(deviceCode) {
      const existing = await self.getByDeviceCode(deviceCode);
      await client.del(dk(deviceCode));
      await client.del(pk(deviceCode));
      if (existing) {
        await client.del(uk(existing.userCode));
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
      if (!(await helpers.setIfAbsent(`${dk(deviceCode)}:redeemed`, '1', ttlMs))) {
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
 * @param {any} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../stores.js').RevocationStore}
 */
export function createRedisRevocationStore(client, options = {}) {
  const prefix = `${options.keyPrefix ?? DEFAULT_PREFIX}revoked:`;
  const helpers = createRedisHelpers(client);
  return {
    async revoke(key, ttlMs) {
      await helpers.setWithTTL(prefix + key, '1', ttlMs);
    },
    async isRevoked(key) {
      return (await client.get(prefix + key)) !== null;
    },
  };
}

/**
 * Shared jti replay store (`stores.replay`) — DPoP proofs, client assertions
 * and request objects replayed against a different node are caught. Each id
 * is an INCR with a TTL; the first sighting counts 1.
 *
 * @param {any} client
 * @param {{ keyPrefix?: string }} [options]
 * @returns {import('../security/replay.js').ReplayStore}
 */
export function createRedisReplayStore(client, options = {}) {
  const keyPrefix = `${options.keyPrefix ?? DEFAULT_PREFIX}replay:`;
  return createRedisIncrStore(client, { keyPrefix, wrapRuntime: storeError }, invalidArgument);
}
