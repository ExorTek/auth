/**
 * Structural types for the integration points: a Redis client and an Express
 * application. Written so a real client is assignable without a cast and an
 * obviously wrong value (a number, `{}`) is still refused.
 *
 * ioredis spells a command `sadd`, node-redis `sAdd`, so the commands the two
 * drivers name differently are optional here; the stores pick whichever is
 * present at runtime. Every method is typed loosely (`(...args: any[]) =>
 * any`) because the drivers overload and generify them in ways no single
 * signature could match.
 */

/**
 * @typedef {(...args: any[]) => any} RedisCommand
 */

/**
 * The minimal Redis client the stores call. `ioredis` (`Redis`, `Cluster`) and
 * `redis` (node-redis v4 and v5, including cluster clients) are all assignable.
 * `get`, `set` and `del` are the commands both drivers spell the same way and
 * every store needs.
 *
 * @typedef {object} RedisLike
 * @property {RedisCommand} get
 * @property {RedisCommand} set
 * @property {RedisCommand} del
 * @property {RedisCommand} [eval]
 * @property {RedisCommand} [getdel]
 * @property {RedisCommand} [getDel]
 * @property {RedisCommand} [mget]
 * @property {RedisCommand} [mGet]
 * @property {RedisCommand} [sadd]
 * @property {RedisCommand} [sAdd]
 * @property {RedisCommand} [srem]
 * @property {RedisCommand} [sRem]
 * @property {RedisCommand} [scard]
 * @property {RedisCommand} [sCard]
 * @property {RedisCommand} [smembers]
 * @property {RedisCommand} [sMembers]
 * @property {RedisCommand} [pttl]
 * @property {RedisCommand} [pTTL]
 * @property {RedisCommand} [pexpire]
 * @property {RedisCommand} [pExpire]
 * @property {RedisCommand} [expire]
 * @property {RedisCommand} [incr]
 * @property {RedisCommand} [publish]
 * @property {RedisCommand} [subscribe]
 * @property {RedisCommand} [duplicate]
 */

/**
 * The route-registration surface of an Express application or router that the
 * `mount*` helpers use. Express's `get` is also the settings getter, so the
 * signatures are loose.
 *
 * @typedef {object} ExpressAppLike
 * @property {(...args: any[]) => any} get
 * @property {(...args: any[]) => any} post
 */

export {};
