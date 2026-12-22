import { any, duration, number, object } from '@exortek/shared/validate';

import { isFunction, isString } from '@exortek/shared/predicates';

import { invalidArgument, parse } from '../internal/guards.js';

/**
 * @param {string} label
 */
const positiveInt = label =>
  number().refine(v => Number.isInteger(v) && /** @type {number} */ (v) >= 1, `${label} must be a positive integer`);
/**
 * @param {string} label
 */
const positiveNumber = label =>
  number().refine(v => Number.isFinite(v) && /** @type {number} */ (v) > 0, `${label} must be a positive number`);

const LimiterOptionsSchema = object({
  requests: positiveInt('requests'),
  window: duration(),
  store: any(),
});

const TokenBucketOptionsSchema = object({
  capacity: positiveInt('capacity'),
  refillRate: positiveNumber('refillRate (tokens per second)'),
  store: any(),
});

const LeakyBucketOptionsSchema = object({
  capacity: positiveInt('capacity'),
  leakRate: positiveNumber('leakRate (tokens per second)'),
  store: any(),
});

/**
 * @param {{ store?: unknown }} config
 * @param {string} name  Algorithm name, for errors.
 */
export function assertLimiterOptions(config, name) {
  parse(LimiterOptionsSchema, config, `rateLimit.${name}(config)`);
  assertStore(config.store, `rateLimit.${name}`);
}

/**
 * @param {{ store?: unknown }} config
 * @param {'tokenBucket' | 'leakyBucket'} name
 */
export function assertBucketOptions(config, name) {
  const schema = name === 'tokenBucket' ? TokenBucketOptionsSchema : LeakyBucketOptionsSchema;
  parse(schema, config, `rateLimit.${name}(config)`);
  assertStore(config.store, `rateLimit.${name}`);
}

/**
 * @param {unknown} store
 * @param {string} ctx  Public function name, for errors.
 * @param {string[]} [methods]  Methods the store must have.
 */
export function assertStore(store, ctx, methods = ['get', 'incr', 'set', 'delete']) {
  if (!store || typeof store !== 'object') {
    throw invalidArgument(`${ctx}: store is required — use rateLimit.stores.memory() or an adapter`);
  }
  for (const name of methods) {
    if (typeof (/** @type {Record<string, unknown>} */ (store)[name]) !== 'function') {
      throw invalidArgument(
        `${ctx}: store is missing '${name}()' — did you pass a raw client instead of an adapter (redisStore(client))?`,
      );
    }
  }
}

/**
 * @param {unknown} limiter
 * @param {string} ctx
 */
export function assertLimiter(limiter, ctx) {
  if (!limiter || !isFunction(/** @type {{ check?: unknown }} */ (limiter).check)) {
    throw invalidArgument(`${ctx} must be a limiter with a check() method (e.g. rateLimit.sliding({...}))`);
  }
}

/**
 * @param {unknown} input
 * @param {string} [ctx]
 */
export function assertKey(input, ctx = 'limiter.check') {
  if (!input || typeof input !== 'object') {
    throw invalidArgument(`${ctx}({ key }): argument must be an object with a "key" field`);
  }
  const { key } = /** @type {{ key?: unknown }} */ (input);
  if (typeof key !== 'string' || key.length === 0) {
    throw invalidArgument(`${ctx}({ key }): key must be a non-empty string (e.g. req.ip, "user:123", "apikey:sk_...")`);
  }
}

/**
 * Key namespace for one limiter. Limiters that share a store must not share
 * counters, so every storage key carries the limiter's namespace.
 *
 * - `name` (string): a stable, caller-chosen namespace;
 * - `name` omitted: derived from the algorithm parameters, so limiters with
 *   different configs are separate without any setup;
 * - `name: false`: no namespace — the legacy key shape.
 *
 * @param {{ name?: string | false }} config
 * @param {string} ctx  Public function name, for errors.
 * @param {string} derived  Namespace derived from the config.
 * @param {string} [label]  How errors name the function.
 * @returns {string}  The key prefix: empty, or `<namespace>:`.
 */
export function namespacePrefix(config, ctx, derived, label = `rateLimit.${ctx}`) {
  const { name } = config;
  if (name === false) {
    return '';
  }
  if (name === undefined) {
    return `${derived}:`;
  }
  if (!isString(name) || name.length === 0 || name.includes(':')) {
    throw invalidArgument(`${label}.config.name must be a non-empty string without ':', or false; got ${name}`);
  }
  return `${name}:`;
}
