import { any, duration, number, object } from '@exortek/shared/validate';

import { isString } from '@exortek/shared/predicates';

import { invalidArgument, parse } from '../internal/guards.js';

const positiveInt = label => number().refine(v => Number.isInteger(v) && v >= 1, `${label} must be a positive integer`);
const positiveNumber = label => number().refine(v => Number.isFinite(v) && v > 0, `${label} must be a positive number`);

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

export function assertLimiterOptions(config, name) {
  parse(LimiterOptionsSchema, config, `rateLimit.${name}(config)`);
  assertStore(config.store, `rateLimit.${name}`);
}

export function assertBucketOptions(config, name) {
  const schema = name === 'tokenBucket' ? TokenBucketOptionsSchema : LeakyBucketOptionsSchema;
  parse(schema, config, `rateLimit.${name}(config)`);
  assertStore(config.store, `rateLimit.${name}`);
}

export function assertStore(store, ctx) {
  if (!store || typeof store !== 'object') {
    throw invalidArgument(`${ctx}: config.store is required — use rateLimit.stores.memory() or an adapter`);
  }
  for (const name of ['get', 'incr', 'set', 'delete']) {
    if (typeof store[name] !== 'function') {
      throw invalidArgument(
        `${ctx}: config.store is missing '${name}()' — did you pass a raw client instead of an adapter (redisStore(client))?`,
      );
    }
  }
}

export function assertKey(input) {
  if (!input || typeof input !== 'object') {
    throw invalidArgument('limiter.check({ key }): argument must be an object with a "key" field');
  }
  if (typeof input.key !== 'string' || input.key.length === 0) {
    throw invalidArgument(
      'limiter.check({ key }): key must be a non-empty string (e.g. req.ip, "user:123", "apikey:sk_...")',
    );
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
 * @returns {string}  The key prefix: empty, or `<namespace>:`.
 */
export function namespacePrefix(config, ctx, derived) {
  const { name } = config;
  if (name === false) {
    return '';
  }
  if (name === undefined) {
    return `${derived}:`;
  }
  if (!isString(name) || name.length === 0 || name.includes(':')) {
    throw invalidArgument(`rateLimit.${ctx}.config.name must be a non-empty string without ':', or false; got ${name}`);
  }
  return `${name}:`;
}
