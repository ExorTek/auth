/**
 * Store implementations shipped with `@exortek/challenge`. Any object
 * exposing the {@link IncrStore} shape works — these are provided as
 * a zero-config default (memory) and a cluster-safe default (Redis).
 * `@exortek/security`'s rate-limit stores are wire-compatible.
 */

export { memoryStore } from './memory.js';
export { redisStore } from './redis.js';
export { customStore } from './custom.js';

/** @typedef {import('../index.js').IncrStore} IncrStore */
