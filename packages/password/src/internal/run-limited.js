import { isFunction, isUndefined } from '@exortek/shared/predicates';
import { createLimiter } from '../limiter.js';
import { invalidArgument } from './guards.js';

/**
 * The concurrency cap every hash and verify runs through.
 *
 * scrypt, PBKDF2 and argon2 run on the libuv threadpool, shared with `fs`,
 * `dns.lookup` and `zlib`; a login burst would take every thread and, with
 * scrypt defaults, 128 MiB per call. bcryptjs runs on the main thread, so
 * two concurrent verifies only interleave their event-loop stalls. Each
 * backend therefore gets a module-level default limiter:
 *
 *   kdf    — scrypt / PBKDF2 / argon2: max(1, UV_THREADPOOL_SIZE − 1) at once,
 *            so one pool thread is always free.
 *   bcrypt — bcryptjs: one at a time.
 *
 * Both queue at most {@link DEFAULT_MAX_QUEUE} callers and reject the rest
 * with `QUEUE_FULL`. A call replaces the default with `options.limiter`
 * (any `(task) => Promise` such as `createLimiter()`) or turns it off with
 * `limiter: false`.
 */

export const DEFAULT_MAX_QUEUE = 256;
// libuv's own default when UV_THREADPOOL_SIZE is unset.
const LIBUV_DEFAULT_POOL = 4;

/**
 * @typedef {false | (<T>(task: () => Promise<T>) => Promise<T>)} LimiterOption
 * @typedef {'kdf' | 'bcrypt'} Backend
 */

/** @type {Partial<Record<Backend, import('../limiter.js').Limiter<any>>>} */
const defaults = {};

function threadpoolSize() {
  const size = Number.parseInt(process.env.UV_THREADPOOL_SIZE ?? '', 10);
  return Number.isSafeInteger(size) && size > 0 ? size : LIBUV_DEFAULT_POOL;
}

/**
 * The shared default limiter of a backend, created on first use.
 *
 * @param {Backend} backend
 * @returns {import('../limiter.js').Limiter<any>}
 */
export function defaultLimiter(backend) {
  let limiter = defaults[backend];
  if (!limiter) {
    const concurrency = backend === 'bcrypt' ? 1 : Math.max(1, threadpoolSize() - 1);
    limiter = createLimiter({ concurrency, maxQueue: DEFAULT_MAX_QUEUE });
    defaults[backend] = limiter;
  }
  return limiter;
}

/**
 * Throw INVALID_ARGUMENT unless `value` is `undefined`, `false` or a function.
 *
 * @param {unknown} value
 * @param {string} path
 */
export function assertLimiterOption(value, path) {
  if (!isUndefined(value) && value !== false && !isFunction(value)) {
    throw invalidArgument(`${path} must be a limiter function (see createLimiter) or false`);
  }
}

/**
 * Run one backend call through the chosen limiter. Only leaf KDF calls go
 * through here, never a call that itself waits on the limiter, so a full
 * pool cannot deadlock.
 *
 * @template T
 * @param {LimiterOption | undefined} limiter
 * @param {Backend} backend
 * @param {() => Promise<T>} task
 * @returns {Promise<T>}
 */
export function runLimited(limiter, backend, task) {
  if (limiter === false) {
    return task();
  }
  return (limiter ?? defaultLimiter(backend))(task);
}
