/**
 * The background GC timer of the memory stores. It never keeps the process
 * alive, and it can be started again after a stop. A sweep that throws is
 * a bug in a store, but it must not become an uncaught exception that takes
 * the process down: the error is dropped and the next tick sweeps again.
 */

import { isFunction, isInteger } from './predicates.js';

/** The shortest sweep interval: a full scan of a store more often than once a second is waste. */
const MIN_INTERVAL_MS = 1000;

/**
 * @param {() => void} sweep
 * @param {number} intervalMs  An integer of at least 1000; checked by `start`, so a
 *   store that never starts its sweeper (an interval of 0 meaning "no timer") needs none.
 * @returns {{ start: () => void, stop: () => void }}  `start` is a no-op while running.
 */
export function createSweeper(sweep, intervalMs) {
  /** @type {NodeJS.Timeout | null} */
  let timer = null;
  return {
    start() {
      if (timer) {
        return;
      }
      if (!isInteger(intervalMs) || intervalMs < MIN_INTERVAL_MS) {
        throw new TypeError(
          `createSweeper: intervalMs must be an integer >= ${MIN_INTERVAL_MS}; got ${String(intervalMs)}`,
        );
      }
      timer = setInterval(() => {
        try {
          sweep();
        } catch {
          // Keep sweeping: the next tick tries again.
        }
      }, intervalMs);
      if (isFunction(timer.unref)) {
        timer.unref();
      }
    },
    stop() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}
