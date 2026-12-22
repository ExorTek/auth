/**
 * The background GC timer of the memory stores. It never keeps the process
 * alive, and it can be started again after a stop.
 */

import { isFunction } from './predicates.js';

/**
 * @param {() => void} sweep
 * @param {number} intervalMs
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
      timer = setInterval(sweep, intervalMs);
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
