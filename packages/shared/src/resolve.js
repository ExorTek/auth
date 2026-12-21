/**
 * Small helpers for the "value | shortcut string | async function"
 * escape hatch that every configurable knob in this stack exposes:
 * every option accepts either a direct value, a well-known preset
 * string, or a caller-supplied function.
 */

import { randomBuffer } from './random.js';

/**
 * Call `value` with the given args if it's a function, otherwise
 * return it as-is. Async-safe.
 *
 * @template T
 * @template {readonly unknown[]} A
 * @param {T | ((...args: A) => T | Promise<T>)} value
 * @param {A} args
 * @returns {Promise<T>}
 */
export async function resolveOrCall(value, ...args) {
  if (typeof value === 'function') {
    return await /** @type {(...a: A) => T | Promise<T>} */ (value)(...args);
  }
  return value;
}

export { randomBuffer };
