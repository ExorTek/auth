/**
 * `crypto.randomBytes` re-exported as `randomBuffer(size)`. Kept here
 * so consumer packages can reach for a single shared name instead of
 * inventing wrappers around the same primitive.
 */

import { randomBytes } from 'node:crypto';

/**
 * @param {number} size  positive integer number of bytes
 * @returns {Buffer}
 * @throws {Error} on non-integer / negative / NaN / non-number `size`
 *                 — surfaces earlier than Node's raw `RangeError` and
 *                 with a consistent message.
 */
export function randomBuffer(size) {
  if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) {
    throw new Error(`randomBuffer.size must be a non-negative safe integer; got ${size}`);
  }
  return randomBytes(size);
}

/**
 * A fresh random id for one attempt at a single-use Redis claim. The claim
 * stores it, so a command the client resends after a dropped connection can
 * tell its own earlier write from another caller's.
 *
 * @returns {string}  22 base64url characters (128 random bits)
 */
export function attemptId() {
  return randomBytes(16).toString('base64url');
}
