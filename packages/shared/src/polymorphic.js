/**
 * Small helpers for the "value | shortcut string | async function"
 * escape hatch that every configurable knob in this stack exposes:
 * every option accepts either a direct value, a well-known preset
 * string, or a caller-supplied function.
 */

import { createHash, randomUUID } from 'node:crypto';

import { randomBuffer } from './random.js';
import { encode as crockfordEncode } from './crockford.js';
import { isFunction } from './predicates.js';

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

/** Built-in hash algorithms for refresh-token store-key derivation. */
const HASH_ALGO_BUILTIN = new Set(['sha256', 'sha384', 'sha512']);

/**
 * Resolve `{ hashAlgo, hashFn }` into a `(plaintext: string) => Promise<string>`
 * used to derive a refresh token's storage key. Custom `hashFn` wins over the
 * built-in `hashAlgo` shortcut. Default: `sha256` hex.
 *
 * @param {{ hashAlgo?: string, hashFn?: (pt: string) => string | Promise<string> } | undefined} opts
 * @param {(message: string) => Error} fail  Builds the package's own INVALID_ARGUMENT error.
 * @returns {(plaintext: string) => Promise<string>}
 */
export function resolveHashFn(opts, fail) {
  const cfg = opts || {};
  if (isFunction(cfg.hashFn)) {
    const fn = cfg.hashFn;
    return async plaintext => fn(plaintext);
  }
  const algo = cfg.hashAlgo || 'sha256';
  if (!HASH_ALGO_BUILTIN.has(algo)) {
    throw fail(
      `resolveHashFn: unknown hashAlgo ${JSON.stringify(algo)}. Built-in: ${[...HASH_ALGO_BUILTIN].join(', ')}. Pass a custom hashFn for anything else.`,
    );
  }
  return async plaintext => createHash(algo).update(plaintext).digest('hex');
}

/**
 * Resolve an encoding shortcut into a `(bytes: Buffer) => string` encoder.
 * Built-ins: `base64url` (default), `base64`, `hex`, `crockford`, `uuid`
 * (a v4 UUID string; ignores the input bytes). Case-insensitive.
 *
 * @param {string | undefined} encoding
 * @param {(message: string) => Error} fail  Builds the package's own INVALID_ARGUMENT error.
 * @returns {(bytes: Buffer) => string}
 */
export function resolveEncoding(encoding, fail) {
  const enc = (encoding || 'base64url').toLowerCase();
  switch (enc) {
    case 'base64url':
      return bytes => bytes.toString('base64url');
    case 'base64':
      return bytes => bytes.toString('base64');
    case 'hex':
      return bytes => bytes.toString('hex');
    case 'crockford':
      return crockfordEncode;
    case 'uuid':
      return () => randomUUID();
    default:
      throw fail(
        `resolveEncoding: unknown encoding ${JSON.stringify(encoding)}. Built-in: base64url | base64 | hex | crockford | uuid.`,
      );
  }
}

export { randomBuffer };
