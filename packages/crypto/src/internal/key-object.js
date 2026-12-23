import crypto, { KeyObject } from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import { isBytes, isFunction, isObject, isString } from '@exortek/shared/predicates';

/**
 * Human-readable hint about what a caller passed instead of a
 * `KeyObject`. Called on the failure path only — the goal is to save
 * the reader a debug session when the shape looks like a common
 * mistake. Exported for callers that run their own key-type dispatch
 * (the polymorphic `cipher.encrypt` / `cipher.decrypt`).
 *
 * @param {unknown} key
 * @returns {string}
 */
export function describeKeyProblem(key) {
  if (key === null || key === undefined) {
    return `got ${key}`;
  }
  if (isString(key)) {
    return `got a string — wrap raw bytes with crypto.createSecretKey(Buffer.from(...)), or use cipher.encryptWithPassphrase for passphrase-based encryption`;
  }
  if (isObject(key) && isFunction(key.then)) {
    return `got a Promise — did you forget "await"? e.g. const key = await cipher.generateKey()`;
  }
  if (isBytes(key)) {
    return `got raw bytes — wrap with crypto.createSecretKey(buf) first, or use cipher.encryptWithPassphrase`;
  }
  if (isObject(key) && !isString(key.type)) {
    return `got ${key.constructor?.name ?? 'an object'} without a .type field — generate one via await cipher.generateKey() or await cipher.generateKeyPair(...)`;
  }
  return `got a ${typeof key}`;
}

/**
 * Assert that `key` is a Node `KeyObject` of the expected type
 * (`'secret'`, `'public'`, or `'private'`).
 *
 * @param {unknown} key
 * @param {'secret' | 'public' | 'private'} expectedType
 * @param {string}  name
 * @returns {asserts key is KeyObject}
 */
export function assertKeyObject(key, expectedType, name) {
  if (key && isObject(key) && isString(key.type) && key.type !== expectedType) {
    throw new CryptoError(
      ErrorCode.INVALID_KEY,
      `${name} must be a ${expectedType} KeyObject; got a ${key.type} KeyObject`,
    );
  }
  // `instanceof`, not duck-typing: `{ type: 'secret' }` would otherwise pass
  // and then surface as a raw TypeError from node:crypto.
  if (!(key instanceof KeyObject) || key.type !== expectedType) {
    throw new CryptoError(
      ErrorCode.INVALID_KEY,
      `${name} must be a ${expectedType} KeyObject; ${describeKeyProblem(key)}`,
    );
  }
}

/** Smallest RSA modulus accepted for signing and for RSA-OAEP. */
export const MIN_RSA_BITS = 2048;

/**
 * Bind `options.algo` to the key: type, named curve and RSA modulus size.
 * Without this `algo` only picked a hash, so `eddsa` with an RSA key signed
 * RSA, `es256` accepted a P-384 key, and 512-bit RSA was fine — an "algorithm
 * allowlist" enforced by passing `algo` meant nothing.
 *
 * @param {import('node:crypto').KeyObject} key
 * @param {{ type: string, namedCurve?: string, padding?: number }} spec
 * @param {string} algo
 * @param {string} name
 */
export function assertKeyMatchesSpec(key, spec, algo, name) {
  const type = key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails ?? {};
  const bad = (/** @type {string} */ why) => {
    throw new CryptoError(ErrorCode.INVALID_KEY, `${name} cannot be used with algo '${algo}': ${why}`);
  };
  if (spec.type === 'rsa') {
    // rsa-pss keys are restricted to PSS; they cannot do PKCS#1 v1.5.
    const pss = spec.padding === crypto.constants.RSA_PKCS1_PSS_PADDING;
    if (type !== 'rsa' && !(pss && type === 'rsa-pss')) {
      bad(`expected an RSA key, got ${type}`);
    }
    if ((details.modulusLength ?? 0) < MIN_RSA_BITS) {
      bad(`RSA modulus must be at least ${MIN_RSA_BITS} bits, got ${details.modulusLength}`);
    }
  } else if (spec.type === 'ec') {
    if (type !== 'ec' || details.namedCurve !== spec.namedCurve) {
      bad(`expected an EC key on curve ${spec.namedCurve}, got ${type === 'ec' ? details.namedCurve : type}`);
    }
  } else if (type !== spec.type) {
    bad(`expected an ${spec.type} key, got ${type}`);
  }
}
