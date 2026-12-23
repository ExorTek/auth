/**
 * Typed PASETO keys ("algorithm lucidity", PASETO spec §Key Considerations).
 *
 * A raw 32-byte buffer is indistinguishable between a `v4.local` secret and
 * a `v4.public` public key — so an app that mixes them up would let anyone
 * holding the public key mint `v4.local` tokens. Every key therefore
 * carries its version and purpose, and the API refuses a key of the wrong
 * purpose (or a bare buffer) with `INVALID_KEY_PURPOSE`:
 *
 *   const key = generateKey();                          // v4 local
 *   const { secretKey, publicKey } = generateKeyPair(); // v4 secret / public
 *   const imported = keys.local(rawBytesFromVault);     // wrap existing material
 *
 * `PasetoKey` instances are only created by this module; a look-alike plain
 * object is rejected. A key created by another copy of this package (the CJS
 * build next to the ESM one, or a second installed version) carries the same
 * registry-wide brand: `instanceof` accepts it, and the API re-reads its wire
 * bytes through this copy's validators before use.
 */

import { createPublicKey, KeyObject } from 'node:crypto';

import {
  assertEd25519KeyObject,
  ed25519PrivateKey,
  ed25519PublicKey,
  rawFromKeyObject,
  symmetricKey,
} from './internal/keys.js';
import { PasetoError, ErrorCode } from './internal/errors.js';

const CONSTRUCT = Symbol('PasetoKey');
// `Symbol.for`: the same symbol in every copy of the package.
const BRAND = Symbol.for('@exortek/paseto.PasetoKey');
const PURPOSES = new Set(['local', 'secret', 'public']);

/** @type {WeakMap<object, PasetoKey>} keys of another copy, re-read by this one */
const adopted = new WeakMap();

/** @typedef {'local' | 'secret' | 'public'} KeyPurpose */

export class PasetoKey {
  /** @type {Buffer} raw wire form */
  #bytes;
  /** @type {Buffer | KeyObject | undefined} what the primitives consume, built once */
  #usable;

  /**
   * @param {symbol} token
   * @param {KeyPurpose} purpose
   * @param {Buffer} bytes
   */
  constructor(token, purpose, bytes) {
    if (token !== CONSTRUCT) {
      throw new PasetoError(
        ErrorCode.INVALID_ARGUMENT,
        'PasetoKey is created by generateKey / generateKeyPair / keys.local|secret|public',
      );
    }
    /** @type {'v4'} */
    this.version = 'v4';
    /** @type {KeyPurpose} */
    this.purpose = purpose;
    this.#bytes = bytes;
    Object.defineProperty(this, BRAND, { value: true });
    Object.freeze(this);
  }

  /**
   * A key of this copy or of another copy of `@exortek/paseto`, recognised by
   * its brand rather than by class identity.
   *
   * @param {unknown} value
   * @returns {value is PasetoKey}
   */
  static [Symbol.hasInstance](value) {
    return typeof value === 'object' && value !== null && /** @type {any} */ (value)[BRAND] === true;
  }

  /**
   * The key in PASETO's raw wire form: 32 bytes for `local` and `public`,
   * 64 bytes (`seed ‖ public`) for `secret`.
   *
   * @returns {Buffer}
   */
  export() {
    return Buffer.from(this.#bytes);
  }

  /**
   * @internal Whether this copy of the class created the key.
   * @param {object} key
   * @returns {boolean}
   */
  static owns(key) {
    return #bytes in key;
  }

  /** Never serialize key bytes by accident (logs, JSON responses). */
  toJSON() {
    return { version: this.version, purpose: this.purpose };
  }

  /**
   * @internal The material the v4 primitives take, built on first use.
   * @param {PasetoKey} key
   * @returns {Buffer | KeyObject}
   */
  static usable(key) {
    if (key.#usable === undefined) {
      key.#usable =
        key.purpose === 'local'
          ? symmetricKey(key.#bytes)
          : key.purpose === 'secret'
            ? ed25519PrivateKey(key.#bytes)
            : ed25519PublicKey(key.#bytes);
    }
    return key.#usable;
  }
}

/**
 * @param {KeyPurpose} purpose
 * @param {Buffer} bytes
 * @returns {PasetoKey}
 */
export function makeKey(purpose, bytes) {
  return new PasetoKey(CONSTRUCT, purpose, bytes);
}

/**
 * Resolve a key handed to a public API to the material its primitive takes,
 * refusing anything but a `PasetoKey` of the expected purpose.
 *
 * @param {unknown} key
 * @param {KeyPurpose} purpose
 * @param {string} where   e.g. `'encrypt'`
 * @returns {Buffer | KeyObject}
 */
export function resolveKey(key, purpose, where) {
  const own = ownKey(key);
  if (own === undefined) {
    throw new PasetoError(
      ErrorCode.INVALID_KEY_PURPOSE,
      `${where} requires a v4 ${purpose} PasetoKey — wrap raw material with keys.${purpose}(…)`,
    );
  }
  if (own.purpose !== purpose) {
    throw new PasetoError(
      ErrorCode.INVALID_KEY_PURPOSE,
      `${where} requires a v4 ${purpose} key, got a ${own.purpose} key`,
    );
  }
  return PasetoKey.usable(own);
}

/**
 * The key as an instance of this copy's class: itself, the key another copy
 * of the package created re-read from its wire bytes (and its purpose
 * re-validated), or `undefined` when it is no `PasetoKey` at all.
 *
 * @param {unknown} key
 * @returns {PasetoKey | undefined}
 */
export function ownKey(key) {
  if (isOwn(key)) {
    return key;
  }
  if (!(key instanceof PasetoKey)) {
    return undefined;
  }
  const foreign = /** @type {{ version?: unknown, purpose?: unknown, export?: unknown }} */ (key);
  let own = adopted.get(foreign);
  if (own === undefined) {
    if (foreign.version !== 'v4' || !PURPOSES.has(/** @type {string} */ (foreign.purpose))) {
      return undefined;
    }
    const purpose = /** @type {KeyPurpose} */ (foreign.purpose);
    own = keys[purpose](/** @type {() => Buffer} */ (foreign.export).call(foreign));
    adopted.set(foreign, own);
  }
  return own;
}

/**
 * @param {unknown} key
 * @returns {key is PasetoKey}
 */
function isOwn(key) {
  return typeof key === 'object' && key !== null && PasetoKey.owns(key);
}

/**
 * Wrap existing key material in a typed key. The bytes are validated now,
 * not at first use.
 */
export const keys = Object.freeze({
  /**
   * A `v4.local` symmetric key from 32 raw bytes.
   * @param {Uint8Array} bytes
   * @returns {PasetoKey}
   */
  local(bytes) {
    return makeKey('local', symmetricKey(bytes));
  },

  /**
   * A `v4.public` secret (signing) key from a 64-byte `seed ‖ public`, a
   * 32-byte seed, or an Ed25519 private `KeyObject`.
   * @param {Uint8Array | KeyObject} material
   * @returns {PasetoKey}
   */
  secret(material) {
    if (material instanceof KeyObject && material.type !== 'private') {
      throw new PasetoError(ErrorCode.INVALID_KEY_PURPOSE, 'keys.secret requires a private Ed25519 key');
    }
    if (material instanceof KeyObject) {
      assertEd25519KeyObject(material, 'secret');
    }
    const privateKey = ed25519PrivateKey(material);
    const seed = rawFromKeyObject(privateKey);
    const pub = rawFromKeyObject(createPublicKey(privateKey));
    return makeKey('secret', Buffer.concat([seed, pub]));
  },

  /**
   * A `v4.public` public (verification) key from 32 raw bytes or an
   * Ed25519 public `KeyObject`.
   * @param {Uint8Array | KeyObject} material
   * @returns {PasetoKey}
   */
  public(material) {
    if (material instanceof KeyObject && material.type !== 'public') {
      throw new PasetoError(ErrorCode.INVALID_KEY_PURPOSE, 'keys.public requires a public Ed25519 key');
    }
    if (material instanceof KeyObject) {
      assertEd25519KeyObject(material, 'public');
    }
    // A KeyObject is re-read through the byte path, which refuses small-order points.
    const bytes = material instanceof KeyObject ? rawFromKeyObject(material) : material;
    return makeKey('public', rawFromKeyObject(ed25519PublicKey(bytes)));
  },
});
