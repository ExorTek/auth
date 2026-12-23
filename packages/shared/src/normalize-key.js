/**
 * Signing/verification key normaliser factory — turn a caller-supplied
 * key input (KeyObject, Buffer / Uint8Array, or JWK object) into a
 * concrete Node `KeyObject`, enforcing per-alg compatibility so
 * alg-confusion attacks surface as a clean `INVALID_KEY` at the key
 * boundary rather than a cryptic Node error deep in `crypto.sign`.
 *
 * jws consumes this directly; jwt wraps it with its own PEM / X.509
 * branch (which needs `_fromString` handling that jws does not accept).
 *
 * Callers inject their typed error class + code map + alg lookup:
 *
 *   const { normalizeKey } = createKeyNormalizer({
 *     ErrorClass: JwsError,
 *     ErrorCode,
 *     lookupAlg,
 *   });
 *
 * The returned helpers `assertKeyObject`, `assertPemKeyType`,
 * `assertRsaModulus`, `assertHmacLength`, and `nodeKeyType` are exposed so the wrapping
 * package can share them from its PEM branch too.
 */

import { EC_CURVES, isSmallOrderEd25519 } from './curves.js';
import { KeyObject, createPrivateKey, createPublicKey, createSecretKey } from 'node:crypto';
import { errorMessage } from './errors.js';

/**
 * The part of the {@link import('./algorithms.js').AlgDescriptor} this module
 * reads; a lookup may return the full descriptor or just these fields.
 *
 * @typedef {Pick<import('./algorithms.js').AlgDescriptor, 'family'> &
 *   Partial<Pick<import('./algorithms.js').AlgDescriptor, 'kty' | 'curve' | 'hmacMinBytes'>>} KeyAlgDescriptor
 */

/**
 * Memoise imported keys so a verifier handed the same JWK object or PEM
 * string on every request doesn't re-parse it each time (~35 % of an
 * ES256 verify). Only successful imports are cached, per alg + direction
 * (the validation differs between them). JWK objects are keyed by
 * identity in a WeakMap, tagged with a fingerprint of the key-bearing
 * members so an in-place mutation re-imports; PEM strings live
 * in a small bounded map.
 */
export function createImportCache({ maxStrings = 256 } = {}) {
  /** @type {WeakMap<object, Map<string, KeyObject>>} */
  const byObject = new WeakMap();
  /** @type {Map<string, KeyObject>} */
  const byString = new Map();
  return {
    /**
     * @param {object} input
     * @param {string} tag
     * @param {() => KeyObject} build
     * @returns {KeyObject}
     */
    object(input, tag, build) {
      let perInput = byObject.get(input);
      const hit = perInput?.get(tag);
      if (hit) {
        return hit;
      }
      const key = build();
      if (!perInput) {
        perInput = new Map();
        byObject.set(input, perInput);
      }
      perInput.set(tag, key);
      return key;
    },
    /**
     * @param {string} input
     * @param {string} tag
     * @param {() => KeyObject} build
     * @returns {KeyObject}
     */
    string(input, tag, build) {
      const id = `${tag}\0${input}`;
      const hit = byString.get(id);
      if (hit) {
        byString.delete(id);
        byString.set(id, hit);
        return hit;
      }
      const key = build();
      if (byString.size >= maxStrings) {
        byString.delete(/** @type {string} */ (byString.keys().next().value));
      }
      byString.set(id, key);
      return key;
    },
  };
}

/** JWK `crv` → node:crypto `namedCurve`, for the ECDSA curve binding of KeyObject / PEM keys. */
const NODE_CURVE = EC_CURVES;

/** The OKP curves EdDSA signs with (RFC 8037); X25519 / X448 are key agreement only. */
const EDDSA_CURVES = Object.freeze(['Ed25519', 'Ed448']);

/**
 * Cache tag fingerprint of the key-bearing members, so a JWK mutated in
 * place (a hot-reloaded secret) is re-imported instead of served stale.
 *
 * @param {Record<string, unknown>} jwk
 * @returns {string}
 */
export function jwkFingerprint(jwk) {
  return [jwk.kty, jwk.crv, jwk.k, jwk.n, jwk.e, jwk.x, jwk.y, jwk.d]
    .map(v => (typeof v === 'string' ? v : ''))
    .join('.');
}

/**
 * Build the key normaliser for one package: `normalizeKey` plus the PEM
 * helpers named in the module header, all bound to the package's own
 * error class, code map and algorithm lookup.
 *
 * @param {object} opts
 * @param {new (code: string, message: string, options?: object) => Error} opts.ErrorClass
 * @param {{ INVALID_KEY: string }} opts.ErrorCode
 * @param {(alg: string) => KeyAlgDescriptor} opts.lookupAlg
 */
export function createKeyNormalizer({ ErrorClass, ErrorCode, lookupAlg }) {
  const imports = createImportCache();
  /** @type {WeakMap<Uint8Array, { copy: Buffer, key: KeyObject }>} */
  const secretImports = new WeakMap();

  /**
   * @param {KeyAlgDescriptor} meta
   * @returns {string[] | null}
   */
  function nodeKeyType(meta) {
    switch (meta.family) {
      case 'RSA':
      case 'RSA-PSS':
        return ['rsa', 'rsa-pss'];
      case 'ECDSA':
        return ['ec'];
      case 'EdDSA':
        return ['ed25519', 'ed448'];
      default:
        return null;
    }
  }

  /**
   * RFC 7518 §3.2: an HMAC secret is at least as long as the hash output.
   *
   * @param {number} byteLength
   * @param {KeyAlgDescriptor} meta
   * @param {string} alg
   */
  function assertHmacLength(byteLength, meta, alg) {
    if (meta.hmacMinBytes && byteLength < meta.hmacMinBytes) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} requires a secret of at least ${meta.hmacMinBytes} bytes (RFC 7518 §3.2); got ${byteLength}`,
      );
    }
  }

  /**
   * RFC 7518 §3.3 (RS*) and §3.5 (PS*) both mandate a modulus of at
   * least 2048 bits. Enforce, matching the HMAC minimum-length policy
   * already applied to HS*.
   *
   * @param {KeyObject} key
   * @param {KeyAlgDescriptor} meta
   * @param {string} alg
   */
  function assertRsaModulus(key, meta, alg) {
    if (meta.family !== 'RSA' && meta.family !== 'RSA-PSS') {
      return;
    }
    const modulusLength = weakRsaModulus(key);
    if (modulusLength !== undefined) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} requires an RSA key of at least 2048 bits (RFC 7518 §3.3 / §3.5); got ${modulusLength}`,
      );
    }
    const oversized = oversizedRsaKey(key);
    if (oversized !== undefined) {
      throw new ErrorClass(ErrorCode.INVALID_KEY, `alg ${alg}: ${oversized}`);
    }
  }

  /**
   * Assert asymmetric key type matches the alg family (rsa / ec / ed*).
   *
   * @param {KeyObject} key
   * @param {KeyAlgDescriptor} meta
   * @param {string} alg
   */
  function assertPemKeyType(key, meta, alg) {
    const nodeType = key.asymmetricKeyType;
    const expected = nodeKeyType(meta);
    if (nodeType && expected && !expected.includes(nodeType)) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} expects key type ${expected.join(' | ')}; got ${nodeType}`,
      );
    }
    // RFC 7518 §3.4: ES256 is P-256 only, and ES256K shares its hash and
    // signature size, so only the curve itself tells them apart. The JWK
    // path checks `crv`; this is the same binding for KeyObject / PEM keys.
    if (meta.family === 'ECDSA' && meta.curve) {
      const namedCurve = key.asymmetricKeyDetails?.namedCurve;
      if (namedCurve !== NODE_CURVE[/** @type {keyof typeof NODE_CURVE} */ (meta.curve)]) {
        throw new ErrorClass(
          ErrorCode.INVALID_KEY,
          `alg ${alg} expects curve ${meta.curve}; got ${namedCurve ?? 'an unknown curve'}`,
        );
      }
    }
  }

  /**
   * @param {KeyObject} key
   * @param {KeyAlgDescriptor} meta
   * @param {'sign' | 'verify'} direction
   * @param {string} alg
   */
  function assertKeyObject(key, meta, direction, alg) {
    if (meta.family === 'HMAC') {
      if (key.type !== 'secret') {
        throw new ErrorClass(ErrorCode.INVALID_KEY, `alg ${alg} requires a secret KeyObject; got type=${key.type}`);
      }
      if (typeof key.symmetricKeySize === 'number') {
        assertHmacLength(key.symmetricKeySize, meta, alg);
      }
      return;
    }
    if (direction === 'sign' && key.type !== 'private') {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} requires a private KeyObject for signing; got type=${key.type}`,
      );
    }
    assertPemKeyType(key, meta, alg);
    assertRsaModulus(key, meta, alg);
  }

  /**
   * @param {Buffer | Uint8Array} key
   * @param {KeyAlgDescriptor} meta
   * @param {string} alg
   */
  function fromBytes(key, meta, alg) {
    if (meta.family !== 'HMAC') {
      throw new ErrorClass(ErrorCode.INVALID_KEY, `alg ${alg} requires an asymmetric key; raw bytes are HMAC-only`);
    }
    assertHmacLength(key.byteLength, meta, alg);
    // The same Buffer on every request is the common case; the copy catches
    // a Buffer whose bytes were changed in place (a reloaded secret).
    const cached = secretImports.get(key);
    if (cached && cached.copy.equals(key)) {
      return cached.key;
    }
    const bytes = Buffer.isBuffer(key) ? key : Buffer.from(key);
    if (looksLikeAsymmetricKey(bytes)) {
      // The Buffer twin of the PEM-string guard: the classic RS256 -> HS256
      // confusion hands a public key (fs.readFileSync('pub.pem')) to an HMAC alg.
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg}: HMAC algorithms take a shared secret, not a PEM or DER key`,
      );
    }
    const secret = createSecretKey(bytes);
    secretImports.set(key, { copy: Buffer.from(bytes), key: secret });
    return secret;
  }

  /**
   * Refuse a JWK that does not declare itself fit for this alg and use.
   *
   * @param {Record<string, unknown>} jwk
   * @param {KeyAlgDescriptor} meta
   * @param {'sign' | 'verify'} direction
   * @param {string} alg
   */
  function assertJwkFor(jwk, meta, direction, alg) {
    // RFC 7517 §4.2-4.4: a JWK that declares what it is for may only be
    // used for that — a key published for RS512, for encryption, or
    // without the matching key_op is not a key for this operation.
    if (typeof jwk.alg === 'string' && jwk.alg !== alg) {
      throw new ErrorClass(ErrorCode.INVALID_KEY, `JWK is for alg ${jwk.alg}; cannot use it for ${alg}`);
    }
    if (jwk.use !== undefined && jwk.use !== 'sig') {
      throw new ErrorClass(ErrorCode.INVALID_KEY, `JWK use=${JSON.stringify(jwk.use)} is not a signature key`);
    }
    if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes(direction)) {
      throw new ErrorClass(ErrorCode.INVALID_KEY, `JWK key_ops does not include "${direction}"`);
    }
    if (jwk.kty !== meta.kty) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} expects JWK kty=${meta.kty}; got ${JSON.stringify(jwk.kty)}`,
      );
    }
    if (meta.kty === 'EC' && meta.curve && jwk.crv !== meta.curve) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} expects JWK crv=${meta.curve}; got ${JSON.stringify(jwk.crv)}`,
      );
    }
    if (meta.family === 'EdDSA' && !EDDSA_CURVES.includes(/** @type {string} */ (jwk.crv))) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg} expects JWK crv ${EDDSA_CURVES.join(' | ')}; got ${JSON.stringify(jwk.crv)}`,
      );
    }
  }

  /**
   * Import a JWK that {@link assertJwkFor} accepted.
   *
   * @param {Record<string, unknown>} jwk
   * @param {KeyAlgDescriptor} meta
   * @param {'sign' | 'verify'} direction
   * @param {string} alg
   * @returns {KeyObject}
   */
  function importJwk(jwk, meta, direction, alg) {
    if (meta.family === 'EdDSA' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string') {
      if (isSmallOrderEd25519(Buffer.from(jwk.x, 'base64url'))) {
        throw new ErrorClass(ErrorCode.INVALID_KEY, `alg ${alg}: Ed25519 public key is a point of small order`);
      }
    }
    if (meta.kty === 'oct') {
      if (typeof jwk.k !== 'string') {
        throw new ErrorClass(ErrorCode.INVALID_KEY, `alg ${alg}: JWK oct requires string "k"`);
      }
      const bytes = Buffer.from(jwk.k, 'base64url');
      assertHmacLength(bytes.byteLength, meta, alg);
      return createSecretKey(bytes);
    }
    const hasPrivate = 'd' in jwk;
    if (direction === 'sign' && !hasPrivate) {
      throw new ErrorClass(
        ErrorCode.INVALID_KEY,
        `alg ${alg}: sign requires a private JWK (with "d"); got a public-only JWK`,
      );
    }
    try {
      const keyObj = hasPrivate
        ? createPrivateKey({ key: /** @type {any} */ (jwk), format: 'jwk' })
        : createPublicKey({ key: /** @type {any} */ (jwk), format: 'jwk' });
      assertRsaModulus(keyObj, meta, alg);
      return keyObj;
    } catch (err) {
      if (err instanceof ErrorClass) {
        throw err;
      }
      throw new ErrorClass(ErrorCode.INVALID_KEY, `alg ${alg}: node:crypto rejected the JWK — ${errorMessage(err)}`, {
        cause: err,
      });
    }
  }

  /**
   * The common core: KeyObject / raw bytes / JWK object → KeyObject.
   * Returns `null` if the input is none of these (caller may recognise
   * a package-specific shape like a PEM string).
   *
   * @param {unknown} key
   * @param {string} alg
   * @param {'sign' | 'verify'} direction
   * @returns {Promise<KeyObject | null>}
   */
  async function normalizeCore(key, alg, direction) {
    const meta = lookupAlg(alg);
    if (key instanceof KeyObject) {
      assertKeyObject(key, meta, direction, alg);
      return key;
    }
    if (Buffer.isBuffer(key) || key instanceof Uint8Array) {
      return fromBytes(/** @type {Buffer | Uint8Array} */ (key), meta, alg);
    }
    if (key && typeof key === 'object' && 'kty' in /** @type {any} */ (key)) {
      const jwk = /** @type {Record<string, unknown>} */ (key);
      // `alg` / `use` / `key_ops` are not part of the cache tag, so they are
      // checked on every call, also for a JWK object changed in place.
      assertJwkFor(jwk, meta, direction, alg);
      const tag = `${alg}:${direction}:${jwkFingerprint(jwk)}`;
      const build = () => importJwk(jwk, meta, direction, alg);
      // A public JWK is shared by its members, so a resolver that returns a
      // fresh object per call (a database row, re-parsed JSON) still hits.
      // Private and symmetric keys stay keyed by object identity, so no
      // secret becomes a Map key.
      if (jwk.d === undefined && jwk.k === undefined) {
        return imports.string('', tag, build);
      }
      return imports.object(jwk, tag, build);
    }
    return null;
  }

  /**
   * Whole-surface normaliser for packages that only accept the three
   * shared shapes — used directly by jws. jwt wraps `normalizeCore`
   * instead and adds its own PEM branch.
   *
   * @param {unknown} key
   * @param {string} alg
   * @param {'sign' | 'verify'} direction
   * @returns {Promise<KeyObject>}
   */
  async function normalizeKey(key, alg, direction) {
    const out = await normalizeCore(key, alg, direction);
    if (out !== null) {
      return out;
    }
    throw new ErrorClass(
      ErrorCode.INVALID_KEY,
      `unsupported key input for alg ${alg}: expected KeyObject | Buffer | JWK, got ${typeof key}`,
    );
  }

  return {
    normalizeKey,
    normalizeCore,
    assertKeyObject,
    assertPemKeyType,
    assertRsaModulus,
    assertHmacLength,
    nodeKeyType,
  };
}

/**
 * The modulus length of an RSA key when it is under the 2048-bit floor
 * (RFC 7518 §3.3, §3.5, §4.3), else `undefined`. Callers word their own
 * error so each package keeps its alg-specific message.
 *
 * @param {KeyObject} key
 * @returns {number | undefined}
 */
export function weakRsaModulus(key) {
  const modulusLength = key.asymmetricKeyDetails?.modulusLength;
  return typeof modulusLength === 'number' && modulusLength < 2048 ? modulusLength : undefined;
}

/** Largest RSA modulus accepted, in bits. */
export const MAX_RSA_MODULUS_BITS = 8192;

/** Largest RSA public exponent accepted: 32 bits (65537 needs 17). */
const MAX_RSA_PUBLIC_EXPONENT = 0xffffffffn;

/**
 * Why an RSA key is too large to verify with cheaply, else `undefined`.
 * OpenSSL lets `e` be as long as `n` for moduli up to 3072 bits and accepts
 * moduli up to 16384 bits; either makes every verification against the key
 * cost tens of times more CPU than a normal key, so a key supplied by
 * another party (a client's registered JWKS) is a cost lever.
 *
 * @param {KeyObject} key
 * @returns {string | undefined}
 */
export function oversizedRsaKey(key) {
  const details = key.asymmetricKeyDetails;
  if (typeof details?.modulusLength === 'number' && details.modulusLength > MAX_RSA_MODULUS_BITS) {
    return `RSA modulus is ${details.modulusLength} bits, above the maximum of ${MAX_RSA_MODULUS_BITS}`;
  }
  if (typeof details?.publicExponent === 'bigint' && details.publicExponent > MAX_RSA_PUBLIC_EXPONENT) {
    return 'RSA public exponent is larger than 32 bits';
  }
  return undefined;
}

/**
 * True when `bytes` is a single DER SEQUENCE whose length field covers
 * exactly the whole buffer, the outer shape of every SPKI, PKCS#1, PKCS#8
 * and SEC1 key. A cheap structural precheck before trying the parsers.
 *
 * @param {Uint8Array} bytes
 * @returns {boolean}
 */
export function derSequenceSpansBuffer(bytes) {
  if (bytes.length < 2 || bytes[0] !== 0x30) {
    return false;
  }
  const first = bytes[1];
  if (first < 0x80) {
    return bytes.length === 2 + first;
  }
  const lengthBytes = first & 0x7f;
  if (lengthBytes === 0 || lengthBytes > 4 || bytes.length < 2 + lengthBytes) {
    return false;
  }
  let length = 0;
  for (let i = 0; i < lengthBytes; i++) {
    length = length * 256 + bytes[2 + i];
  }
  return bytes.length === 2 + lengthBytes + length;
}

/**
 * True when `bytes` is a PEM block or parses as a DER public / private key
 * (SPKI, PKCS#1, PKCS#8, SEC1). A random secret never parses, so a hit means
 * the caller handed key material to an HMAC algorithm.
 *
 * @param {Buffer} bytes
 * @returns {boolean}
 */
function looksLikeAsymmetricKey(bytes) {
  if (bytes.includes('-----BEGIN ')) {
    return true;
  }
  // DER keys are one SEQUENCE spanning the buffer; skip the parse for
  // anything else. A first byte of 0x30 alone is ASCII "0", the start of
  // one hex-encoded secret in sixteen.
  if (!derSequenceSpansBuffer(bytes)) {
    return false;
  }
  const attempts = [
    () => createPublicKey({ key: bytes, format: 'der', type: 'spki' }),
    () => createPublicKey({ key: bytes, format: 'der', type: 'pkcs1' }),
    () => createPrivateKey({ key: bytes, format: 'der', type: 'pkcs8' }),
    () => createPrivateKey({ key: bytes, format: 'der', type: 'pkcs1' }),
    () => createPrivateKey({ key: bytes, format: 'der', type: 'sec1' }),
  ];
  for (const attempt of attempts) {
    try {
      attempt();
      return true;
    } catch {
      // not this encoding
    }
  }
  return false;
}
