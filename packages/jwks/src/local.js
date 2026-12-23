/**
 * Local JWKS — create and manage a key set for signing, with
 * zero-downtime rotation and a ready-made HTTP handler for
 * `/.well-known/jwks.json`.
 */

import { generate } from '@exortek/jwk/generate';
import { thumbprint } from '@exortek/jwk/thumbprint';
import { validate } from '@exortek/jwk/validate';
import { importJWK } from '@exortek/jwk/import';

import { createPrivateKey } from 'node:crypto';
import { toPublic } from '@exortek/jwk/export';
import { lookupOwn } from '@exortek/shared/lookup-own';
import { isString } from '@exortek/shared/predicates';
import { JwksError, ErrorCode } from './errors.js';
import { ALG_KEYS, isVerificationKey } from './internal/key-use.js';
import { assertNonEmptyString, assertObject, invalidArgument, parseNonNegativeDuration } from './internal/guards.js';

/** @type {WeakMap<object, Promise<import('node:crypto').KeyObject>>} */
const importedKeys = new WeakMap();

/**
 * @typedef {object} KeySpec
 * @property {string}  alg             algorithm identifier (e.g. 'ES256', 'EdDSA', 'RS256')
 * @property {string}  [use='sig']     JWK use parameter
 * @property {string}  [kid]           explicit kid — auto-generated if omitted
 * @property {string}  [curve]         EC/OKP curve (default per kty)
 * @property {number}  [modulusLength] RSA modulus length (default 2048)
 */

/**
 * @typedef {object} LocalKeySetOptions
 * @property {string|number} [gracePeriod='24h'] how long a rotated key stays in the set for verification
 */

/**
 * @typedef {object} KeyEntry
 * @property {string}                  kid
 * @property {string}                  alg
 * @property {Record<string, unknown>} privateJwk
 * @property {Record<string, unknown>} publicJwk
 * @property {number}                  createdAt
 * @property {number}                  [retiredAt]
 */

/**
 * @typedef {object} RotateOptions
 * @property {string}  alg             algorithm of the key to rotate
 * @property {string}  [kid]           explicit kid for the new key
 * @property {string}  [curve]         curve override for EC/OKP
 * @property {number}  [modulusLength] RSA modulus override
 */

/**
 * @typedef {object} HandlerOptions
 * @property {string} [cacheControl='public, max-age=300'] Cache-Control header value
 */

/**
 * @typedef {object} LocalKeySet
 * @property {() => { keys: Record<string, unknown>[] }}  toJSON
 * @property {(alg?: string) => KeyEntry | null}          getSigningKey
 * @property {string[]}                                   kids
 * @property {number}                                     size
 * @property {(options: RotateOptions) => Promise<KeyEntry>} rotate
 * @property {(privateJwk: Record<string, unknown>) => void} addKey
 * @property {(options?: HandlerOptions) => (req: unknown, res: unknown) => void} handler
 * @property {(header: { kid: string, alg?: string }) => Promise<import('node:crypto').KeyObject>} resolve
 */

/**
 * Generate a key; when `kid` is not given it is the RFC 7638 thumbprint, so two
 * instances can never mint the same kid for different keys.
 *
 * @param {string} kty
 * @param {Record<string, unknown>} genOptions
 * @returns {Promise<{ kid: string, publicJwk: Record<string, unknown>, privateJwk: Record<string, unknown> }>}
 */
async function generateWithKid(kty, genOptions) {
  const pair = await generate(/** @type {any} */ (kty), genOptions);
  const publicJwk = /** @type {Record<string, unknown>} */ (pair.publicJwk);
  const privateJwk = /** @type {Record<string, unknown>} */ (pair.privateJwk);
  const kid = isString(genOptions.kid) && genOptions.kid !== '' ? genOptions.kid : await thumbprint(publicJwk);
  publicJwk.kid = kid;
  privateJwk.kid = kid;
  return { kid, publicJwk, privateJwk };
}

/**
 * The key type and curves of a supported signing alg, or `undefined`.
 *
 * @param {string} alg
 * @returns {import('./internal/key-use.js').AlgKeySpec | undefined}
 */
const algKeys = alg => lookupOwn(ALG_KEYS, alg);

/**
 * Generate the key for `alg`, picking the kty-specific options in one place so
 * creation and rotation cannot drift apart. A curve the alg does not sign
 * with (ES256 on P-384) is refused here, not at the first sign.
 *
 * @param {import('./internal/key-use.js').AlgKeySpec} spec
 * @param {string} alg
 * @param {string} use
 * @param {{ kid?: string, curve?: string, modulusLength?: number }} options
 * @param {string} fnName
 */
function generateForAlg(spec, alg, use, options, fnName) {
  const { kty, curves } = spec;
  /** @type {Record<string, unknown>} */
  const genOptions = { kid: options.kid, alg, use };
  if (curves) {
    const curve = options.curve ?? curves[0];
    if (!curves.includes(curve)) {
      throw invalidArgument(
        `${fnName}: unsupported curve ${JSON.stringify(curve)} for ${alg} (allowed: ${curves.join(', ')})`,
      );
    }
    genOptions.curve = curve;
  }
  if (kty === 'RSA') {
    genOptions.modulusLength = options.modulusLength ?? 2048;
  }
  return generateWithKid(kty, genOptions);
}

/**
 * Refuse a key `addKey` could not serve: bad shape, no private part, an
 * encryption-only `use`, an alg this set cannot sign with, or an alg that does
 * not fit the key. Done at add time so a bad key never reaches the public set.
 *
 * @param {Record<string, unknown>} jwk
 * @param {string} alg
 */
function assertSigningKey(jwk, alg) {
  try {
    validate(jwk, { requirePrivate: true });
    createPrivateKey({ key: /** @type {import('node:crypto').JsonWebKey} */ (jwk), format: 'jwk' });
  } catch (err) {
    throw invalidArgument(`addKey: not a usable private key (${err instanceof Error ? err.message : err})`, {
      cause: err,
    });
  }
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    throw invalidArgument('addKey: a signing key set only accepts keys with use "sig"');
  }
  const spec = algKeys(alg);
  if (!spec || spec.kty !== jwk.kty) {
    throw invalidArgument(`addKey: alg ${JSON.stringify(alg)} does not fit a ${JSON.stringify(jwk.kty)} key`);
  }
  if (spec.curves && !spec.curves.includes(/** @type {string} */ (jwk.crv))) {
    throw invalidArgument(
      `addKey: alg ${JSON.stringify(alg)} requires curve ${spec.curves.join(' or ')}, key has ${jwk.crv}`,
    );
  }
}

/**
 * Create a local key set from one or more key specifications.
 *
 * @param {KeySpec[]} specs
 * @param {LocalKeySetOptions} [options]
 * @returns {Promise<LocalKeySet>}
 */
export async function createLocalKeySet(specs, options = {}) {
  if (!Array.isArray(specs) || specs.length === 0) {
    throw invalidArgument('createLocalKeySet.specs must be a non-empty array of key specifications');
  }

  const gracePeriod = parseNonNegativeDuration(options.gracePeriod ?? '24h', 'createLocalKeySet.options.gracePeriod');

  /** @type {KeyEntry[]} */
  const keys = [];

  for (const spec of specs) {
    assertObject(spec, 'createLocalKeySet.specs[]');
    assertNonEmptyString(spec.alg, 'createLocalKeySet.specs[].alg');

    const alg = spec.alg;
    const keySpec = algKeys(alg);
    if (!keySpec) {
      throw invalidArgument(`createLocalKeySet: unsupported algorithm ${JSON.stringify(alg)}`);
    }

    const use = spec.use ?? 'sig';

    const { kid, publicJwk, privateJwk } = await generateForAlg(keySpec, alg, use, spec, 'createLocalKeySet');

    keys.push({ kid, alg, privateJwk, publicJwk, createdAt: Date.now() });
  }

  function sweepRetired() {
    const now = Date.now();
    for (let i = keys.length - 1; i >= 0; i--) {
      const { retiredAt } = keys[i];
      if (retiredAt && now - retiredAt > gracePeriod) {
        keys.splice(i, 1);
      }
    }
  }

  function activeKeys() {
    return keys.filter(k => !k.retiredAt);
  }

  function buildPublicJwks() {
    sweepRetired();
    return { keys: keys.map(k => ({ ...k.publicJwk })) };
  }

  return {
    /**
     * The public JWK Set document — suitable for `JSON.stringify` and
     * serving at `/.well-known/jwks.json`. Includes retired keys
     * still within the grace period.
     *
     * @returns {{ keys: Record<string, unknown>[] }}
     */
    toJSON() {
      return buildPublicJwks();
    },

    /**
     * Get the active signing key for a given algorithm. Returns the
     * most recently added non-retired key matching `alg`.
     *
     * @param {string} [alg]
     * @returns {KeyEntry | null}
     */
    getSigningKey(alg) {
      const candidates = activeKeys().filter(k => !alg || k.alg === alg);
      return candidates.length > 0 ? candidates[candidates.length - 1] : null;
    },

    /**
     * All kid values (active + grace-period retired).
     * @returns {string[]}
     */
    get kids() {
      sweepRetired();
      return keys.map(k => k.kid);
    },

    /**
     * Count of keys (active + grace-period retired).
     * @returns {number}
     */
    get size() {
      sweepRetired();
      return keys.length;
    },

    /**
     * Rotate a key by algorithm — retire the current one and generate
     * a fresh replacement. The retired key stays in the set for
     * `gracePeriod` so in-flight tokens signed with it can still verify.
     *
     * @param {RotateOptions} rotateOptions
     * @returns {Promise<KeyEntry>}
     */
    async rotate(rotateOptions) {
      assertObject(rotateOptions, 'rotate.options');
      assertNonEmptyString(rotateOptions.alg, 'rotate.options.alg');

      const alg = rotateOptions.alg;
      const keySpec = algKeys(alg);
      if (!keySpec) {
        throw invalidArgument(`rotate: unsupported algorithm ${JSON.stringify(alg)}`);
      }

      // The replacement serves the same purpose as the key it retires.
      const use =
        keys
          .filter(k => k.alg === alg && !k.retiredAt)
          .map(k => k.privateJwk.use)
          .find(isString) ?? 'sig';

      // Two keys under one kid make every resolver refuse both.
      const assertNewKid = (/** @type {unknown} */ candidate) => {
        if (candidate !== undefined && keys.some(k => k.kid === candidate)) {
          throw invalidArgument(`rotate: a key with kid=${JSON.stringify(candidate)} already exists in the set`);
        }
      };
      assertNewKid(rotateOptions.kid);

      // Generate before retiring anything: the current key keeps signing while
      // the replacement is made, and stays active if generation fails.
      const { kid, publicJwk, privateJwk } = await generateForAlg(keySpec, alg, use, rotateOptions, 'rotate');
      // A concurrent rotate() or addKey() may have taken the kid meanwhile.
      assertNewKid(kid);
      const now = Date.now();
      for (const k of keys) {
        if (k.alg === alg && !k.retiredAt) {
          k.retiredAt = now;
        }
      }
      const entry = { kid, alg, privateJwk, publicJwk, createdAt: now };
      keys.push(entry);
      sweepRetired();

      return entry;
    },

    /**
     * Add an existing key pair to the set (e.g. imported from storage).
     * Throws if a key with the same `kid` already exists.
     *
     * @param {Record<string, unknown>} privateJwk
     */
    addKey(privateJwk) {
      assertObject(privateJwk, 'addKey.privateJwk');
      const kid = privateJwk.kid;
      const alg = privateJwk.alg;
      if (!isString(kid) || kid === '') {
        throw invalidArgument('addKey: privateJwk must have a "kid" property');
      }
      if (!isString(alg) || alg === '') {
        throw invalidArgument('addKey: privateJwk must have an "alg" property');
      }
      if (keys.some(k => k.kid === kid)) {
        throw invalidArgument(`addKey: a key with kid=${JSON.stringify(kid)} already exists in the set`);
      }
      assertSigningKey(privateJwk, alg);
      const publicJwk = toPublic(privateJwk);
      keys.push({
        kid: /** @type {string} */ (kid),
        alg: /** @type {string} */ (alg),
        privateJwk: { ...privateJwk },
        publicJwk: /** @type {Record<string, unknown>} */ (publicJwk),
        createdAt: Date.now(),
      });
    },

    /**
     * HTTP handler for `/.well-known/jwks.json`. Writes via the raw
     * Node.js `http.ServerResponse` API — works with Express directly,
     * and with Fastify by unwrapping `reply.raw`.
     *
     * @param {HandlerOptions} [handlerOptions]
     * @returns {(req: unknown, res: unknown) => void}
     */
    handler(handlerOptions = {}) {
      const cacheControl = handlerOptions.cacheControl ?? 'public, max-age=300';
      return function jwksHandler(_req, /** @type {any} */ res) {
        const json = JSON.stringify(buildPublicJwks());

        // Fastify's reply wraps the raw Node response under `.raw`; Express/raw Node pass it directly.
        const rawRes = res.raw ?? res;

        rawRes.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': cacheControl,
        });
        rawRes.end(json);
      };
    },

    /**
     * Resolver function for `jwt.verify(token, ks.resolve, { alg: [...] })`.
     * Looks up a key by `kid` header with optional `alg` cross-check.
     *
     * @param {{ kid: string, alg?: string }} header
     * @returns {Promise<import('node:crypto').KeyObject>}
     */
    async resolve(header) {
      const kid = header?.kid;
      sweepRetired();
      const entry = keys.find(k => k.kid === kid);
      if (!entry) {
        throw new JwksError(ErrorCode.KEY_NOT_FOUND, `no key with kid=${JSON.stringify(kid)} in local key set`);
      }
      // an encryption-only key must never verify a signature
      if (!isVerificationKey(entry.publicJwk)) {
        throw new JwksError(
          ErrorCode.KEY_NOT_FOUND,
          `key for kid=${JSON.stringify(kid)} is not a signature verification key ("use" / "key_ops")`,
        );
      }
      if (isString(header.alg) && entry.alg && entry.alg !== header.alg) {
        throw new JwksError(
          ErrorCode.ALG_MISMATCH,
          `kid=${JSON.stringify(kid)} found but alg mismatch: key has ${entry.alg}, token has ${header.alg}`,
        );
      }
      // Import once per key entry, not once per verification.
      let imported = importedKeys.get(entry);
      if (!imported) {
        imported = importJWK(entry.publicJwk);
        importedKeys.set(entry, imported);
        imported.catch(() => importedKeys.delete(entry));
      }
      return imported;
    },
  };
}
