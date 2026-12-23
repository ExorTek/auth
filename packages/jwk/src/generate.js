/**
 * Generate a fresh JWK — RFC 7517 / RFC 7518 §6 / RFC 8037.
 *
 * Emits **both** the public and private JWK for asymmetric kty, as
 * `{ publicJwk, privateJwk }`. For `oct` a single symmetric JWK is produced
 * and returned as `{ secretJwk, privateJwk }` (one object, two names; there
 * is no `publicJwk`).
 *
 * `kid`, `use`, `alg`, and `key_ops` are checked (including `use` ×
 * `key_ops` consistency) and then copied onto the JWK.
 */

import { generateKeyPair as _generateKeyPair, randomBytes as _randomBytes } from 'node:crypto';
import { promisify } from 'node:util';

import { JwkError, ErrorCode } from './internal/errors.js';
import { lookupOwn } from '@exortek/shared/lookup-own';
import { EC_CURVES, OKP_CURVES } from './internal/curves.js';
import { encode as b64uEncode } from './internal/base64url.js';
import { applyMetadata, parseMetadata, publicKeyOps } from './internal/metadata.js';

const generateKeyPair = promisify(_generateKeyPair);
const randomBytes = promisify(_randomBytes);

/**
 * @typedef {'EC' | 'RSA' | 'OKP' | 'oct'} Kty
 * @typedef {'P-256' | 'P-384' | 'P-521' | 'secp256k1'} EcCurve
 * @typedef {'Ed25519' | 'Ed448' | 'X25519' | 'X448'} OkpCurve
 */

/**
 * @typedef {Object} GenerateOptionsCommon
 * @property {string} [kid]
 * @property {'sig' | 'enc'} [use]
 * @property {string} [alg]
 * @property {string[]} [key_ops]
 */

/**
 * @typedef {GenerateOptionsCommon & { curve?: EcCurve }} GenerateOptionsEC
 * @typedef {GenerateOptionsCommon & { modulusLength?: number, publicExponent?: number }} GenerateOptionsRSA
 * @typedef {GenerateOptionsCommon & { curve?: OkpCurve }} GenerateOptionsOKP
 * @typedef {GenerateOptionsCommon & { bits?: number }} GenerateOptionsOct
 */

/**
 * @typedef {Object} GeneratedKeyPair
 * @property {object} publicJwk    public projection
 * @property {object} privateJwk   private JWK (contains `d`)
 */

/**
 * @typedef {Object} GeneratedSecretKey
 * @property {object} secretJwk    the symmetric JWK (`k`); same object as `privateJwk`
 * @property {object} privateJwk   alias of `secretJwk`
 */

/**
 * Generate a JWK for the requested `kty`.
 *
 * Asymmetric kinds return `{ publicJwk, privateJwk }`. `oct` returns
 * `{ secretJwk, privateJwk }` (the two alias one object): a symmetric key has no
 * public half, so no `publicJwk` is ever produced for it.
 *
 * @overload
 * @param {'EC'} kty
 * @param {GenerateOptionsEC} [options]
 * @returns {Promise<GeneratedKeyPair>}
 */
/**
 * @overload
 * @param {'RSA'} kty
 * @param {GenerateOptionsRSA} [options]
 * @returns {Promise<GeneratedKeyPair>}
 */
/**
 * @overload
 * @param {'OKP'} kty
 * @param {GenerateOptionsOKP} [options]
 * @returns {Promise<GeneratedKeyPair>}
 */
/**
 * @overload
 * @param {'oct'} kty
 * @param {GenerateOptionsOct} [options]
 * @returns {Promise<GeneratedSecretKey>}
 */
/**
 * @param {Kty} kty
 * @param {GenerateOptionsEC | GenerateOptionsRSA | GenerateOptionsOKP | GenerateOptionsOct} [options]
 * @returns {Promise<GeneratedKeyPair | GeneratedSecretKey>}
 */
export async function generate(kty, options) {
  const opts = options || {};
  // Validate before spending time on key generation.
  parseMetadata(opts, 'generate.options');
  switch (kty) {
    case 'EC':
      return _generateEC(/** @type {GenerateOptionsEC} */ (opts));
    case 'RSA':
      return _generateRSA(/** @type {GenerateOptionsRSA} */ (opts));
    case 'OKP':
      return _generateOKP(/** @type {GenerateOptionsOKP} */ (opts));
    case 'oct':
      return _generateOct(/** @type {GenerateOptionsOct} */ (opts));
    default:
      throw new JwkError(
        ErrorCode.UNSUPPORTED_KTY,
        `generate: unsupported kty ${JSON.stringify(kty)} — expected one of "EC", "RSA", "OKP", "oct".`,
      );
  }
}

/** @param {GenerateOptionsEC} opts */
async function _generateEC(opts) {
  const curve = opts.curve || 'P-256';
  const namedCurve = lookupOwn(EC_CURVES, curve);
  if (!namedCurve) {
    throw new JwkError(
      ErrorCode.UNSUPPORTED_CURVE,
      `generate(EC): unsupported curve ${JSON.stringify(curve)} — expected one of ${Object.keys(EC_CURVES).join(', ')}`,
    );
  }
  const { publicKey, privateKey } = await generateKeyPair('ec', { namedCurve });
  return _keyPairToJwk(publicKey, privateKey, opts);
}

/** @param {GenerateOptionsRSA} opts */
async function _generateRSA(opts) {
  const modulusLength = opts.modulusLength ?? 2048;
  if (typeof modulusLength !== 'number' || modulusLength < 2048 || modulusLength % 8 !== 0) {
    throw new JwkError(
      ErrorCode.INVALID_ARGUMENT,
      `generate(RSA): modulusLength must be a multiple of 8 and >= 2048, got ${modulusLength}`,
    );
  }
  const publicExponent = opts.publicExponent ?? 0x10001;
  // An odd value of at least 3 that fits 32 bits: what node:crypto accepts
  // and what jwk.validate accepts back.
  if (
    !Number.isSafeInteger(publicExponent) ||
    publicExponent < 3 ||
    publicExponent > 0xffffffff ||
    publicExponent % 2 === 0
  ) {
    throw new JwkError(
      ErrorCode.INVALID_ARGUMENT,
      `generate(RSA): publicExponent must be an odd integer from 3 to 2^32 - 1, got ${String(publicExponent)}`,
    );
  }
  const { publicKey, privateKey } = await generateKeyPair('rsa', {
    modulusLength,
    publicExponent,
  });
  return _keyPairToJwk(publicKey, privateKey, opts);
}

/** @param {GenerateOptionsOKP} opts */
async function _generateOKP(opts) {
  const curve = opts.curve || 'Ed25519';
  const nodeType = lookupOwn(OKP_CURVES, curve);
  if (!nodeType) {
    throw new JwkError(
      ErrorCode.UNSUPPORTED_CURVE,
      `generate(OKP): unsupported curve ${JSON.stringify(curve)} — expected one of ${Object.keys(OKP_CURVES).join(', ')}`,
    );
  }
  const { publicKey, privateKey } = await generateKeyPair(/** @type {'ed25519'} */ (nodeType));
  return _keyPairToJwk(publicKey, privateKey, opts);
}

/** @param {GenerateOptionsOct} opts */
async function _generateOct(opts) {
  const bits = opts.bits ?? 256;
  if (typeof bits !== 'number' || bits < 128 || bits % 8 !== 0) {
    throw new JwkError(
      ErrorCode.INVALID_ARGUMENT,
      `generate(oct): bits must be a multiple of 8 and >= 128, got ${bits}`,
    );
  }
  const bytes = await randomBytes(bits / 8);
  /** @type {Record<string, unknown>} */
  const jwk = { kty: 'oct', k: b64uEncode(bytes) };
  _decorate(jwk, opts);
  return { secretJwk: jwk, privateJwk: jwk };
}

/**
 * @param {import('node:crypto').KeyObject} publicKey
 * @param {import('node:crypto').KeyObject} privateKey
 * @param {GenerateOptionsCommon} opts
 * @returns {GeneratedKeyPair}
 */
function _keyPairToJwk(publicKey, privateKey, opts) {
  const publicJwk = /** @type {Record<string, unknown>} */ (publicKey.export({ format: 'jwk' }));
  const privateJwk = /** @type {Record<string, unknown>} */ (privateKey.export({ format: 'jwk' }));
  _decorate(publicJwk, opts);
  publicKeyOps(publicJwk);
  _decorate(privateJwk, opts);
  return { publicJwk, privateJwk };
}

/**
 * @param {Record<string, unknown>} jwk
 * @param {GenerateOptionsCommon} opts
 */
function _decorate(jwk, opts) {
  applyMetadata(jwk, opts);
}
