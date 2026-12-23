/**
 * Compact JWS carrying an `x5c` header — the shape shared by the FIDO MDS3
 * blob and the android-safetynet response. Kept internal: `@exortek/jws`
 * is not a sanctioned dependency of this package.
 */

import { createVerify } from 'node:crypto';
import * as base64url from './base64url.js';
import { PasskeyError } from '../errors.js';
import { parseExactDer } from '../x509/chain.js';
import { isArray, isObject, isString } from '@exortek/shared/predicates';

// Real chains are two or three certificates of one to two kilobytes each.
const MAX_X5C_ENTRIES = 5;
const MAX_X5C_ENTRY_CHARS = 8192;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/**
 * Split a compact JWS and decode its header and certificates. Does NOT
 * verify the signature or the chain — call {@link verifyJwsSignature} and
 * `verifyChain` for that — and does not decode the payload: call
 * `decodePayload()` once the signature (and, where it decides acceptance,
 * the chain) has been checked, so an invalid blob never costs a payload
 * parse.
 *
 * @param {string} compact
 * @param {object} options
 * @param {string} options.code    `ErrorCode` thrown on any parse failure
 * @param {string} options.label   error message prefix
 * @param {string[]} options.algs  accepted `header.alg` values
 * @returns {{
 *   header: Record<string, any>,
 *   decodePayload: () => Record<string, any>,
 *   signature: Uint8Array,
 *   signingInput: Uint8Array,
 *   chain: import('node:crypto').X509Certificate[],
 * }}
 */
export function parseCompactJwsWithX5c(compact, { code, label, algs }) {
  const fail = (/** @type {string} */ message) => new PasskeyError(code, `${label}: ${message}`);

  const decodeBytes = (/** @type {string} */ str, /** @type {string} */ segment) => {
    try {
      return new Uint8Array(base64url.decode(str));
    } catch (err) {
      throw fail(`JWS ${segment} is not valid base64url (${/** @type {Error} */ (err).message})`);
    }
  };
  const decodeJsonSegment = (/** @type {string} */ str, /** @type {string} */ segment) => {
    const bytes = decodeBytes(str, segment);
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch (err) {
      throw fail(`JWS ${segment} is not valid UTF-8 (${/** @type {Error} */ (err).message})`);
    }
    try {
      return JSON.parse(text);
    } catch (err) {
      throw fail(`JWS ${segment} is not valid JSON (${/** @type {Error} */ (err).message})`);
    }
  };

  const firstDot = compact.indexOf('.');
  const lastDot = compact.lastIndexOf('.');
  if (firstDot === -1 || firstDot === lastDot || compact.indexOf('.', firstDot + 1) !== lastDot) {
    throw fail('compact JWS must have three segments');
  }
  const headerB64 = compact.slice(0, firstDot);
  const payloadB64 = compact.slice(firstDot + 1, lastDot);
  const header = decodeJsonSegment(headerB64, 'header');
  if (!isObject(header)) {
    throw fail('JWS header must be an object');
  }
  const signature = decodeBytes(compact.slice(lastDot + 1), 'signature');

  // Check the type before the value reaches a message: an object whose
  // toString is not callable would make the template literal throw.
  if (!isString(header.alg) || !algs.includes(header.alg)) {
    const expected = algs.length === 1 ? `"${algs[0]}"` : algs.join(' or ');
    const got = isString(header.alg) ? `"${header.alg}"` : `a ${header.alg === null ? 'null' : typeof header.alg}`;
    throw fail(`header.alg must be ${expected} (got ${got})`);
  }
  if (!isArray(header.x5c) || header.x5c.length === 0) {
    throw fail('header.x5c must be a non-empty array');
  }
  if (header.x5c.length > MAX_X5C_ENTRIES) {
    throw fail(`header.x5c has ${header.x5c.length} entries, over the limit of ${MAX_X5C_ENTRIES}`);
  }
  // header.x5c is an array of base64-encoded DER certs (RFC 7515 §4.1.6).
  // The header is attacker JSON: an element that is not a string reaches
  // Buffer.from as an array-like (`{ "length": 1e9 }` allocates a gigabyte),
  // so check the type and size of every element before decoding any.
  header.x5c.forEach((b64, i) => {
    if (!isString(b64) || b64.length > MAX_X5C_ENTRY_CHARS || !BASE64.test(b64)) {
      throw fail(`header.x5c[${i}] must be a base64 string of at most ${MAX_X5C_ENTRY_CHARS} characters`);
    }
  });
  const chain = header.x5c.map((b64, i) => {
    let cert;
    try {
      cert = parseExactDer(new Uint8Array(Buffer.from(b64, 'base64')));
    } catch (err) {
      throw fail(`header.x5c[${i}] not a valid certificate (${/** @type {Error} */ (err).message})`);
    }
    if (cert === undefined) {
      throw fail(`header.x5c[${i}] is not exactly one DER certificate`);
    }
    return cert;
  });

  // The signature covers the ASCII bytes of `<header>.<payload>`, which are
  // the input up to the last dot: no re-encoding of the segments.
  const signingInput = new Uint8Array(Buffer.from(compact.slice(0, lastDot), 'latin1'));

  const decodePayload = () => {
    const payload = decodeJsonSegment(payloadB64, 'payload');
    if (!isObject(payload)) {
      throw fail('JWS payload must be an object');
    }
    return payload;
  };

  return { header, decodePayload, signature, signingInput, chain };
}

/**
 * @param {'RS256' | 'ES256'} alg
 * @param {import('node:crypto').KeyObject} publicKey  leaf certificate key
 * @param {Uint8Array} signingInput
 * @param {Uint8Array} signature
 * @returns {boolean}  false too when the key type does not fit `alg`
 */
export function verifyJwsSignature(alg, publicKey, signingInput, signature) {
  // The header picks `alg`, the certificate picks the key. Node verifies with
  // whatever the key is, so without this an ECDSA signature passes as "RS256".
  const keyFits =
    alg === 'RS256'
      ? publicKey.asymmetricKeyType === 'rsa'
      : publicKey.asymmetricKeyType === 'ec' && publicKey.asymmetricKeyDetails?.namedCurve === 'prime256v1';
  if (!keyFits) {
    return false;
  }
  // JWS ES256 is raw R||S, 32 bytes each (RFC 7518 §3.4). Node throws on any
  // other length instead of returning false.
  if (alg === 'ES256' && signature.length !== 64) {
    return false;
  }
  const v = createVerify(alg === 'RS256' ? 'RSA-SHA256' : 'SHA256');
  v.update(signingInput);
  return v.verify(alg === 'ES256' ? { key: publicKey, dsaEncoding: 'ieee-p1363' } : publicKey, signature);
}
