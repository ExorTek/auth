/**
 * The signing core `@exortek/jws` and `@exortek/jwt` have in common: the
 * algorithm table, the `alg` allowlist and header checks, `crit`, key
 * resolution and compact-serialisation parsing.
 *
 * Each `make…` factory takes the consuming package's error class and
 * `ErrorCode`, so the package keeps throwing its own typed errors. They are
 * separate factories on purpose: a bundler drops the ones a subpath never
 * calls, which one object holding every helper would prevent.
 */

import { hmac, rsaPkcs1, rsaPss, ecdsa, eddsa, createRegistry } from './algorithms.js';
import { assertSignSide, assertVerifySide } from './crit.js';
import { createKeyResolver } from './key-resolver.js';
import { isArray, isObject, isString } from './predicates.js';

/** @typedef {import('./algorithms.js').AlgDescriptor} AlgDescriptor */

/**
 * @typedef {new (code: any, message: string) => Error} ErrorClass
 */

/**
 * The JOSE signature algorithms (RFC 7518 §3, RFC 8037 §3, RFC 8812 §3).
 *
 *   - HMAC (RFC 7518 §3.2) — HS256 / HS384 / HS512
 *   - RSA PKCS#1 v1.5 (§3.3) — RS256 / RS384 / RS512
 *   - RSA-PSS (§3.5) — PS256 / PS384 / PS512
 *   - ECDSA (§3.4) — ES256 / ES384 / ES512
 *   - ECDSA secp256k1 (RFC 8812) — ES256K
 *   - EdDSA (RFC 8037) — Ed25519 / Ed448
 *
 * `alg: 'none'` is deliberately **not** in the table.
 */
export const registry = /* #__PURE__ */ createRegistry({
  HS256: hmac('HS256', 'sha256'),
  HS384: hmac('HS384', 'sha384'),
  HS512: hmac('HS512', 'sha512'),

  RS256: rsaPkcs1('RS256', 'sha256'),
  RS384: rsaPkcs1('RS384', 'sha384'),
  RS512: rsaPkcs1('RS512', 'sha512'),

  PS256: rsaPss('PS256', 'sha256'),
  PS384: rsaPss('PS384', 'sha384'),
  PS512: rsaPss('PS512', 'sha512'),

  ES256: ecdsa('ES256', 'sha256', 'P-256'),
  ES384: ecdsa('ES384', 'sha384', 'P-384'),
  ES512: ecdsa('ES512', 'sha512', 'P-521'),
  ES256K: ecdsa('ES256K', 'sha256', 'secp256k1'),

  EdDSA: eddsa(),
});

/**
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 * @returns {(alg: string) => AlgDescriptor}
 */
export function makeLookupAlg(ErrorClass, ErrorCode) {
  return function lookup(alg) {
    try {
      return registry.lookup(alg);
    } catch (err) {
      throw new ErrorClass(ErrorCode.UNSUPPORTED_ALGORITHM, err instanceof Error ? err.message : String(err));
    }
  };
}

/**
 * Header parameters RFC 7515 §4.1 defines. A recipient understands them by
 * definition, so §4.1.11 forbids listing them in `crit`.
 */
const JWS_REGISTERED_HEADERS = new Set([
  'alg',
  'jku',
  'jwk',
  'kid',
  'x5u',
  'x5c',
  'x5t',
  'x5t#S256',
  'typ',
  'cty',
  'crit',
]);

/**
 * @param {unknown} crit
 * @returns {string | undefined}  The first spec-defined name `crit` lists.
 */
function specDefinedCritName(crit) {
  if (!isArray(crit)) {
    return undefined;
  }
  for (const name of /** @type {unknown[]} */ (crit)) {
    if (isString(name) && name !== 'crit' && JWS_REGISTERED_HEADERS.has(name)) {
      return name;
    }
  }
  return undefined;
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 */
export function makeCritSignAssert(ErrorClass, ErrorCode) {
  /**
   * @param {unknown} crit
   * @param {Record<string, unknown>} protectedHeader
   */
  return function assertCritSign(crit, protectedHeader) {
    const specName = specDefinedCritName(crit);
    if (specName !== undefined) {
      throw new ErrorClass(
        ErrorCode.INVALID_HEADER,
        `crit must not list the spec-defined parameter ${JSON.stringify(specName)} (RFC 7515 §4.1.11)`,
      );
    }
    try {
      assertSignSide(crit, protectedHeader);
    } catch (err) {
      throw new ErrorClass(ErrorCode.INVALID_HEADER, err instanceof Error ? err.message : String(err));
    }
  };
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 * @param {ReadonlySet<string>} known  Names the package understands out of the box.
 */
export function makeCritVerifyAssert(ErrorClass, ErrorCode, known) {
  /**
   * @param {unknown} crit
   * @param {Record<string, unknown>} protectedHeader
   * @param {Iterable<string>} [extraKnown]
   */
  return function assertCritVerify(crit, protectedHeader, extraKnown) {
    const specName = specDefinedCritName(crit);
    if (specName !== undefined) {
      throw new ErrorClass(
        ErrorCode.INVALID_HEADER,
        `crit must not list the spec-defined parameter ${JSON.stringify(specName)} (RFC 7515 §4.1.11)`,
      );
    }
    try {
      assertVerifySide(crit, protectedHeader, known, extraKnown);
    } catch (err) {
      const unknownCrit = isObject(err) && 'critName' in err;
      throw new ErrorClass(
        unknownCrit ? ErrorCode.CRIT_UNSUPPORTED : ErrorCode.INVALID_HEADER,
        err instanceof Error ? err.message : String(err),
      );
    }
  };
}

/**
 * @template K
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 * @param {(keyInput: K, alg: string, use: 'verify') => import('node:crypto').KeyObject | Promise<import('node:crypto').KeyObject>} normalizeKey
 * @returns {(keyish: K | K[] | ((header: Record<string, unknown>) => K | Promise<K>), header: Record<string, unknown>, alg: string) => Promise<import('node:crypto').KeyObject>}
 */
export function makeResolveKey(ErrorClass, ErrorCode, normalizeKey) {
  const resolve = createKeyResolver(/** @type {any} */ (normalizeKey));
  return async function resolveKey(keyish, header, alg) {
    try {
      return await resolve(/** @type {any} */ (keyish), header, alg);
    } catch (err) {
      if (isObject(err) && 'keyNotFound' in err) {
        throw new ErrorClass(ErrorCode.KEY_NOT_FOUND, /** @type {Error} */ (/** @type {unknown} */ (err)).message);
      }
      throw err;
    }
  };
}

/**
 * The mandatory `options.alg` allowlist of a verify call.
 *
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 */
export function makeRequireAllowlist(ErrorClass, ErrorCode) {
  /**
   * @param {{ alg?: unknown } | undefined} options
   * @param {string} fnName  Calling function, for the message prefix
   * @param {string} [hint]  Optional example appended to the "required" message
   * @returns {string[]}
   */
  return function requireAllowlist(options, fnName, hint = '') {
    if (options == null || typeof options !== 'object') {
      throw new ErrorClass(
        ErrorCode.MISSING_ALG_ALLOWLIST,
        `${fnName}: options.alg is required — pass an explicit allowlist array${hint}`,
      );
    }
    const allow = options.alg;
    if (!isArray(allow) || allow.length === 0 || allow.some(a => !isString(a))) {
      throw new ErrorClass(
        ErrorCode.MISSING_ALG_ALLOWLIST,
        `${fnName}: options.alg must be a non-empty array of algorithm identifier strings`,
      );
    }
    return /** @type {string[]} */ (allow);
  };
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 */
export function makeAssertHeaderShape(ErrorClass, ErrorCode) {
  /**
   * @param {unknown} header
   * @param {string} fnName
   */
  return function assertHeaderShape(header, fnName) {
    if (!isObject(header)) {
      throw new ErrorClass(ErrorCode.INVALID_HEADER, `${fnName}: protected header must be a JSON object`);
    }
    const { alg, kid } = /** @type {Record<string, unknown>} */ (header);
    if (typeof alg !== 'string') {
      throw new ErrorClass(ErrorCode.INVALID_HEADER, `${fnName}: protected header must carry an \`alg\` string`);
    }
    // RFC 7515 §4.1.4: `kid` is a string. It reaches the caller's resolver
    // before the signature is checked, so an object here would be an
    // attacker-chosen lookup value (a `{ $ne: null }` query operator).
    if (kid !== undefined && typeof kid !== 'string') {
      throw new ErrorClass(ErrorCode.INVALID_HEADER, `${fnName}: protected header \`kid\` must be a string`);
    }
  };
}

/**
 * Refuse `alg: 'none'` and anything outside the caller's allowlist.
 *
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 */
export function makeAssertAlgAllowed(ErrorClass, ErrorCode) {
  /**
   * @param {string} alg
   * @param {string[]} allowlist
   */
  return function assertAlgAllowed(alg, allowlist) {
    if (alg === 'none') {
      throw new ErrorClass(
        ErrorCode.ALGORITHM_NONE_FORBIDDEN,
        'verify: token uses alg "none" — refused unconditionally (RFC 8725 §3.1)',
      );
    }
    if (!allowlist.includes(alg)) {
      throw new ErrorClass(
        ErrorCode.ALGORITHM_MISMATCH,
        `verify: token alg ${JSON.stringify(alg)} is not in the caller's allowlist [${allowlist.map(a => JSON.stringify(a)).join(', ')}]`,
      );
    }
  };
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 * @param {string} label  Token kind, for the message prefix
 */
export function makeSplitCompact(ErrorClass, ErrorCode, label) {
  /**
   * @param {string} token
   * @returns {{ encHeader: string, encPayload: string, encSig: string }}
   */
  return function splitCompact(token) {
    if (typeof token !== 'string') {
      throw new ErrorClass(ErrorCode.INVALID_TOKEN, `${label}: expected a string token`);
    }
    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new ErrorClass(ErrorCode.INVALID_TOKEN, `${label}: expected 3 "."-separated segments, got ${parts.length}`);
    }
    const [encHeader, encPayload, encSig] = parts;
    return { encHeader, encPayload, encSig };
  };
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {Record<string, string>} ErrorCode
 * @param {(text: string, part: 'header') => unknown} decodeJson
 */
export function makeDecodeProtectedHeader(ErrorClass, ErrorCode, decodeJson) {
  /**
   * @param {string} token
   * @returns {Record<string, unknown>}
   */
  return function decodeProtectedHeader(token) {
    if (typeof token !== 'string') {
      throw new ErrorClass(ErrorCode.INVALID_TOKEN, 'decodeProtectedHeader: expected a string token');
    }
    const dot = token.indexOf('.');
    if (dot === -1) {
      throw new ErrorClass(
        ErrorCode.INVALID_TOKEN,
        'decodeProtectedHeader: token is not a compact JWS (no "." separator)',
      );
    }
    return /** @type {Record<string, unknown>} */ (decodeJson(token.slice(0, dot), 'header'));
  };
}
