/**
 * v4.local — high-level symmetric (encrypted) tokens. The recommended
 * choice for tokens your own services both mint and read: the payload is
 * confidential, not just authenticated.
 *
 *   const key = generateKey();
 *   const token = encrypt({ userId: 1 }, key, { expiresIn: '1h' });
 *   const data  = decrypt(token, key);
 */

import { encryptRaw, decryptRaw } from './internal/v4local.js';
import { serializePayload, serializeFooter, finalize, toBuffer } from './internal/message.js';
import { assertNonEmptyString } from './internal/guards.js';
import { assertTokenSize } from './internal/size.js';
import { resolveKey } from './key.js';

/**
 * @typedef {Object} EncryptOptions
 * @property {string | number} [expiresIn]     duration → `exp`
 * @property {string | number} [notBefore]     duration → `nbf`
 * @property {boolean} [iat=true]              stamp `iat`
 * @property {string} [issuer]                 sets `iss`
 * @property {string} [subject]                sets `sub`
 * @property {string} [audience]               sets `aud`
 * @property {string} [jti]                    sets `jti`
 * @property {Record<string, unknown> | string} [footer]   authenticated, not encrypted
 * @property {string | Uint8Array} [assertion]  implicit assertion (bound, not stored)
 *
 * @typedef {Object} DecryptOptions
 * @property {string | number} [clockTolerance=0]
 * @property {boolean} [ignoreExp=false]
 * @property {boolean} [ignoreNbf=false]
 * @property {boolean} [requireExp=true]       reject a claims object without `exp`; `false` accepts one. The default
 *                                             applies only to claims objects: a string, byte or array payload passes
 *                                             without `exp` unless `requireExp: true` is set explicitly
 * @property {string | number} [maxAge]        require `iat` no older than this (a present `iat` is never in the future)
 * @property {string} [issuer]                 required `iss`
 * @property {string} [subject]                required `sub`
 * @property {string} [audience]               required `aud`
 * @property {string | Uint8Array} [assertion]
 * @property {number} [maxTokenSize=8192]      reject larger tokens with `TOKEN_TOO_LARGE`
 * @property {boolean} [complete=false]        return `{ payload, footer, version, purpose }`; `footer` is the raw string (`''` when absent), unlike `decode`
 * @property {boolean} [raw=false]             return the payload (and with `complete`, the footer) as the exact `Buffer`, not decoded text; claims are still validated
 */

/**
 * Encrypt a payload into a `v4.local` token.
 *
 * @param {Record<string, unknown> | string | Uint8Array} payload
 * @param {import('./key.js').PasetoKey} key   a v4 `local` key
 * @param {EncryptOptions} [options]
 * @returns {string}
 */
export function encrypt(payload, key, options = {}) {
  const k = /** @type {Buffer} */ (resolveKey(key, 'local', 'encrypt'));
  return encryptRaw({
    message: serializePayload(payload, options),
    key: k,
    footer: serializeFooter(options.footer),
    implicit: toBuffer(options.assertion, 'assertion'),
  });
}

/**
 * Decrypt and validate a `v4.local` token.
 *
 * @param {string} token
 * @param {import('./key.js').PasetoKey} key   a v4 `local` key
 * @param {DecryptOptions} [options]
 * @returns {Record<string, unknown> | string | Buffer | { payload: unknown, footer: string | Buffer, version: string, purpose: string }}
 */
export function decrypt(token, key, options = {}) {
  const k = /** @type {Buffer} */ (resolveKey(key, 'local', 'decrypt'));
  assertNonEmptyString(token, 'decrypt.token');
  assertTokenSize(token, options.maxTokenSize, 'decrypt');
  const { message, footer } = decryptRaw({
    token,
    key: k,
    implicit: toBuffer(options.assertion, 'assertion'),
  });
  return finalize(message, footer, options, 'local');
}
