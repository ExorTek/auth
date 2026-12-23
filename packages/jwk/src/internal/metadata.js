/**
 * The optional JWK metadata members (`kid`, `use`, `alg`, `key_ops`) shared by
 * `generate` and `exportJWK`: one schema, one validation, one way to apply them.
 */

import { array, object, oneOf, optional, string } from '@exortek/shared/validate';

import { JwkError, ErrorCode } from './errors.js';
import { parse } from './guards.js';

/** The `key_ops` values each `use` allows (RFC 7517 §4.3). */
export const KEY_OPS_FOR_USE = Object.freeze({
  sig: new Set(['sign', 'verify']),
  enc: new Set(['encrypt', 'decrypt', 'wrapKey', 'unwrapKey', 'deriveKey', 'deriveBits']),
});

/**
 * Throw `KEY_OPS_CONFLICT` when `use` and `key_ops` are both set and a
 * `key_ops` entry is not one that `use` allows (RFC 7517 §4.3).
 *
 * @param {unknown} use
 * @param {unknown} keyOps
 * @param {string} path  name used in the error message, e.g. `validate`
 */
export function assertUseMatchesKeyOps(use, keyOps, path) {
  if ((use !== 'sig' && use !== 'enc') || !Array.isArray(keyOps)) {
    return;
  }
  const allowed = KEY_OPS_FOR_USE[use];
  for (const op of keyOps) {
    if (!allowed.has(op)) {
      throw new JwkError(
        ErrorCode.KEY_OPS_CONFLICT,
        `${path}: \`use\` = ${JSON.stringify(use)} conflicts with \`key_ops\` entry ${JSON.stringify(op)} — RFC 7517 §4.3 requires consistency (allowed for "${use}": ${[...allowed].join(', ')})`,
      );
    }
  }
}

const MetadataSchema = object({
  kid: optional(string()),
  use: optional(oneOf(['sig', 'enc'])),
  alg: optional(string()),
  key_ops: optional(array(string())),
});

/**
 * Validate the metadata members of `options`; other members are ignored.
 *
 * @param {Record<string, unknown>} options
 * @param {string} path  name used in the error message, e.g. `generate.options`
 * @returns {{ kid?: string, use?: 'sig' | 'enc', alg?: string, key_ops?: string[] }}
 */
export function parseMetadata(options, path) {
  const { kid, use, alg, key_ops } = options;
  const meta = /** @type {any} */ (parse(MetadataSchema, { kid, use, alg, key_ops }, path));
  // A JWK whose use and key_ops disagree is refused by validate / importJWK,
  // so refuse it here instead of emitting it.
  assertUseMatchesKeyOps(meta.use, meta.key_ops, path);
  return meta;
}

/**
 * Copy validated metadata onto a JWK.
 *
 * @param {Record<string, unknown>} jwk
 * @param {{ kid?: string, use?: string, alg?: string, key_ops?: string[] }} meta
 */
export function applyMetadata(jwk, meta) {
  if (meta.kid !== undefined) {
    jwk.kid = meta.kid;
  }
  if (meta.use !== undefined) {
    jwk.use = meta.use;
  }
  if (meta.alg !== undefined) {
    jwk.alg = meta.alg;
  }
  if (meta.key_ops !== undefined) {
    jwk.key_ops = [...meta.key_ops];
  }
}

/** What a public key may do for each private-key operation (RFC 7517 §4.3). */
const PUBLIC_OP = Object.freeze({
  sign: 'verify',
  verify: 'verify',
  decrypt: 'encrypt',
  encrypt: 'encrypt',
  unwrapKey: 'wrapKey',
  wrapKey: 'wrapKey',
});

/**
 * Rewrite `key_ops` on a public JWK so it names what the public key can
 * do: `sign` becomes `verify`, `decrypt` `encrypt`, `unwrapKey` `wrapKey`.
 * `deriveKey` / `deriveBits` need the private key and are dropped; the
 * member is removed when nothing is left. A public JWK that kept `["sign"]`
 * was refused as a verification key by every consumer that honours it.
 *
 * @param {Record<string, unknown>} jwk  A public JWK, changed in place.
 */
export function publicKeyOps(jwk) {
  if (!Array.isArray(jwk.key_ops)) {
    return;
  }
  const ops = [
    ...new Set(
      /** @type {unknown[]} */ (jwk.key_ops)
        .map(op =>
          typeof op === 'string' && Object.hasOwn(PUBLIC_OP, op)
            ? PUBLIC_OP[/** @type {keyof typeof PUBLIC_OP} */ (op)]
            : undefined,
        )
        .filter(op => op !== undefined),
    ),
  ];
  if (ops.length === 0) {
    delete jwk.key_ops;
  } else {
    jwk.key_ops = ops;
  }
}
