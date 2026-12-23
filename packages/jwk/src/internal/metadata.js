/**
 * The optional JWK metadata members (`kid`, `use`, `alg`, `key_ops`) shared by
 * `generate` and `exportJWK`: one schema, one validation, one way to apply them.
 */

import { array, object, oneOf, optional, string } from '@exortek/shared/validate';

import { parse } from './guards.js';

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
  return /** @type {any} */ (parse(MetadataSchema, { kid, use, alg, key_ops }, path));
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
