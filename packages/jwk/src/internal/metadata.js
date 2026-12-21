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
