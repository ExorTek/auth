/**
 * `require_signed_request_object` (RFC 9101 §10.5): whether an authorization
 * request must arrive as a signed request object, directly or through PAR.
 */

/**
 * Set by the PAR handler on a stored request that arrived as a verified
 * request object. A caller-supplied value of the same name is always dropped.
 */
export const SIGNED_REQUEST_PARAM = 'signed_request_object';

/**
 * Either side can require it; a client cannot relax a server-wide `true`.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @returns {boolean}
 */
export function requiresSignedRequestObject(config, client) {
  return config.requireSignedRequestObject === true || client.requireSignedRequestObject === true;
}
