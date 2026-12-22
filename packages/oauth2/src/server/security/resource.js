/**
 * Resource Indicators (RFC 8707). A `resource` parameter names the
 * protected resource a token is for, so the issued access token's `aud`
 * is restricted to that resource — a leaked token can't be replayed at a
 * different API. Each value must be an absolute URI with no fragment
 * (RFC 8707 §2) on the server's `resources` list and, when the client
 * declares one, on the client's; anything else is `invalid_target`.
 *
 * The parameter may repeat. The resources bound at the authorize step
 * (stored with the code / refresh family) are the ceiling: a token request
 * may narrow to a subset of them but never widen beyond them.
 */
import { isArray, isNonEmptyString, isNullish, isString } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../../internal/errors.js';
import { ProtocolError, ServerError } from '../errors.js';

/**
 * @param {unknown} value
 * @returns {string | undefined} why `value` is not a resource URI, if it is not
 */
function resourceFault(value) {
  let url;
  try {
    url = isString(value) ? new URL(value) : undefined;
  } catch {
    url = undefined;
  }
  if (!url) {
    return `resource ${JSON.stringify(value)} is not an absolute URI`;
  }
  // `URL.hash` is empty for a bare trailing `#`, which is still a fragment.
  return /** @type {string} */ (value).includes('#') ? 'resource URI must not contain a fragment' : undefined;
}

/**
 * Validate a configured `resources` allowlist (server option or client
 * record). A malformed list is a setup error.
 *
 * @param {unknown} list
 * @param {string} name
 */
export function assertResourceList(list, name) {
  if (!isArray(list) || list.some(value => resourceFault(value) !== undefined)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `${name} must be an array of absolute URIs without a fragment`);
  }
}

/**
 * The distinct `resource` values of a request. Each is kept as presented
 * (RFC 8707 §2 compares it literally as the resource server's identifier);
 * re-serializing would append a trailing slash and break the match.
 *
 * @param {unknown} raw  a string, or an array when the parameter repeats
 * @returns {string[]}   empty when the request names none
 */
function readResources(raw) {
  if (isNullish(raw) || raw === '') {
    return [];
  }
  const values = [...new Set(isArray(raw) ? raw : [raw])];
  for (const value of values) {
    const fault = resourceFault(value);
    if (fault !== undefined) {
      throw new ServerError(ProtocolError.INVALID_TARGET, fault);
    }
  }
  return /** @type {string[]} */ (values);
}

/**
 * Every value must be on the server list and, when the client declares one,
 * on the client list. With no server list every resource is refused, so a
 * client cannot choose the audience of the tokens it receives.
 *
 * @param {string[]} resources
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 */
function assertAllowed(resources, config, client) {
  for (const resource of resources) {
    const listed = isArray(config.resources) && config.resources.includes(resource);
    if (!listed || (isArray(client.resources) && !client.resources.includes(resource))) {
      throw new ServerError(ProtocolError.INVALID_TARGET, `resource ${JSON.stringify(resource)} is not permitted`);
    }
  }
}

/**
 * The validated, allowlisted `resource` values of a request.
 *
 * @param {unknown} raw
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @returns {string[]}
 */
export function requestedResources(raw, config, client) {
  const resources = readResources(raw);
  assertAllowed(resources, config, client);
  return resources;
}

/**
 * The stored / `aud` form of a resource list: one value stays a string.
 *
 * @param {string[]} resources
 * @returns {string | string[] | undefined}
 */
export function packResources(resources) {
  return resources.length > 1 ? resources : resources[0];
}

/**
 * Resolve the token `aud` for a grant made earlier: the requested subset of
 * the bound resources, or all of them. A grant that bound none accepts none.
 * The result is checked against the current allowlists, so a resource removed
 * from them is no longer issued.
 *
 * @param {unknown} raw                              `resource` on the token request
 * @param {string | string[] | undefined} bound      resources captured with the code / family
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @returns {string | string[] | undefined}          the audience, or undefined when none applies
 */
export function resolveTokenAudience(raw, bound, config, client) {
  const granted = [bound].flat().filter(isNonEmptyString);
  const requested = readResources(raw);
  if (requested.some(resource => !granted.includes(resource))) {
    throw new ServerError(ProtocolError.INVALID_TARGET, 'requested resource was not authorized for this grant');
  }
  const effective = requested.length > 0 ? requested : granted;
  assertAllowed(effective, config, client);
  return packResources(effective);
}
