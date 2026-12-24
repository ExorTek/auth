/**
 * Framework-level error and not-found responses in RFC 6749 §5.2 JSON shape.
 * Shared by the Express and Fastify server adapters so both emit identical
 * `{ error, error_description }` bodies and status codes when a request fails
 * before reaching an authorization-server route handler (404, malformed body,
 * payload too large, unsupported media type, or an unexpected fault).
 */
import { isStoreFull } from '@exortek/shared/bounded-map';
import { isObject } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { json, jsonError } from '../response.js';

/**
 * RFC 6749 JSON response for an unmatched route (404).
 *
 * @returns {import('../response.js').ServerResponse}
 */
export function notFoundResponse() {
  return json(404, { error: 'not_found', error_description: 'endpoint not found' });
}

/**
 * Translate a framework-level error (body parser, router, validation, or
 * unexpected throw) into an RFC 6749 `{ error, error_description }` response.
 * Internal error messages are never reflected back to the client.
 *
 * @param {unknown} err
 * @returns {import('../response.js').ServerResponse}
 */
export function frameworkErrorResponse(err) {
  if (err instanceof ServerError) {
    return jsonError(err);
  }
  if (isStoreFull(err)) {
    return json(
      503,
      { error: ProtocolError.TEMPORARILY_UNAVAILABLE, error_description: 'temporarily unavailable' },
      { 'retry-after': '30' },
    );
  }

  const status = statusOf(err);
  const code = isObject(err) ? err.code : undefined;
  const type = isObject(err) ? err.type : undefined;

  if (
    status === 413 ||
    code === 'FST_ERR_CTP_BODY_TOO_LARGE' ||
    type === 'entity.too.large' ||
    type === 'parameters.too.many'
  ) {
    return json(413, { error: ProtocolError.INVALID_REQUEST, error_description: 'request body is too large' });
  }
  if (status === 404) {
    return notFoundResponse();
  }
  if (
    status === 415 ||
    code === 'FST_ERR_CTP_INVALID_MEDIA_TYPE' ||
    type === 'encoding.unsupported' ||
    type === 'charset.unsupported'
  ) {
    return json(415, { error: ProtocolError.INVALID_REQUEST, error_description: 'unsupported media type' });
  }
  if (status === 429) {
    return json(429, { error: ProtocolError.TEMPORARILY_UNAVAILABLE, error_description: 'too many requests' });
  }
  if (
    status === 400 ||
    type === 'entity.parse.failed' ||
    code === 'FST_ERR_CTP_INVALID_JSON_BODY' ||
    code === 'FST_ERR_CTP_EMPTY_JSON_BODY' ||
    code === 'FST_ERR_CTP_INVALID_CONTENT_LENGTH' ||
    code === 'FST_ERR_BAD_URL' ||
    code === 'FST_ERR_VALIDATION'
  ) {
    return json(400, { error: ProtocolError.INVALID_REQUEST, error_description: 'malformed request' });
  }
  if (status !== undefined && status >= 400 && status < 500) {
    return json(status, { error: ProtocolError.INVALID_REQUEST, error_description: 'invalid request' });
  }
  return json(500, { error: ProtocolError.SERVER_ERROR, error_description: 'internal server error' });
}

/**
 * Extract an HTTP error status (400–599) from a framework error object.
 *
 * @param {unknown} err
 * @returns {number | undefined}
 */
function statusOf(err) {
  if (!isObject(err)) {
    return undefined;
  }
  const raw = typeof err.statusCode === 'number' ? err.statusCode : err.status;
  return Number.isInteger(raw) && raw >= 400 && raw <= 599 ? raw : undefined;
}
