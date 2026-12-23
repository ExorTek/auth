/**
 * The envelope every POST endpoint shares: normalise the request, require
 * POST, authenticate the client, and render a `ServerError` as the RFC 6749
 * §5.2 error body. Anything else is re-thrown for the adapters to mask.
 */
import { ProtocolError, ServerError } from '../errors.js';
import { normalizeRequest } from '../request.js';
import { jsonError } from '../response.js';
import { authenticateClient } from '../security/client-auth.js';

/**
 * Suffix for an error about a missing parameter when the adapter passed no
 * body at all: the usual cause is a host app without a body parser, which a
 * message naming only the parameter hides.
 *
 * @param {import('../request.js').ServerRequest} req
 * @returns {string}
 */
export function noBodyHint(req) {
  return req.bodyMissing
    ? ' (the request has no parsed body: mount a body parser, e.g. express.urlencoded() / express.json() or @fastify/formbody)'
    : '';
}

/**
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {string} label  endpoint name, for the wrong-method message
 * @param {(req: import('../request.js').ServerRequest, client: any) => Promise<import('../response.js').ServerResponse>} run
 *   `client` is undefined when `authenticate` is off
 * @param {{ authenticate?: boolean }} [options]  off for an endpoint that authenticates itself
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function postEndpoint(config, label, run, { authenticate = true } = {}) {
  return async function endpointHandler(raw) {
    try {
      const req = normalizeRequest(raw);
      if (req.method !== 'POST') {
        throw new ServerError(ProtocolError.INVALID_REQUEST, `the ${label} endpoint only accepts POST`);
      }
      const client = authenticate ? await authenticateClient(req, config) : undefined;
      return await run(req, client);
    } catch (err) {
      if (err instanceof ServerError) {
        return jsonError(err);
      }
      throw err;
    }
  };
}
