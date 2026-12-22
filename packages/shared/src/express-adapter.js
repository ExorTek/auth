/**
 * Express side of the adapter kit: what turns Express state into the neutral
 * shapes the package cores consume. Response writers and `Set-Cookie` live in
 * `./http.js`.
 */

/**
 * The neutral request descriptor for a core that handles whole requests.
 * `originalUrl` wins so a mounted router does not strip the path prefix.
 * `query` and `body` are passed as the app's parsers left them.
 *
 * @param {any} req
 * @returns {import('./http.js').RawHttpRequest}
 */
export function toRawRequest(req) {
  return {
    method: req.method,
    url: req.originalUrl ?? req.url,
    headers: req.headers,
    ip: req.ip,
    query: req.query,
    body: req.body,
  };
}
