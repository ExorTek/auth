/**
 * The mTLS half of the raw request (RFC 8705), shared by the Express and
 * Fastify adapters. Each passes the socket its framework exposes.
 */
import { isFunction } from '@exortek/shared/predicates';

/**
 * Read the peer certificate from a TLS socket. Prefers Node's lightweight
 * `getPeerX509Certificate()` (avoiding the deep `issuerCertificate` walk of
 * `getPeerCertificate(true)`), only materialising the parsed `subject` DN
 * object when `tls_client_auth` reads it.
 *
 * @param {any} socket
 * @returns {Record<string, unknown> | undefined}
 */
function readPeerCertificate(socket) {
  if (!socket) {
    return undefined;
  }
  if (isFunction(socket.getPeerX509Certificate)) {
    const x509 = socket.getPeerX509Certificate();
    if (!x509) {
      return undefined;
    }
    /** @type {Record<string, unknown> | undefined} */
    let legacy;
    /** @returns {Record<string, unknown>} */
    const resolveLegacy = () => {
      if (legacy === undefined) {
        if (isFunction(x509.toLegacyObject)) {
          legacy = x509.toLegacyObject() ?? {};
        } else if (isFunction(socket.getPeerCertificate)) {
          const cert = socket.getPeerCertificate(false);
          legacy = cert && Object.keys(cert).length > 0 ? cert : {};
        } else {
          legacy = {};
        }
      }
      return legacy ?? {};
    };
    return {
      raw: x509.raw,
      get subject() {
        return resolveLegacy().subject ?? x509.subject;
      },
    };
  }
  if (isFunction(socket.getPeerCertificate)) {
    const cert = socket.getPeerCertificate(false);
    return cert && Object.keys(cert).length > 0 ? cert : undefined;
  }
  return undefined;
}

/**
 * `clientCertificate` is present on a TLS socket when the server was
 * configured with `requestCert: true`. It is read lazily on first access so
 * non-mTLS requests never pay the TLS certificate extraction cost.
 *
 * `clientCertificateAuthorized` says whether the TLS layer verified it against
 * the server's trusted CAs. A listener run with `rejectUnauthorized: false`
 * (needed for `self_signed_tls_client_auth`) still accepts unverified
 * certificates, so `tls_client_auth` must not trust the subject DN alone.
 *
 * @param {any} socket
 * @returns {{ clientCertificate: Record<string, unknown> | undefined, clientCertificateAuthorized: boolean }}
 */
export function peerCertificateOf(socket) {
  let resolved = false;
  /** @type {Record<string, unknown> | undefined} */
  let cached;
  return {
    get clientCertificate() {
      if (!resolved) {
        resolved = true;
        cached = readPeerCertificate(socket);
      }
      return cached;
    },
    clientCertificateAuthorized: socket?.authorized === true,
  };
}

/**
 * Attach {@link peerCertificateOf} onto `raw` while preserving the lazy
 * `clientCertificate` getter (object spread would evaluate it eagerly).
 *
 * @template {object} T
 * @param {T} raw
 * @param {any} socket
 * @returns {T & { clientCertificate: Record<string, unknown> | undefined, clientCertificateAuthorized: boolean }}
 */
export function attachPeerCertificate(raw, socket) {
  return /** @type {T & { clientCertificate: Record<string, unknown> | undefined, clientCertificateAuthorized: boolean }} */ (
    Object.defineProperties(raw, Object.getOwnPropertyDescriptors(peerCertificateOf(socket)))
  );
}
