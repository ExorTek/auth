/**
 * The mTLS half of the raw request (RFC 8705), shared by the Express and
 * Fastify adapters. Each passes the socket its framework exposes.
 */
import { isFunction } from '@exortek/shared/predicates';

/**
 * `clientCertificate` is present on a TLS socket when the server was
 * configured with `requestCert: true`.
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
  let clientCertificate;
  if (socket && isFunction(socket.getPeerCertificate)) {
    const cert = socket.getPeerCertificate(true);
    clientCertificate = cert && Object.keys(cert).length > 0 ? cert : undefined;
  }
  return { clientCertificate, clientCertificateAuthorized: socket?.authorized === true };
}
