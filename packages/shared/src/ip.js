/**
 * Client-address helpers shared by the packages that key on an IP.
 *
 * `ua` and `session` hash these values into stored fingerprints: changing
 * what any function here returns for a given input invalidates them.
 */

import { isString } from './predicates.js';

/**
 * Drop an IPv6 zone id (`fe80::1%en0`).
 *
 * @param {string} addr
 * @returns {string}
 */
export function stripZone(addr) {
  return addr.split('%')[0];
}

/**
 * Unwrap an IPv4-mapped address. Dual-stack listeners report IPv4 peers as
 * `::ffff:a.b.c.d`, which must key on the same value as `a.b.c.d`.
 *
 * @param {string} addr
 * @returns {string}
 */
export function unmapIpv4(addr) {
  const mapped = addr.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  return mapped ? mapped[1] : addr;
}

/**
 * @param {string} addr
 * @returns {string}
 */
export function normalizeIp(addr) {
  return unmapIpv4(stripZone(addr));
}

/**
 * The eight groups of an IPv6 address, zero-padded, letter case preserved.
 *
 * @param {string} addr  an IPv6 address without a zone id
 * @returns {string[]}
 */
export function expandIpv6Groups(addr) {
  // A trailing dotted quad (`64:ff9b::1.2.3.4`) is two hex groups.
  let text = addr;
  const quad = text.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (quad) {
    const [a, b, c, d] = quad.slice(2).map(Number);
    text = quad[1] + ((a << 8) | b).toString(16) + ':' + ((c << 8) | d).toString(16);
  }
  const parts = text.split(':');
  const emptyIdx = parts.indexOf('');
  if (emptyIdx !== -1) {
    const filled = parts.filter(Boolean);
    // Malformed input can have more than eight groups.
    const missing = Math.max(0, 8 - filled.length);
    parts.splice(emptyIdx, parts.lastIndexOf('') - emptyIdx + 1, ...Array(missing).fill('0000'));
  }
  return parts.map(p => p.padStart(4, '0')).slice(0, 8);
}

/**
 * The IP the framework resolved (`req.ip`), else the socket peer. Forwarding
 * headers are never read here: trusting them is the framework's decision.
 *
 * @param {any} req
 * @param {any} [socket]  Where to read the peer address from.
 * @returns {string | undefined}
 */
export function readRequestIp(req, socket = req?.socket) {
  if (isString(req?.ip) && req.ip.length > 0) {
    return req.ip;
  }
  return isString(socket?.remoteAddress) ? socket.remoteAddress : undefined;
}
