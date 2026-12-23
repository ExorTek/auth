/**
 * Client-address helpers shared by the packages that key on an IP.
 *
 * `ua` and `session` hash these values into stored fingerprints: changing
 * what any function here returns for a given input invalidates them.
 */

import { isIP } from 'node:net';

import { isString } from './predicates.js';

/**
 * Drop an IPv6 zone id (`fe80::1%en0`).
 *
 * @param {string} addr
 * @returns {string}
 */
function stripZone(addr) {
  return addr.split('%')[0];
}

/**
 * Unwrap an IPv4 address carried inside IPv6, so it keys on the same value
 * as the plain IPv4 address:
 *
 * - IPv4-mapped, as dual-stack listeners report IPv4 peers, in either
 *   spelling: `::ffff:203.0.113.7` or `::ffff:cb00:7107`;
 * - the NAT64 well-known prefix `64:ff9b::/96` (RFC 6052), where every IPv4
 *   client of the translator would otherwise share one IPv6 /64.
 *
 * @param {string} addr
 * @returns {string}
 */
export function unmapIpv4(addr) {
  const mapped = addr.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) {
    return mapped[1];
  }
  if (isIP(addr) !== 6) {
    return addr;
  }
  const groups = expandIpv6Groups(addr).map(group => Number.parseInt(group, 16));
  const prefix = groups.slice(0, 6).join(',');
  if (prefix !== '0,0,0,0,0,65535' && prefix !== '100,65435,0,0,0,0') {
    return addr;
  }
  return [groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff].join('.');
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
