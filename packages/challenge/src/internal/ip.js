/**
 * One spelling per address for the IP binding check. `::1` and
 * `0:0:0:0:0:0:0:1`, upper- and lower-case hex, and an IPv4 peer reported
 * by a dual-stack listener as `::ffff:a.b.c.d` are each one address, and a
 * plain string compare would call them different.
 */

import { isIP } from 'node:net';
import { expandIpv6Groups, normalizeIp } from '@exortek/shared/ip';

/**
 * The canonical form of an IP address: dotted IPv4 (IPv4-mapped IPv6
 * unwrapped), or eight lower-case, zero-padded IPv6 groups. A zone id is
 * dropped. A value that is not an IP address comes back unchanged, so it is
 * compared as given.
 *
 * @param {string} addr
 * @returns {string}
 */
export function canonicalIp(addr) {
  const candidate = normalizeIp(addr);
  const version = isIP(candidate);
  if (version === 4) {
    return candidate;
  }
  if (version !== 6) {
    return addr;
  }
  const groups = expandIpv6Groups(candidate).map(group => group.toLowerCase());
  // ::ffff:0:0/96 in hex groups (`::ffff:c000:207`) is the same IPv4 peer.
  if (groups.slice(0, 5).every(group => group === '0000') && groups[5] === 'ffff') {
    const [hi, lo] = [parseInt(groups[6], 16), parseInt(groups[7], 16)];
    return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  }
  return groups.join(':');
}
