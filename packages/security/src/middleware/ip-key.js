import { isIP } from 'node:net';
import { expandIpv6Groups, normalizeIp } from '@exortek/shared/ip';
import { isString } from '@exortek/shared/predicates';

/**
 * The default rate-limit key: the client IP, with IPv6 addresses reduced to
 * their `/subnet` prefix (IPv4-mapped IPv6 is treated as IPv4).
 *
 * @param {string | undefined} ip
 * @param {number} subnet
 * @returns {string | undefined}
 */
export function ipKey(ip, subnet) {
  if (!isString(ip) || ip.length === 0) {
    return undefined;
  }
  const addr = normalizeIp(ip);
  if (isIP(addr) !== 6) {
    return addr;
  }
  const groups = expandIpv6Groups(addr).map(group => Number.parseInt(group, 16));
  let bits = subnet;
  const out = groups.map(group => {
    const keep = Math.max(0, Math.min(16, bits));
    bits -= 16;
    const mask = keep === 0 ? 0 : (0xffff << (16 - keep)) & 0xffff;
    return (group & mask).toString(16);
  });
  return `${out.join(':')}/${subnet}`;
}
