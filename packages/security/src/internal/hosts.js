/**
 * @param {string} hostname
 * @param {string} pattern  Exact host, or `*.host`.
 * @returns {boolean}
 */
export function hostMatches(hostname, pattern) {
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1); // '.example.com'
    return hostname.endsWith(suffix) && hostname.length > suffix.length;
  }
  return hostname === pattern;
}

// A DNS hostname after WHATWG parsing (lower-cased, IDNs already in
// punycode): dot-separated labels of letters, digits and hyphens. The URL
// parser lets `*`, `_` and a trailing dot through; none of them name a
// host a redirect should go to.
const HOSTNAME_RE = /^[a-z0-9-]+(\.[a-z0-9-]+)*$/;
// Bracketed IPv6 literal, as `URL#hostname` serialises it.
const IPV6_RE = /^\[[0-9a-f:.]+\]$/;

/**
 * @param {string} hostname
 * @returns {boolean}
 */
export function isValidHostname(hostname) {
  return HOSTNAME_RE.test(hostname) || IPV6_RE.test(hostname);
}
