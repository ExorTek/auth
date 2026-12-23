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

// Second-level labels under which registries hand out names (co.uk,
// com.au, gov.br, …). Without a public-suffix list this only catches the
// common case; it is a warning, not a refusal.
const REGISTRY_LABELS = new Set([
  'ac',
  'co',
  'com',
  'edu',
  'gob',
  'gov',
  'ltd',
  'me',
  'mil',
  'net',
  'nic',
  'or',
  'org',
  'plc',
]);

/**
 * Check one host allowlist entry: a host name (case-insensitive), or `*.`
 * followed by one. A wildcard needs at least two labels after it (`*.com`
 * would trust every `.com` site); one that looks like a registry suffix
 * (`*.co.uk`) draws a warning.
 *
 * @param {unknown} entry
 * @param {string} where           Option name, for the error.
 * @param {(message: string) => Error} fail
 * @returns {string}               The lower-cased pattern.
 */
export function checkHostPattern(entry, where, fail) {
  const pattern = typeof entry === 'string' ? entry.toLowerCase() : '';
  const wildcard = pattern.startsWith('*.');
  const host = wildcard ? pattern.slice(2) : pattern;
  if (!isValidHostname(host)) {
    throw fail(
      `${where} entries must be a host name or *.host name, without scheme, port or path; got ${JSON.stringify(entry) ?? String(entry)}`,
    );
  }
  if (wildcard) {
    const labels = host.split('.');
    if (labels.length < 2) {
      throw fail(`${where} entry ${JSON.stringify(entry)} would trust every host under a top-level domain`);
    }
    if (labels.length === 2 && labels[1].length === 2 && REGISTRY_LABELS.has(labels[0])) {
      process.emitWarning(
        `${where} entry ${JSON.stringify(entry)} looks like a registry suffix and would trust every site under it`,
        { code: 'EXORTEK_SECURITY_PUBLIC_SUFFIX_WILDCARD' },
      );
    }
  }
  return pattern;
}
