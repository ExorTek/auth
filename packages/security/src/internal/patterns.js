/**
 * Origin allowlist patterns. A `RegExp` with the `g` or `y` flag keeps
 * `lastIndex` between `.test()` calls, so the same origin alternately
 * matches and fails — a CORS or Origin check that flips per request. And an
 * unanchored pattern such as `/https:\/\/app\.example\.com/` also matches
 * `https://app.example.com.evil.net`.
 *
 * `statelessPattern` strips the stateful flags (memoised per pattern) and
 * warns once per hazard:
 *   - no `$` end anchor: an attacker appends their own domain;
 *   - no `^` start anchor (`/example\.com$/` matches `https://evilexample.com`);
 *   - an unescaped `.` before a name character (`/^https:\/\/app.example\.com$/`
 *     matches `https://appxexample.com`).
 * A suffix pattern that starts with a literal dot, like `/\.example\.com$/`,
 * is a deliberate subdomain match and stays quiet, as does a `.*` wildcard.
 */

/** @type {WeakMap<RegExp, RegExp>} */
const compiled = new WeakMap();

/**
 * @param {RegExp} pattern
 * @param {string} where   option name, for the warning
 * @returns {RegExp}
 */
export function statelessPattern(pattern, where) {
  let out = compiled.get(pattern);
  if (out) {
    return out;
  }
  out = /[gy]/.test(pattern.flags) ? new RegExp(pattern.source, pattern.flags.replace(/[gy]/g, '')) : pattern;
  const { source } = pattern;
  if (!source.endsWith('$')) {
    process.emitWarning(
      `${where} pattern ${pattern} has no $ end anchor, so it also matches origins with anything appended`,
      { code: 'EXORTEK_SECURITY_UNANCHORED_ORIGIN' },
    );
  }
  if (!source.startsWith('^') && !source.startsWith('\\.') && !source.startsWith('\\/\\/')) {
    process.emitWarning(
      `${where} pattern ${pattern} has no ^ start anchor, so it also matches origins with anything prepended (for example evil-example.com)`,
      { code: 'EXORTEK_SECURITY_UNANCHORED_ORIGIN_START' },
    );
  }
  // Drop escapes and character classes, then look for a bare `.` in front of
  // a host-name character (`.*` and `.+` are intentional wildcards).
  // eslint-disable-next-line regexp/no-super-linear-move -- source is from a compiled RegExp, so every unescaped [ has a closing ]
  if (/\.(?=[a-z0-9-])/i.test(source.replace(/\\./g, '').replace(/\[[^\]]*\]/g, ''))) {
    process.emitWarning(
      `${where} pattern ${pattern} contains an unescaped "." in a host name, which matches any character — write \\.`,
      { code: 'EXORTEK_SECURITY_UNESCAPED_DOT_ORIGIN' },
    );
  }
  compiled.set(pattern, out);
  return out;
}

/** Methods that do not change state, so origin and CSRF checks skip them. */
export const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Compile an origin allowlist into an any-of predicate: strings match
 * exactly, patterns go through {@link statelessPattern}.
 *
 * @param {Iterable<string | RegExp>} list
 * @param {string} where  Option path, for pattern warnings.
 * @returns {(origin: string) => boolean}
 */
export function compileOriginMatcher(list, where) {
  const matchers = Array.from(list, m => (m instanceof RegExp ? statelessPattern(m, where) : m));
  return origin => matchers.some(m => (m instanceof RegExp ? m.test(origin) : m === origin));
}
