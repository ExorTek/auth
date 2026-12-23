// An HTTP token (RFC 9110 §5.6.2): the characters a header name or a
// method may hold. Anything else makes Node refuse the header at send time,
// which turns a typo in the configuration into a 500 on every request.
const HTTP_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * @param {unknown} value
 * @returns {value is string}
 */
export function isHttpToken(value) {
  return typeof value === 'string' && HTTP_TOKEN.test(value);
}
