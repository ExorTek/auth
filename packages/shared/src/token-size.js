/**
 * Size guard for untrusted tokens. A decoder rejects an over-large token
 * before doing any base64 or crypto work: an attacker-controlled
 * megabyte of base64 is a cheap way to burn CPU.
 */

/** Default maximum for a compact or PASETO token, in UTF-8 bytes. */
export const DEFAULT_MAX_TOKEN_SIZE = 8192;

/** Default maximum for a JSON-serialised JWS / JWE, in UTF-8 bytes. */
export const DEFAULT_MAX_JSON_SIZE = 65_536;

/**
 * Throw the error `fail` builds when `text` is longer than `max` UTF-8
 * bytes. A non-string is left alone so the caller's own parser can
 * reject it with a clean message.
 *
 * @param {unknown} text
 * @param {number} max
 * @param {(bytes: number, max: number) => Error} fail
 */
export function assertTokenSize(text, max, fail) {
  if (typeof text !== 'string') {
    return;
  }
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > max) {
    throw fail(bytes, max);
  }
}
