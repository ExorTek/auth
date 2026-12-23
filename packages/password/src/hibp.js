import { createHash } from 'node:crypto';
import { PasswordError, ErrorCode } from './errors.js';
import { assertFunction, assertNonEmptyString, invalidArgument } from './internal/guards.js';
import { normalizePassword } from './internal/normalize.js';
import { fetchCapped } from '@exortek/shared/fetch-capped';

const DEFAULT_ENDPOINT = 'https://api.pwnedpasswords.com/range/';
const DEFAULT_TIMEOUT_MS = 5000;
// A padded range response is ~40 KiB; 256 KiB leaves room without letting a
// hostile mirror stream megabytes into the heap.
const DEFAULT_MAX_BYTES = 256 * 1024;

/**
 * @typedef {object} HibpOptions
 * @property {string} [endpoint='https://api.pwnedpasswords.com/range/']
 *   Override for HIBP mirrors or self-hosted proxies. Trailing slash required.
 *   Must be `https:` unless `allowInsecureEndpoint` is set — the hash prefix
 *   and the padded result would otherwise travel in clear.
 * @property {boolean} [allowInsecureEndpoint=false]
 *   Permit an `http:` endpoint, e.g. a mirror on a private network.
 * @property {number} [maxBytes=262144]
 *   Largest response body read. A bigger body fails the check as
 *   `HIBP_UNAVAILABLE`.
 * @property {number} [timeoutMs=5000]
 *   Network timeout. Longer than 5s ties up the signup path — better
 *   to fail-open (see {@link HibpCheckOptions.failOpen}) than block on
 *   a slow HIBP mirror.
 * @property {string} [userAgent]
 *   HIBP's TOS requires a descriptive User-Agent. Defaults to
 *   `@exortek/password/<version>` — override with your app name in
 *   production so HIBP can reach you if there's an abuse issue.
 * @property {typeof fetch} [fetch]
 *   Injectable fetch implementation. Node 22+ ships a global `fetch`;
 *   pass a mock here for tests.
 */

/**
 * @typedef {object} HibpCheckOptions
 * @property {boolean} [failOpen=false]
 *   When `true`, a network / HTTP error resolves to `{ pwned: false, count: 0 }`
 *   rather than raising `HIBP_UNAVAILABLE`. Use this for signup flows
 *   where availability is more important than perfect blocking. Never
 *   fail-open on password *reset* — those flows should hard-fail rather
 *   than silently accept a possibly-breached password.
 */

/**
 * @typedef {object} HibpCheckResult
 * @property {boolean} pwned    True when HIBP has ≥ 1 breach record.
 * @property {number} count     Occurrence count in HIBP's dataset. Higher
 *                              = more widely reused / more dangerous.
 *                              `1` when the matching line's count is not
 *                              a plain number (treated as pwned).
 */

/**
 * Query the Have I Been Pwned "Pwned Passwords" API using the
 * k-anonymity endpoint. Only the first 5 characters of the SHA-1 hash
 * ever leave your process — HIBP returns all hashes with that prefix
 * and this function checks the remaining bytes locally.
 *
 * See https://haveibeenpwned.com/API/v3#PwnedPasswords for the API
 * contract and https://haveibeenpwned.com/API/AbuseGuidelines for
 * User-Agent / rate-limit expectations.
 *
 * @example
 * const hibp = createHibpClient({ userAgent: 'my-app/1.0' })
 * const check = await hibp.check(candidate, { failOpen: true })
 * if (check.pwned) {
 *   return badRequest(`this password appears in ${check.count} known breaches`)
 * }
 *
 * @param {HibpOptions} [options]
 */
export function createHibpClient(options = {}) {
  const endpoint = options.endpoint ?? DEFAULT_ENDPOINT;
  if (typeof endpoint !== 'string' || !endpoint.endsWith('/')) {
    throw invalidArgument(`createHibpClient.options.endpoint must end with '/'; got '${endpoint}'`);
  }
  let endpointUrl;
  try {
    endpointUrl = new URL(endpoint);
  } catch (cause) {
    throw invalidArgument(`createHibpClient.options.endpoint must be an absolute URL; got '${endpoint}'`, { cause });
  }
  if (
    endpointUrl.protocol !== 'https:' &&
    !(options.allowInsecureEndpoint === true && endpointUrl.protocol === 'http:')
  ) {
    throw invalidArgument(
      `createHibpClient.options.endpoint must be https:; got '${endpointUrl.protocol}'. Pass allowInsecureEndpoint: true for an http: mirror you trust.`,
    );
  }
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  if (!Number.isInteger(maxBytes) || maxBytes < 1024 || maxBytes > 64 * 1024 * 1024) {
    throw invalidArgument(`createHibpClient.options.maxBytes must be an integer in [1024, 67108864]; got ${maxBytes}`);
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
    throw invalidArgument(`createHibpClient.options.timeoutMs must be an integer in [100, 60000]; got ${timeoutMs}`);
  }
  const userAgent = options.userAgent ?? '@exortek/password';
  const fetchImpl = options.fetch ?? globalThis.fetch;
  assertFunction(fetchImpl, 'createHibpClient.options.fetch', {
    hint: "no global fetch available and none was injected. Node 22+ ships a global fetch; on older runtimes pass `fetch: (await import('undici')).fetch`",
  });

  return {
    /**
     * Check whether a password appears in HIBP. See {@link HibpCheckResult}.
     * @param {string} password
     * @param {HibpCheckOptions} [checkOptions]
     * @returns {Promise<HibpCheckResult>}
     */
    async check(password, checkOptions = {}) {
      assertNonEmptyString(password, 'hibp.check.password');
      // Same bytes hash() would store (NFKC, no NUL, length cap), so a
      // password is looked up as the password that is actually in use.
      const sha1 = createHash('sha1').update(normalizePassword(password)).digest('hex').toUpperCase();
      const prefix = sha1.slice(0, 5);
      const suffix = sha1.slice(5);
      const url = `${endpoint}${prefix}`;
      let body;
      try {
        // fetchCapped covers the body read with the same deadline, stops at
        // maxBytes while streaming and refuses redirects.
        const { response, text } = await fetchCapped(
          url,
          {
            method: 'GET',
            headers: {
              'user-agent': userAgent,
              'add-padding': 'true',
            },
          },
          {
            timeoutMs,
            maxBytes,
            fetchImpl,
            fail: (reason, message, cause) => new Error(`${reason}: ${message}`, { cause }),
          },
        );
        if (!response.ok) {
          throw new Error(`HIBP responded with ${response.status}`);
        }
        body = text;
      } catch (cause) {
        if (checkOptions.failOpen) {
          return { pwned: false, count: 0 };
        }
        throw new PasswordError(
          ErrorCode.HIBP_UNAVAILABLE,
          `hibp.check: request failed — ${cause instanceof Error ? cause.message : String(cause)}`,
          { cause },
        );
      }
      // The response is text/plain with lines like `SUFFIX:count`. With
      // `add-padding: true` HIBP interleaves fake entries — those have
      // count = 0 and are safe to walk past.
      for (const line of body.split(/\r?\n/)) {
        const colon = line.indexOf(':');
        if (colon === -1) {
          continue;
        }
        const lineSuffix = line.slice(0, colon).trim().toUpperCase();
        if (lineSuffix === suffix) {
          const raw = line.slice(colon + 1).trim();
          // A count that is not plain digits comes from a broken or hostile
          // mirror: fail closed and report the password as seen at least once.
          if (!/^\d+$/.test(raw)) {
            return { pwned: true, count: 1 };
          }
          const count = Number(raw);
          if (count > 0) {
            return { pwned: true, count };
          }
        }
      }
      return { pwned: false, count: 0 };
    },
  };
}
