import { createHash } from 'node:crypto';
import { expandIpv6Groups, normalizeIp, readRequestIp } from '@exortek/shared/ip';
import { isArray, isString } from '@exortek/shared/predicates';
import { parse } from './index.js';
import {
  assertBoolean,
  assertObject,
  assertOptionalNonEmptyString,
  assertOptionalObject,
  invalidArgument,
} from './internal/guards.js';

/**
 * @typedef {Object} FingerprintOptions
 * @property {boolean} [includeIP=false]
 * @property {boolean} [subnet=false]
 * @property {boolean} [strict=true]
 * @property {string} [algorithm='sha256']
 */

/**
 * @typedef {Object} FingerprintInput
 * @property {string} [ua]
 * @property {Record<string, string>} [headers]
 * @property {string} [ip]
 */

/**
 * @param {FingerprintOptions | undefined} options
 * @returns {FingerprintOptions}
 */
function normalizeOptions(options) {
  assertOptionalObject(options, 'createFingerprint.options');
  const opts = options || {};
  for (const name of /** @type {const} */ (['includeIP', 'subnet', 'strict'])) {
    if (opts[name] !== undefined) {
      assertBoolean(opts[name], `createFingerprint.options.${name}`);
    }
  }
  assertOptionalNonEmptyString(opts.algorithm, 'createFingerprint.options.algorithm');
  return opts;
}

/**
 * @param {string} algorithm
 */
function createHasher(algorithm) {
  try {
    return createHash(algorithm);
  } catch (err) {
    throw invalidArgument('createFingerprint.options.algorithm must be a hash node:crypto supports', { cause: err });
  }
}

/**
 * Create a deterministic fingerprint from request signals.
 *
 * Layers:
 * - **Stable** (always included): browser family, OS family, device type
 * - **Semi-stable** (included unless `strict: false`): browser major, OS version, Accept-Language
 * - **Volatile** (opt-in): IP subnet
 *
 *   import { createFingerprint } from '@exortek/ua/fingerprint';
 *
 *   const fp = createFingerprint({
 *     ua: req.headers['user-agent'],
 *     headers: req.headers,
 *     ip: req.ip,
 *   });
 *   // → 'fp_a8f3b2c1d4e5f6...'
 *
 * @param {FingerprintInput} input
 * @param {FingerprintOptions} [options]
 * @returns {string}
 * @throws {import('./errors.js').UaError} `INVALID_ARGUMENT` for a wrongly shaped input or options.
 */
export function createFingerprint(input, options) {
  assertObject(input, 'createFingerprint.input');
  assertOptionalObject(input.headers, 'createFingerprint.input.headers');
  const opts = normalizeOptions(options);
  const algo = opts.algorithm || 'sha256';
  const hasher = createHasher(algo);

  const ua = input.ua || '';
  const headers = input.headers || {};
  const parsed = parse(ua, { headers, clientHints: true });

  const parts = [];

  // Stable layer (always)
  parts.push('b:' + (parsed.browser.name || ''));
  parts.push('os:' + (parsed.os.name || ''));
  parts.push('dt:' + (parsed.device.type || ''));

  // Semi-stable layer
  if (opts.strict !== false) {
    parts.push('bv:' + (parsed.browser.major || ''));
    parts.push('ov:' + (parsed.os.version || ''));

    // Request signals are read leniently, like the user agent: a repeated
    // header arriving as an array counts by its first value, anything else
    // that is not a string counts as absent.
    const rawLang = headers['accept-language'];
    const firstLang = isArray(rawLang) ? rawLang[0] : rawLang;
    const lang = isString(firstLang) ? firstLang : '';
    const langNorm = lang
      .split(',')
      .map(l => l.split(';')[0].trim().toLowerCase())
      .filter(Boolean)
      .join(',');
    parts.push('lang:' + langNorm);
  }

  // Volatile layer (opt-in)
  if (isString(input.ip) && input.ip && (opts.includeIP || opts.subnet)) {
    const ip = normalizeIp(input.ip);
    if (opts.subnet) {
      if (ip.includes(':')) {
        parts.push('net:' + expandIpv6Groups(ip).slice(0, 4).join(':'));
      } else {
        parts.push('net:' + ip.split('.').slice(0, 3).join('.'));
      }
    } else {
      parts.push('ip:' + ip);
    }
  }

  const raw = parts.join('|');
  const hash = hasher.update(raw).digest('hex').substring(0, 32);

  return 'fp_' + hash;
}

/**
 * Create a fingerprint from a request object (Express/Fastify compatible).
 *
 *   import { fingerprintRequest } from '@exortek/ua/fingerprint';
 *
 *   app.use((req, res, next) => {
 *     req.fingerprint = fingerprintRequest(req);
 *     next();
 *   });
 *
 * @param {Object} req
 * @param {FingerprintOptions} [options]
 * @returns {string}
 * @throws {import('./errors.js').UaError} `INVALID_ARGUMENT` for a missing request or wrongly shaped options.
 */
export function fingerprintRequest(req, options) {
  assertObject(req, 'fingerprintRequest.req');
  const headers = /** @type {{ headers?: Record<string, string> }} */ (req).headers;
  const ua = headers?.['user-agent'] || '';
  const ip = readRequestIp(req) ?? '';

  return createFingerprint({ ua, headers: headers || {}, ip }, options);
}
