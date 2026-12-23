import { isString } from '@exortek/shared/predicates';
import { runBrowser, runOS, runDevice, runEngine, runCPU } from './sections.js';
import { sanitizeUA } from './internal/helpers.js';
import { assertBoolean, assertOptionalObject } from './internal/guards.js';
import {
  parseClientHints,
  applyBrowserHints,
  applyDeviceHints,
  applyOsHints,
  applyCpuHints,
  buildAcceptCHValue,
} from './internal/client-hints.js';
import {
  UA_MAX_LENGTH,
  CH_UA,
  CH_UA_FULL_VERSION_LIST,
  CH_UA_MOBILE,
  CH_UA_MODEL,
  CH_UA_PLATFORM,
  CH_UA_PLATFORM_VERSION,
  CH_UA_ARCH,
  CH_UA_BITNESS,
  CH_UA_FORM_FACTORS,
} from './internal/constants.js';
import { parseCache } from './internal/cache.js';

const CH_KEYS = [
  CH_UA,
  CH_UA_FULL_VERSION_LIST,
  CH_UA_MOBILE,
  CH_UA_MODEL,
  CH_UA_PLATFORM,
  CH_UA_PLATFORM_VERSION,
  CH_UA_ARCH,
  CH_UA_BITNESS,
  CH_UA_FORM_FACTORS,
];

// A hint value longer than this is never cached (the parsers read at most
// UA_MAX_LENGTH characters of it once quoting is removed).
const CH_CACHE_MAX_VALUE = UA_MAX_LENGTH * 2;

/**
 * Cache key for a parse with client hints. Each hint is keyed by its slot and
 * the length of its value, so two header sets can only share a key when every
 * hint value is the same under the same name. A value too long to be worth
 * caching yields `null`: the result is then computed and not cached.
 *
 * @param {string} ua
 * @param {Record<string, string>} headers
 * @returns {string | null}
 */
function buildCacheKey(ua, headers) {
  let key = ua;
  for (let i = 0; i < CH_KEYS.length; i++) {
    const k = CH_KEYS[i];
    const v = headers[k] ?? headers[k.toLowerCase()];
    if (v) {
      const value = String(v);
      if (value.length > CH_CACHE_MAX_VALUE) {
        return null;
      }
      key += '\0' + i + ':' + value.length + ':' + value;
    }
  }
  return key;
}

/**
 * @typedef {Object} BrowserResult
 * @property {string} [name]
 * @property {string} [version]
 * @property {string} [major]
 * @property {string} [type]
 */

/**
 * @typedef {Object} OSResult
 * @property {string} [name]
 * @property {string} [version]
 */

/**
 * @typedef {Object} DeviceResult
 * @property {string} [type]
 * @property {string} [vendor]
 * @property {string} [model]
 */

/**
 * @typedef {Object} EngineResult
 * @property {string} [name]
 * @property {string} [version]
 */

/**
 * @typedef {Object} CPUResult
 * @property {string} [architecture]
 */

/**
 * @typedef {Object} UAResult
 * @property {string} ua
 * @property {BrowserResult} browser
 * @property {OSResult} os
 * @property {DeviceResult} device
 * @property {EngineResult} engine
 * @property {CPUResult} cpu
 */

/**
 * @typedef {Object} ParseOptions
 * @property {Record<string, string>} [headers]
 * @property {boolean} [clientHints=true]
 */

/**
 * Parse a User-Agent string and optional Client Hints headers.
 * Results are cached (LRU) and lazily computed per section. The cached
 * result is shared between callers, so it is frozen, and so is each section.
 *
 *   import { parse } from '@exortek/ua';
 *
 *   const result = parse('Mozilla/5.0 ...');
 *   console.log(result.browser.name);  // 'Chrome'
 *   console.log(result.os.name);       // 'Windows'
 *   console.log(result.device.type);   // 'mobile'
 *
 *   // With Client Hints (server-side)
 *   const result2 = parse(req.headers['user-agent'], {
 *     headers: req.headers,
 *   });
 *
 * @param {string} ua
 * @param {ParseOptions} [options]
 * @returns {UAResult}
 * @throws {import('./errors.js').UaError} `INVALID_ARGUMENT` for wrongly shaped options.
 */
export function parse(ua, options) {
  assertOptionalObject(options, 'parse.options');
  assertOptionalObject(options?.headers, 'parse.options.headers');
  if (options?.clientHints !== undefined) {
    assertBoolean(options.clientHints, 'parse.options.clientHints');
  }
  const safe = sanitizeUA(ua);
  const useHints = options?.clientHints !== false;
  const hasHints = useHints && options?.headers;
  const cacheKey = hasHints ? buildCacheKey(safe, /** @type {Record<string, string>} */ (options?.headers)) : safe;

  const cached = cacheKey === null ? undefined : parseCache.get(cacheKey);
  if (cached) {
    return cached;
  }

  const lower = safe.toLowerCase();
  // The hint headers are read up front (cheap, and the cached result must
  // not keep a reference to the request's headers); each section is still
  // parsed — and hints applied — only when first read.
  const ch = hasHints ? parseClientHints(/** @type {Record<string, string>} */ (options?.headers)) : null;
  /** @type {BrowserResult | undefined} */
  let _browser;
  /** @type {OSResult | undefined} */
  let _os;
  /** @type {DeviceResult | undefined} */
  let _device;
  /** @type {EngineResult | undefined} */
  let _engine;
  /** @type {CPUResult | undefined} */
  let _cpu;

  const result = {
    ua: safe,
    get browser() {
      if (!_browser) {
        const browser = runBrowser(safe, lower);
        _browser = Object.freeze(ch ? applyBrowserHints(ch, browser) : browser);
      }
      return _browser;
    },
    get os() {
      if (!_os) {
        const os = runOS(safe, lower);
        _os = Object.freeze(ch ? applyOsHints(ch, os) : os);
      }
      return _os;
    },
    get device() {
      if (!_device) {
        const device = runDevice(safe, lower);
        _device = Object.freeze(ch ? applyDeviceHints(ch, device) : device);
      }
      return _device;
    },
    get engine() {
      if (!_engine) {
        _engine = Object.freeze(runEngine(safe, lower));
      }
      return _engine;
    },
    get cpu() {
      if (!_cpu) {
        const cpu = runCPU(safe, lower);
        _cpu = Object.freeze(ch ? applyCpuHints(ch, cpu) : cpu);
      }
      return _cpu;
    },
  };

  // The result is shared through the cache: freeze it, like its sections,
  // so one caller's write cannot show up in another caller's result.
  Object.freeze(result);
  if (cacheKey !== null) {
    parseCache.set(cacheKey, result);
  }
  return result;
}

/**
 * Detect whether a UA string uses Chrome's frozen/reduced format.
 * Chrome 107+ sends a reduced UA where the version is locked and
 * platform info is generalized. When true, Client Hints are required
 * for accurate browser version and OS detection.
 *
 *   if (isFrozenUA(ua)) {
 *     // Must use Client Hints for accurate version/OS
 *   }
 *
 * @param {string} ua
 * @returns {boolean}
 */
export function isFrozenUA(ua) {
  if (!isString(ua)) {
    return false;
  }
  return (
    /Chrome\/\d+\.0\.0\.0 /.test(ua) &&
    /\((?:Linux; Android 10; K|Windows NT 10\.0; Win64; x64|Macintosh; Intel Mac OS X 10_15_7|X11; Linux x86_64|X11; CrOS x86_64 14541\.0\.0|Fuchsia)\)/.test(
      ua,
    )
  );
}

/**
 * Clear the internal parse cache.
 */
export function clearCache() {
  parseCache.clear();
}

/**
 * The `Accept-CH` header value to send so browsers provide
 * high-entropy Client Hints. Set this on every response:
 *
 *   res.setHeader('Accept-CH', ACCEPT_CH);
 *
 * The middleware adapters do this automatically.
 *
 * @type {string}
 */
export const ACCEPT_CH = buildAcceptCHValue();

/**
 * The `Vary` header value to add when the response depends on
 * Client Hints. Required for correct CDN/proxy caching:
 *
 *   res.setHeader('Vary', VARY_CH);
 *
 * @type {string}
 */
export const VARY_CH = ACCEPT_CH;

export { BOT_CATEGORY } from './internal/constants.js';
export { UaError, ErrorCode } from './errors.js';
export { satisfies } from './satisfies.js';
export { parseBrowser, parseOS, parseDevice, parseEngine, parseCPU } from './sections.js';
