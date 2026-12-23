import { isArray, isNonEmptyString, isObject, isString } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';

/** @typedef {import('./index.js').CspOptions} CspOptions */
/** @typedef {import('./index.js').HstsOptions} HstsOptions */
/** @typedef {import('./index.js').FrameguardOptions} FrameguardOptions */
/** @typedef {import('./index.js').PermissionsPolicyOptions} PermissionsPolicyOptions */
/** @typedef {import('./index.js').StaticHeaderOption} StaticHeaderOption */

// Content-Security-Policy
//
// CSP is a serialized set of directives: `directive src src; directive src`.
// Directive names use kebab-case on the wire but camelCase in options for
// ergonomics — `defaultSrc` ↔ `default-src`. Values are arrays of source
// expressions (self / origins / quoted keywords like 'unsafe-inline').

const CSP_DEFAULT_DIRECTIVES = Object.freeze({
  defaultSrc: ["'self'"],
  baseUri: ["'self'"],
  fontSrc: ["'self'", 'https:', 'data:'],
  formAction: ["'self'"],
  frameAncestors: ["'none'"],
  imgSrc: ["'self'", 'data:'],
  objectSrc: ["'none'"],
  scriptSrc: ["'self'"],
  scriptSrcAttr: ["'none'"],
  styleSrc: ["'self'", 'https:', "'unsafe-inline'"],
  upgradeInsecureRequests: [],
});

/**
 * @param {string} camel
 * @returns {string}
 */
function kebab(camel) {
  return camel.replace(/[A-Z]/g, m => `-${m.toLowerCase()}`);
}

// Control characters would split the header (CR / LF) or corrupt it (NUL);
// Node refuses to send anything above U+00FF, and the rest of non-ASCII has
// no defined meaning in a header.
const NOT_PRINTABLE_ASCII = /[^\x20-\x7e]/;
const DIRECTIVE_NAME = /^[a-z][a-z0-9-]*$/;
// A Permissions-Policy feature is an RFC 8941 dictionary key; this is the
// narrower set that registered feature names use.
const FEATURE_NAME = /^[a-z][a-z0-9-]*$/;
// An origin is emitted inside a quoted string in a comma-separated list:
// visible ASCII only, without quotes, backslashes or delimiters.
const UNSAFE_ORIGIN_CHARS = /[^\x21-\x7e]|["\\,;]/;

/**
 * @param {string} value
 * @param {string} label
 */
function assertPrintableAscii(value, label) {
  if (NOT_PRINTABLE_ASCII.test(value)) {
    throw invalidArgument(`${label} contains a control or non-ASCII character`);
  }
}

/**
 * @param {unknown} value
 * @param {string} name
 */
function assertDirectiveValue(value, name) {
  if (!isArray(value)) {
    throw invalidArgument(`csp directive '${name}' must be an array of source expressions; got ${typeof value}`);
  }
  for (const v of value) {
    if (typeof v !== 'string') {
      throw invalidArgument(`csp directive '${name}' entries must be strings; found ${typeof v}`);
    }
    assertPrintableAscii(v, `csp source for '${name}'`);
    if (v.includes(';') || v.includes(',')) {
      // Bare directive separators inside a value would silently break the
      // whole header. Reject at build time.
      throw invalidArgument(`csp source '${v}' contains an illegal delimiter (; or ,)`);
    }
  }
}

/**
 * @param {boolean | CspOptions} [options]
 */
export function buildCsp(options) {
  if (options === false) {
    return null;
  }
  /** @type {CspOptions} */
  const opts = options === true || options === undefined ? {} : options;
  const useDefaults = opts.useDefaults !== false;
  // Keyed by wire name, so `scriptSrc` and `'script-src'` are one directive:
  // a second spelling used to add a second `script-src`, and browsers obey
  // the first, the default.
  /** @type {Map<string, string[]>} */
  const merged = new Map();
  if (useDefaults) {
    for (const [name, value] of Object.entries(CSP_DEFAULT_DIRECTIVES)) {
      merged.set(kebab(name), value);
    }
  }
  if (opts.directives) {
    /** @type {Map<string, string>} */
    const given = new Map();
    for (const [name, value] of Object.entries(opts.directives)) {
      const wire = kebab(name);
      if (!DIRECTIVE_NAME.test(wire)) {
        throw invalidArgument(`csp directive name '${wire}' must match ${DIRECTIVE_NAME}`);
      }
      const earlier = given.get(wire);
      if (earlier !== undefined) {
        throw invalidArgument(`csp directive '${wire}' is given twice, as '${earlier}' and '${name}'`);
      }
      given.set(wire, name);
      // `false` explicitly removes a default-provided directive; useful for
      // turning off e.g. upgrade-insecure-requests during local dev.
      if (value === false) {
        merged.delete(wire);
        continue;
      }
      assertDirectiveValue(value, name);
      merged.set(wire, value);
    }
  }
  const parts = [];
  for (const [wire, value] of merged) {
    parts.push(value.length === 0 ? wire : `${wire} ${value.join(' ')}`);
  }
  return {
    name: opts.reportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy',
    value: parts.join('; '),
  };
}

// Strict-Transport-Security
//
// `max-age` is required. `preload` needs `includeSubDomains` and a minimum
// max-age of 31536000 (1y) to qualify for the browser preload list —
// warn (throw) if the caller opts in without meeting the criteria.

/**
 * @param {boolean | HstsOptions} [options]
 */
export function buildHsts(options) {
  if (options === false) {
    return null;
  }
  /** @type {HstsOptions} */
  const opts = options === true || options === undefined ? {} : options;
  const maxAge = opts.maxAge ?? 15_552_000; // 180 days
  if (!Number.isFinite(maxAge) || maxAge < 0) {
    throw invalidArgument(`hsts.maxAge must be a non-negative number of seconds; got ${maxAge}`);
  }
  const parts = [`max-age=${Math.floor(maxAge)}`];
  if (opts.includeSubDomains !== false) {
    parts.push('includeSubDomains');
  }
  if (opts.preload) {
    if (maxAge < 31_536_000 || opts.includeSubDomains === false) {
      throw invalidArgument('hsts.preload requires maxAge >= 31536000 (1y) and includeSubDomains=true');
    }
    parts.push('preload');
  }
  return { name: 'Strict-Transport-Security', value: parts.join('; ') };
}

// Simple static-value policies

/**
 * @param {string} name
 * @param {string} defaultValue
 */
function staticHeader(name, defaultValue) {
  return (/** @type {StaticHeaderOption} */ options) => {
    if (options === false) {
      return null;
    }
    if (options === true || options === undefined) {
      return { name, value: defaultValue };
    }
    if (isString(options)) {
      assertPrintableAscii(options, `${name} value`);
      return { name, value: options };
    }
    if (isObject(options) && isString(options.value)) {
      assertPrintableAscii(options.value, `${name} value`);
      return { name, value: options.value };
    }
    throw invalidArgument(`${name} option must be true / false / a string / { value: string }`);
  };
}

export const buildContentTypeOptions = staticHeader('X-Content-Type-Options', 'nosniff');
export const buildDnsPrefetchControl = staticHeader('X-DNS-Prefetch-Control', 'off');
export const buildDownloadOptions = staticHeader('X-Download-Options', 'noopen');
export const buildPermittedCrossDomain = staticHeader('X-Permitted-Cross-Domain-Policies', 'none');
export const buildOriginAgentCluster = staticHeader('Origin-Agent-Cluster', '?1');
// Legacy X-XSS-Protection is set to `0` to disable the buggy IE/Edge/Safari
// heuristics — modern browsers rely on CSP instead.
export const buildXssProtection = staticHeader('X-XSS-Protection', '0');
export const buildCoop = staticHeader('Cross-Origin-Opener-Policy', 'same-origin');
export const buildCoep = staticHeader('Cross-Origin-Embedder-Policy', 'require-corp');
export const buildCorp = staticHeader('Cross-Origin-Resource-Policy', 'same-origin');
export const buildReferrerPolicy = staticHeader('Referrer-Policy', 'no-referrer');

// X-Frame-Options
//
// Only DENY and SAMEORIGIN are supported by modern browsers. ALLOW-FROM was
// deprecated in favor of CSP's frame-ancestors directive — reject it here
// so users don't ship a header that browsers ignore.

const XFO_VALUES = new Set(['DENY', 'SAMEORIGIN']);

/**
 * @param {boolean | FrameguardOptions} [options]
 */
export function buildFrameguard(options) {
  if (options === false) {
    return null;
  }
  if (options === true || options === undefined) {
    return { name: 'X-Frame-Options', value: 'DENY' };
  }
  const action = isString(options) ? options : options?.action;
  if (!isString(action)) {
    throw invalidArgument("frameguard option must be a string or { action: 'DENY' | 'SAMEORIGIN' }");
  }
  const normalized = action.toUpperCase();
  if (!XFO_VALUES.has(normalized)) {
    throw invalidArgument(
      `frameguard.action must be 'DENY' or 'SAMEORIGIN'; got '${action}'. Use CSP frame-ancestors for allow-lists.`,
    );
  }
  return { name: 'X-Frame-Options', value: normalized };
}

// Permissions-Policy
//
// Modern replacement for Feature-Policy. Serialized as
// `feature=(self "https://x.com"), feature2=()`. We accept a { feature:
// [origins] } object. An empty array disables the feature entirely.

/**
 * @param {boolean | PermissionsPolicyOptions} [options]
 */
export function buildPermissionsPolicy(options) {
  if (options === false || options === undefined) {
    return null;
  }
  if (options === true) {
    // Sensible-locked-down defaults: disable everything commonly abused.
    return {
      name: 'Permissions-Policy',
      value: [
        'accelerometer=()',
        'camera=()',
        'geolocation=()',
        'gyroscope=()',
        'magnetometer=()',
        'microphone=()',
        'payment=()',
        'usb=()',
      ].join(', '),
    };
  }
  const features = /** @type {Record<string, unknown>} */ (options.features ?? options);
  if (typeof features !== 'object' || features === null) {
    throw invalidArgument('permissionsPolicy must be true / false / { feature: [origins] }');
  }
  const parts = [];
  for (const [feature, allowlist] of Object.entries(features)) {
    if (!isArray(allowlist)) {
      throw invalidArgument(
        `permissionsPolicy feature '${feature}' allowlist must be an array; got ${typeof allowlist}`,
      );
    }
    const wire = kebab(feature);
    if (!FEATURE_NAME.test(wire)) {
      throw invalidArgument(`permissionsPolicy feature name ${JSON.stringify(wire)} must match ${FEATURE_NAME}`);
    }
    const serialized = allowlist
      .map(origin => {
        if (!isNonEmptyString(origin) || UNSAFE_ORIGIN_CHARS.test(origin)) {
          throw invalidArgument(
            `permissionsPolicy feature '${wire}' has an invalid origin: ${JSON.stringify(origin)} (visible ASCII, no quotes, backslashes, commas or semicolons)`,
          );
        }
        if (origin === 'self' || origin === '*') {
          return origin;
        }
        // Origins are quoted, keywords like `self` are bare.
        return `"${origin}"`;
      })
      .join(' ');
    parts.push(`${wire}=(${serialized})`);
  }
  return { name: 'Permissions-Policy', value: parts.join(', ') };
}
