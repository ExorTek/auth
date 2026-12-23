/**
 * Related Origin Requests (WebAuthn L3 §5.11): one RP ID used from several
 * domains. The browser fetches `https://<rpId>/.well-known/webauthn` and lets a
 * listed origin use that RP ID. On the server you then pass the same origins to
 * `finish` as `expectedOrigin`, with `expectedRpId` unchanged.
 *
 * Browsers only have to support 5 distinct registrable domain labels
 * (`example` in `example.de`), so keep the list short.
 */

import { invalidArgument } from '../internal/guards.js';
import { isString, isArray, isObject } from '@exortek/shared/predicates';

/** @param {string} value */
function parseUrl(value) {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

/**
 * @param {unknown} origins
 * @param {string} name
 * @returns {string[]}  validated, without duplicates
 */
function httpsOrigins(origins, name) {
  if (!isArray(origins) || origins.length === 0) {
    throw invalidArgument(`${name} must be a non-empty array`);
  }
  for (const origin of /** @type {unknown[]} */ (origins)) {
    const url = isString(origin) ? parseUrl(/** @type {string} */ (origin)) : null;
    // `url.origin` is the canonical spelling: no path, lower-case host.
    if (url === null || url.protocol !== 'https:' || url.origin !== origin || url.hostname.includes('*')) {
      throw invalidArgument(`${name} entries must be https origins like "https://example.de" (got "${origin}")`);
    }
  }
  return [...new Set(/** @type {string[]} */ (origins))];
}

/**
 * The JSON to serve, with `Content-Type: application/json`, at
 * `https://<rpId>/.well-known/webauthn`.
 *
 * @param {{ origins: string[] }} options  origins other than the RP ID's own that may use it
 * @returns {{ origins: string[] }}
 */
export function wellKnown(options) {
  if (!isObject(options)) {
    throw invalidArgument('relatedOrigins.wellKnown: options object required');
  }
  return { origins: httpsOrigins(options.origins, 'relatedOrigins.wellKnown.origins') };
}

/**
 * Startup check that every origin you will accept belongs to the RP ID: its
 * host is the RP ID or a subdomain of it, or it is one of your related
 * origins. Native app origins (`android:…`) are not URLs of a domain; leave
 * them out of the list you pass here.
 *
 * @param {object} options
 * @param {string} options.rpId
 * @param {string | string[]} options.expectedOrigin
 * @param {string[]} [options.related]  the list served by {@link wellKnown}
 */
export function assertExpectedOrigins(options) {
  const caller = 'relatedOrigins.assertExpectedOrigins';
  if (!isObject(options) || !isString(options.rpId) || options.rpId.length === 0) {
    throw invalidArgument(`${caller}: rpId is required`);
  }
  const { rpId, expectedOrigin } = options;
  // A single label (`com`) is a public suffix no browser accepts as an RP ID.
  if (!rpId.includes('.') && rpId !== 'localhost') {
    throw invalidArgument(`${caller}: rpId "${rpId}" is not a domain an RP ID can be`);
  }
  if (expectedOrigin instanceof RegExp) {
    throw invalidArgument(`${caller}: a RegExp expectedOrigin cannot be checked here; pass the origins as strings`);
  }
  const related = options.related === undefined ? [] : httpsOrigins(options.related, `${caller}.related`);
  const list = isString(expectedOrigin) ? [expectedOrigin] : expectedOrigin;
  if (!isArray(list) || list.length === 0) {
    throw invalidArgument(`${caller}: expectedOrigin (string or string[]) is required`);
  }
  for (const origin of /** @type {string[]} */ (list)) {
    if (related.includes(origin)) {
      continue;
    }
    const url = isString(origin) ? parseUrl(origin) : null;
    const host = url?.hostname;
    const covered = host === rpId || host?.endsWith(`.${rpId}`);
    // Browsers treat http://localhost as a secure context.
    const secure = url?.protocol === 'https:' || host === 'localhost';
    if (!covered || !secure) {
      throw invalidArgument(`${caller}: origin "${origin}" is not covered by rpId "${rpId}"`);
    }
  }
}
