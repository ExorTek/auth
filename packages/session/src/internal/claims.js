/**
 * Session claims are stored as JSON by the Redis store and as a structured
 * clone by the memory store. Normalising them through JSON on the way in
 * makes both stores hold, and give back, the same data, and refuses up
 * front what one of them would mangle or fail on.
 */

import { isArray, isObject } from '@exortek/shared/predicates';

import { invalidArgument } from './guards.js';

export const DEFAULT_MAX_CLAIMS_BYTES = 16 * 1024;

/**
 * Whether `value` is JSON data: plain objects and arrays of strings, finite
 * numbers, booleans and null. A `Date` is accepted and stored as its ISO
 * string; an `undefined` property is dropped, as JSON does.
 *
 * @param {unknown} value
 * @returns {boolean}
 */
function isJsonData(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return true;
  }
  if (typeof value === 'number') {
    return Number.isFinite(value);
  }
  if (value instanceof Date) {
    return Number.isFinite(value.getTime());
  }
  if (isArray(value)) {
    return value.every(isJsonData);
  }
  if (isObject(value)) {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      return false;
    }
    return Object.values(value).every(item => item === undefined || isJsonData(item));
  }
  return false;
}

/**
 * @param {unknown} claims
 * @param {string} path      Name of the argument, for the error message.
 * @param {number} maxBytes
 * @returns {Record<string, unknown>}  The claims as they will be stored.
 */
export function normalizeClaims(claims, path, maxBytes) {
  if (!isObject(claims) || isArray(claims)) {
    throw invalidArgument(`${path} must be a plain object`);
  }
  let json;
  try {
    if (!isJsonData(claims)) {
      throw invalidArgument(
        `${path} must be JSON data (plain objects, arrays, strings, finite numbers, booleans, null, Date)`,
      );
    }
    json = JSON.stringify(claims);
  } catch (err) {
    if (err instanceof RangeError) {
      throw invalidArgument(`${path} is nested too deeply`, { cause: err });
    }
    throw err;
  }
  const bytes = Buffer.byteLength(json);
  if (bytes > maxBytes) {
    throw invalidArgument(`${path} is ${bytes} bytes as JSON; the limit is maxClaimsBytes (${maxBytes})`);
  }
  return JSON.parse(json);
}
