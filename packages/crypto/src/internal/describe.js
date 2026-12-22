import { isBoolean, isBuffer, isObject, isString } from '@exortek/shared/predicates';

/**
 * Cheap describe helper for arguments in error messages.
 *
 * @param {unknown} v
 * @returns {string}
 */
export function describeValue(v) {
  if (v === null || v === undefined) {
    return String(v);
  }
  if (isString(v)) {
    return `a string of length ${v.length}`;
  }
  // Bare typeof for number: isNumber rejects NaN, but describeValue must be
  // able to name a NaN in a diagnostic ("number NaN") instead of falling
  // through to the generic constructor-name fallback.
  if (typeof v === 'number' || isBoolean(v)) {
    return `${typeof v} ${v}`;
  }
  if (isBuffer(v)) {
    return `Buffer of length ${v.length}`;
  }
  if (v instanceof Uint8Array) {
    return `Uint8Array of length ${v.length}`;
  }
  return isObject(v) ? (v.constructor?.name ?? 'object') : typeof v;
}
