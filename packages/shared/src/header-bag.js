/**
 * The free-form `options.header` bag of jws, jwt and jwe: extra protected
 * header parameters a caller passes through. One merge for the three
 * packages, so the bag is read the same way everywhere:
 *
 *   - it must be an object when set (`null` / `undefined` mean "none");
 *   - only its own enumerable keys are copied;
 *   - an own `__proto__` member (what `JSON.parse` produces) is refused, as
 *     copying it would replace the prototype of the header object;
 *   - names with a dedicated option or set by the library (the package's
 *     `reserved` list) are refused, so the bag cannot bypass their checks;
 *   - `typ`, `kid` and `cty` must be strings (RFC 7515 §4.1.4, §4.1.9,
 *     §4.1.10).
 */

import { isObject } from './predicates.js';

/** Header members RFC 7515 defines as strings. */
const STRING_MEMBERS = new Set(['typ', 'kid', 'cty']);

/**
 * @typedef {new (code: any, message: string) => Error} ErrorClass
 */

/**
 * @param {ErrorClass} ErrorClass
 * @param {{ INVALID_ARGUMENT: string, INVALID_HEADER: string }} ErrorCode
 * @param {Iterable<string>} reserved  Names the bag may not carry.
 */
export function makeMergeHeaderBag(ErrorClass, ErrorCode, reserved) {
  const reservedNames = new Set(reserved);
  /**
   * Copy the bag's members into `target` and return it.
   *
   * @param {Record<string, unknown>} target
   * @param {unknown} bag
   * @param {string} fnName  Calling function, for the message prefix
   * @returns {Record<string, unknown>}
   */
  return function mergeHeaderBag(target, bag, fnName) {
    if (bag === undefined || bag === null) {
      return target;
    }
    if (!isObject(bag)) {
      throw new ErrorClass(ErrorCode.INVALID_ARGUMENT, `${fnName}: options.header must be an object`);
    }
    for (const name of Object.keys(bag)) {
      if (name === '__proto__') {
        throw new ErrorClass(ErrorCode.INVALID_HEADER, `${fnName}: options.header must not carry a "__proto__" member`);
      }
      if (reservedNames.has(name)) {
        throw new ErrorClass(
          ErrorCode.INVALID_HEADER,
          `${fnName}: "${name}" is set through its dedicated option, not options.header`,
        );
      }
      const value = bag[name];
      assertHeaderString(ErrorClass, ErrorCode, name, value, fnName);
      target[name] = value;
    }
    return target;
  };
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {{ INVALID_HEADER: string }} ErrorCode
 */
export function makeAssertHeaderString(ErrorClass, ErrorCode) {
  /**
   * Refuse a non-string `typ` / `kid` / `cty` given as a top-level option.
   *
   * @param {string} name
   * @param {unknown} value
   * @param {string} fnName
   */
  return function assertHeaderStringOption(name, value, fnName) {
    if (value !== undefined) {
      assertHeaderString(ErrorClass, ErrorCode, name, value, fnName);
    }
  };
}

/**
 * @param {ErrorClass} ErrorClass
 * @param {{ INVALID_HEADER: string }} ErrorCode
 * @param {string} name
 * @param {unknown} value
 * @param {string} fnName
 */
function assertHeaderString(ErrorClass, ErrorCode, name, value, fnName) {
  if (STRING_MEMBERS.has(name) && typeof value !== 'string') {
    throw new ErrorClass(ErrorCode.INVALID_HEADER, `${fnName}: header "${name}" must be a string`);
  }
}
