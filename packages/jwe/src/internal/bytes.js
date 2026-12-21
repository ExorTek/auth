import { toBuffer } from '@exortek/shared/bytes';
import { JweError, ErrorCode } from './errors.js';

const EMPTY = Buffer.alloc(0);

/**
 * Coerce an optional string / Buffer / Uint8Array input into a Buffer.
 * `undefined` and `null` give an empty buffer.
 *
 * @param {unknown} value
 * @param {string} name  Option label for the error message
 * @returns {Buffer}
 */
export function optionalBytes(value, name) {
  if (value === undefined || value === null) {
    return EMPTY;
  }
  try {
    return toBuffer(value, name);
  } catch (cause) {
    throw new JweError(ErrorCode.INVALID_ARGUMENT, `${name} must be a string, Buffer, or Uint8Array.`, { cause });
  }
}
