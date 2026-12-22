/**
 * CBOR decoder — WebAuthn subset of RFC 8949.
 *
 * WebAuthn hands us CBOR in three places: the attestation object
 * (`{ fmt, authData, attStmt }` map), the COSE key inside authData
 * (int-keyed map), and the authenticator extensions map. All three
 * are definite-length maps with int / text keys and byte-string /
 * text-string / int / bool values, plus the occasional nested map.
 *
 * The decoder covers major types 0–5 and 7. Two behaviours are
 * deliberately restrictive:
 *
 *   1. Indefinite-length items (major type "byte length" 31) throw.
 *      WebAuthn does not produce them; accepting them would let an
 *      attestation craft a lopsided stream to confuse downstream
 *      parsers.
 *   2. Tags (major type 6) throw. WebAuthn's CBOR uses no tags at
 *      the outer envelope. Add support here the day a real
 *      authenticator needs it, not before.
 *
 * Returns:
 *
 *   - byte strings  → `Uint8Array`
 *   - text strings  → `string`
 *   - arrays        → `Array`
 *   - maps          → `Map` (COSE keys are negative ints — a plain
 *                     object would stringify them and lose the type)
 *   - unsigned/negative ints in the safe range → `number`
 *   - integers outside `Number.MAX_SAFE_INTEGER` → `bigint`
 *   - `true` / `false` / `null` / `undefined` as themselves
 *   - half / single / double floats → `number`
 */

import { PasskeyError, ErrorCode } from '../errors.js';
import { isBigInt, isInteger } from '@exortek/shared/predicates';

class Cursor {
  /**
   * @param {Uint8Array} bytes
   */
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.items = 0;
  }

  remaining() {
    return this.bytes.byteLength - this.pos;
  }

  need(n) {
    if (this.pos + n > this.bytes.byteLength) {
      throw new PasskeyError(
        ErrorCode.DECODE_ERROR,
        `cbor: unexpected end of input (want ${n} bytes at offset ${this.pos})`,
      );
    }
  }

  readU8() {
    this.need(1);
    return this.bytes[this.pos++];
  }

  readU16() {
    this.need(2);
    const v = this.view.getUint16(this.pos, false);
    this.pos += 2;
    return v;
  }

  readU32() {
    this.need(4);
    const v = this.view.getUint32(this.pos, false);
    this.pos += 4;
    return v;
  }

  readU64() {
    this.need(8);
    const v = this.view.getBigUint64(this.pos, false);
    this.pos += 8;
    return v;
  }

  readF16() {
    this.need(2);
    // IEEE 754 binary16 — implemented inline; no browser Float16Array yet.
    const raw = this.view.getUint16(this.pos, false);
    this.pos += 2;
    const sign = (raw & 0x8000) >> 15;
    const exp = (raw & 0x7c00) >> 10;
    const frac = raw & 0x03ff;
    let value;
    if (exp === 0) {
      value = 2 ** -14 * (frac / 1024);
    } else if (exp === 0x1f) {
      value = frac ? Number.NaN : Infinity;
    } else {
      value = 2 ** (exp - 15) * (1 + frac / 1024);
    }
    return sign ? -value : value;
  }

  readF32() {
    this.need(4);
    const v = this.view.getFloat32(this.pos, false);
    this.pos += 4;
    return v;
  }

  readF64() {
    this.need(8);
    const v = this.view.getFloat64(this.pos, false);
    this.pos += 8;
    return v;
  }

  readBytes(n) {
    this.need(n);
    // Slice into a fresh Uint8Array so downstream mutations don't
    // reach the original attestation buffer.
    const out = this.bytes.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
}

/**
 * Decode the argument portion of a CBOR head — the length or value
 * carried alongside the initial byte. Values 0–23 are inline, 24
 * means a following u8, 25 u16, 26 u32, 27 u64. 28–30 are reserved
 * and 31 is the indefinite-length marker we reject.
 *
 * @param {Cursor} c
 * @param {number} info  low 5 bits of the initial byte
 * @returns {number | bigint}
 */
function readArgument(c, info) {
  if (info < 24) {
    return info;
  }
  if (info === 24) {
    return c.readU8();
  }
  if (info === 25) {
    return c.readU16();
  }
  if (info === 26) {
    return c.readU32();
  }
  if (info === 27) {
    return c.readU64();
  }
  if (info === 31) {
    throw new PasskeyError(ErrorCode.DECODE_ERROR, 'cbor: indefinite-length items are not supported');
  }
  throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: reserved additional-info value ${info}`);
}

/**
 * Read the declared length of a string, array or map. A u64 argument
 * arrives as a `bigint`. RFC 8949 allows a longer-than-needed argument,
 * so a u64 length the remaining input can hold decodes like any other;
 * one it cannot hold is refused before anything is allocated.
 *
 * @param {Cursor} c
 * @param {number} info  low 5 bits of the initial byte
 * @param {string} kind  item name used in the error message
 * @param {bigint} [minBytes]  fewest input bytes one unit of length needs
 * @returns {number}
 */
function readLength(c, info, kind, minBytes = 1n) {
  const len = readArgument(c, info);
  if (isBigInt(len)) {
    if (len * minBytes > BigInt(c.remaining())) {
      throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: ${kind} length ${len} exceeds remaining input`);
    }
    // Bounded by the input size, so it is a safe integer.
    return Number(len);
  }
  return len;
}

/**
 * Coerce a `bigint` that fits in a JS safe integer back to `number`.
 * We produce `bigint` only when the value would otherwise silently
 * lose precision.
 */
function normaliseInt(v) {
  if (isBigInt(v)) {
    if (v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= BigInt(Number.MIN_SAFE_INTEGER)) {
      return Number(v);
    }
    return v;
  }
  return v;
}

// WebAuthn CBOR is shallow: attestationObject → attStmt → x5c array,
// COSE keys, and the extensions map never nest more than a few levels.
// Cap recursion so a hostile stream of nested array/map heads
// (one byte per level) can't overflow the call stack — a cheap DoS
// otherwise, since each `0x81`/`0xa1` head costs the attacker 1 byte
// but us a stack frame.
// `ignoreBOM: true` keeps a leading U+FEFF in the decoded string; the default
// would strip it and make a non-canonical text equal to its plain twin.
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const MAX_DEPTH = 32;

// Total items per decode, and the largest input accepted. Real
// attestation objects are a few hundred bytes to a few KiB.
const MAX_ITEMS = 4096;
const MAX_INPUT_BYTES = 64 * 1024;

/** @param {Uint8Array} bytes @param {string} fn */
function assertInput(bytes, fn) {
  if (!(bytes instanceof Uint8Array)) {
    throw new PasskeyError(ErrorCode.DECODE_ERROR, `${fn}: expected Uint8Array`);
  }
  if (bytes.byteLength > MAX_INPUT_BYTES) {
    throw new PasskeyError(
      ErrorCode.DECODE_ERROR,
      `${fn}: input is ${bytes.byteLength} bytes, over the ${MAX_INPUT_BYTES}-byte limit`,
    );
  }
}

/**
 * @param {Cursor} c
 * @param {number} [depth]
 */
function readItem(c, depth = 0) {
  if (depth > MAX_DEPTH) {
    throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: nesting depth exceeds ${MAX_DEPTH}`);
  }
  c.items += 1;
  if (c.items > MAX_ITEMS) {
    throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: item budget of ${MAX_ITEMS} exceeded`);
  }
  const initial = c.readU8();
  const major = initial >> 5;
  const info = initial & 0x1f;

  if (major === 0) {
    // Unsigned integer.
    return normaliseInt(readArgument(c, info));
  }

  if (major === 1) {
    // Negative integer — value = -1 - argument.
    const arg = readArgument(c, info);
    if (isBigInt(arg)) {
      return normaliseInt(-1n - arg);
    }
    return -1 - arg;
  }

  if (major === 2) {
    // Byte string.
    const len = readLength(c, info, 'byte string');
    return c.readBytes(len);
  }

  if (major === 3) {
    // Text string — decoded strictly (invalid UTF-8 throws).
    const len = readLength(c, info, 'text string');
    const raw = c.readBytes(len);
    try {
      return UTF8.decode(raw);
    } catch {
      throw new PasskeyError(ErrorCode.DECODE_ERROR, 'cbor: text string is not valid UTF-8');
    }
  }

  if (major === 4) {
    // Array.
    const len = readLength(c, info, 'array');
    // Every element takes at least one byte, so a count beyond the
    // remaining input is a lie. Never size anything from the header.
    if (len > c.remaining()) {
      throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: array length ${len} exceeds remaining input`);
    }
    const out = [];
    for (let i = 0; i < len; i += 1) {
      out.push(readItem(c, depth + 1));
    }
    return out;
  }

  if (major === 5) {
    // Map — return as `Map` so int keys survive.
    const len = readLength(c, info, 'map', 2n);
    // A key and a value take at least one byte each.
    if (len * 2 > c.remaining()) {
      throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: map length ${len} exceeds remaining input`);
    }
    const out = new Map();
    for (let i = 0; i < len; i += 1) {
      const key = readItem(c, depth + 1);
      // WebAuthn / COSE only use integer and text keys. Compound or byte-string
      // keys compare by identity in a Map, which would let duplicates through.
      if (typeof key !== 'string' && !isInteger(key) && !isBigInt(key)) {
        throw new PasskeyError(ErrorCode.DECODE_ERROR, 'cbor: map key must be an integer or a text string');
      }
      if (typeof key === 'string' && key.includes('\uFEFF')) {
        throw new PasskeyError(ErrorCode.DECODE_ERROR, 'cbor: map key contains U+FEFF');
      }
      const value = readItem(c, depth + 1);
      if (out.has(key)) {
        // Duplicate keys are legal CBOR but not deterministic — for a
        // security-critical parser we reject rather than silently pick
        // one, matching the RFC 8949 §5.6 "strict decoder" guidance.
        throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: duplicate map key ${String(key)}`);
      }
      out.set(key, value);
    }
    return out;
  }

  if (major === 6) {
    throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: tags (major type 6) are not supported`);
  }

  // Major type 7 — floats + simple values.
  if (info < 20) {
    throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: reserved simple value ${info}`);
  }
  if (info === 20) {
    return false;
  }
  if (info === 21) {
    return true;
  }
  if (info === 22) {
    return null;
  }
  if (info === 23) {
    return undefined;
  }
  if (info === 24) {
    const simple = c.readU8();
    // Simple values 32–255 are unassigned; 0–19 and 32+ are legal
    // slots but WebAuthn never uses them.
    throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: unsupported simple value ${simple}`);
  }
  if (info === 25) {
    return c.readF16();
  }
  if (info === 26) {
    return c.readF32();
  }
  if (info === 27) {
    return c.readF64();
  }
  throw new PasskeyError(ErrorCode.DECODE_ERROR, `cbor: reserved additional-info value ${info} in major type 7`);
}

/**
 * Decode a single top-level CBOR item from `bytes`. Trailing bytes
 * throw — WebAuthn structures are self-contained and any leftover
 * suggests a truncation or injection attempt.
 *
 * @param {Uint8Array} bytes
 * @returns {unknown}
 */
export function decode(bytes) {
  assertInput(bytes, 'cbor.decode');
  const c = new Cursor(bytes);
  const value = readItem(c);
  if (c.pos !== bytes.byteLength) {
    throw new PasskeyError(
      ErrorCode.DECODE_ERROR,
      `cbor: ${bytes.byteLength - c.pos} trailing byte(s) after top-level item`,
    );
  }
  return value;
}

/**
 * Decode one item and report how many bytes it consumed. Used by
 * parsers that read a CBOR blob followed by other data — the
 * authenticator extensions map at the tail of authData is one such
 * spot.
 *
 * @param {Uint8Array} bytes
 * @returns {{ value: unknown, bytesRead: number }}
 */
export function decodeWithLength(bytes) {
  assertInput(bytes, 'cbor.decodeWithLength');
  const c = new Cursor(bytes);
  const value = readItem(c);
  return { value, bytesRead: c.pos };
}
