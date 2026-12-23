/**
 * Imperative single-argument guard helpers — the everyday
 * `assertPositiveInt(x, 'name')` shape used at API boundaries.
 * Companion to the compound schema builder in
 * `@exortek/shared/validate`: **schema** for whole options objects,
 * **asserts** for one-liner argument guards at the call site.
 *
 * Every guard is exported as a `make…` **factory** taking the binding
 * package's `wrap` and returning the guard itself. A package binds the
 * guards it calls once, in its `internal/guards.js`, so every argument
 * failure throws that package's error class — `err instanceof
 * CryptoError` holds, and users see at a glance which package raised it.
 *
 *   // packages/<pkg>/src/internal/guards.js
 *   import { makeAssertString, makeInvalidArgument } from '@exortek/shared/asserts';
 *   import { CryptoError, ErrorCode } from '../errors.js';
 *
 *   const wrap = (message, extra) => new CryptoError(ErrorCode.INVALID_ARGUMENT, message, extra);
 *
 *   export const assertString = makeAssertString(wrap);
 *   export const invalidArgument = makeInvalidArgument(wrap);
 *
 * Importing each factory by name is what makes the module
 * tree-shakeable. An earlier version handed back one object carrying
 * every guard, so all of them shipped in every package's bundle no
 * matter how few were used — `assertBoolean` reached fifteen published
 * packages without a single call site. Import what you call.
 *
 * **Path naming convention** (used as the `name` argument):
 *
 *   `<publicFunction>[.options|.config][.<field>]`
 *
 *   - `assertString(name, 'createUser.name')`            — top-level arg
 *   - `assertPositiveInt(n, 'scrypt.options.r')`         — nested option
 *   - `assertBytesOrString(pwd, 'pepper.wrap.password')` — method arg
 *
 * Keep the path short: the emitted error is `"<name> must be <desc>"`,
 * so a stack-line grep already tells the caller which function fired.
 * Reserve `hint` for actionable follow-ups ("pass the bytes returned by
 * encryptSymmetric()"), not for restating the field.
 */

import { parseDuration } from './duration.js';
import { isObject, isBytes } from './predicates.js';

/**
 * @typedef {{ cause?: unknown }} WrapExtra
 *   Extra options forwarded to the wrap function, so `invalidArgument`
 *   sites that catch an underlying error can preserve the `cause` chain
 *   without falling back to a raw `new PackageError(...)`.
 *
 * @typedef {(message: string, extra?: WrapExtra) => Error} WrapFn
 *   Constructs (never throws) the binding package's error, e.g.
 *   `(m, { cause } = {}) => new CryptoError(ErrorCode.INVALID_ARGUMENT, m, { cause })`.
 *
 * @typedef {{ hint?: string }} AssertOptions
 *   `hint` is appended to the message after an em-dash — use it for
 *   actionable guidance ("pass the exact bytes returned by …").
 *
 * @typedef {{ safeParse: (input: unknown, path?: string) => { ok: true, value: unknown } | { ok: false, errors: string[] } }} ParseableSchema
 *
 * @typedef {(wrap: WrapFn) => (value: unknown, name: string, opts?: any) => void} GuardFactory
 */

/**
 * The wrap a factory uses when its caller passes none.
 *
 * @type {WrapFn}
 */
export const defaultWrap = message => new TypeError(message);

/**
 * Build the failure message. `description` completes the sentence
 * `"<name> must be <description>"`; `hint` (optional) follows an em-dash.
 *
 * @param {string} name
 * @param {string} description
 * @param {string} [hint]
 * @returns {string}
 */
function message(name, description, hint) {
  return `${name} must be ${description}${hint ? ` — ${hint}` : ''}`;
}

/**
 * Shape a guard factory that fails whenever `predicate` returns false.
 *
 * @param {(value: unknown, opts?: any) => boolean} predicate
 * @param {string | ((opts?: any) => string)} description
 * @returns {GuardFactory}
 */
function guard(predicate, description) {
  return wrap => (/** @type {unknown} */ value, /** @type {string} */ name, /** @type {any} */ opts) => {
    if (!predicate(value, opts)) {
      const desc = typeof description === 'function' ? description(opts) : description;
      throw wrap(message(name, desc, opts?.hint));
    }
  };
}

/**
 * Assert that `value` is a non-empty array of strings.
 */
export const makeAssertStringArray = guard(
  v => Array.isArray(v) && v.length > 0 && v.every(item => typeof item === 'string'),
  'a non-empty string[]',
);

/**
 * Assert that `store` is an object exposing every method in `methods`.
 *
 * @type {(wrap: WrapFn) => (store: unknown, name: string, methods: readonly string[], opts?: AssertOptions) => void}
 */
export const makeAssertStore = wrap => (store, name, methods, opts) => {
  if (!isObject(store) || !methods.every(m => typeof (/** @type {any} */ (store)[m]) === 'function')) {
    throw wrap(message(name, `an object with ${methods.join(' / ')} methods`, opts?.hint));
  }
};

/**
 * Parse a duration (`'15m'`, or a number of milliseconds) that must be
 * positive, and return it in milliseconds.
 *
 * @type {(wrap: WrapFn) => (input: unknown, name: string) => number}
 */
export const makeParseDuration = wrap => (input, name) => {
  let ms;
  try {
    ms = parseDuration(/** @type {string | number} */ (input));
  } catch (err) {
    throw wrap(`${name}: ${/** @type {Error} */ (err).message}`, { cause: err });
  }
  if (!Number.isFinite(ms) || ms <= 0) {
    throw wrap(`${name} must resolve to a positive duration; got ${ms}ms`);
  }
  return ms;
};

const ENCODINGS = new Set(['hex', 'base64', 'base64url']);

/**
 * Construct (not throw) the bound error with a free-form message — for
 * `throw invalidArgument('…')` sites that don't fit the `X must be Y`
 * shape (canonicalisation errors, cross-field constraint failures). Pass
 * `{ cause }` when the failure was triggered by an underlying throw whose
 * chain matters (e.g. `JSON.stringify` on a bigint).
 *
 * @type {(wrap: WrapFn) => (msg: string, extra?: WrapExtra) => Error}
 */
export const makeInvalidArgument = wrap => (msg, extra) => wrap(msg, extra);

/**
 * Validate `input` against a `@exortek/shared/validate` schema; failures
 * throw the bound error carrying every collected message. The bridge that
 * keeps schema validation on the package's own error surface.
 *
 * @type {(wrap: WrapFn) => (schema: ParseableSchema, input: unknown, path?: string) => unknown}
 */
export const makeParse =
  wrap =>
  (schema, input, path = 'options') => {
    const r = schema.safeParse(input, path);
    if (!r.ok) {
      throw wrap(r.errors.join('; '));
    }
    return r.value;
  };

/** Assert that `value` is a non-negative safe integer (`0, 1, 2, …`). */
export const makeAssertNonNegativeInt = guard(
  v => Number.isSafeInteger(v) && /** @type {number} */ (v) >= 0,
  'a non-negative safe integer',
);

/** Assert that `value` is a strictly positive safe integer (`1, 2, 3, …`). */
export const makeAssertPositiveInt = guard(
  v => Number.isSafeInteger(v) && /** @type {number} */ (v) > 0,
  'a positive integer',
);

/**
 * Assert that `value` fits in a 48-bit unsigned integer (`0 … 2^48 − 1`).
 * Used for Unix millisecond timestamps in UUID v7 / ULID.
 */
export const makeAssertUint48 = guard(
  v => Number.isSafeInteger(v) && /** @type {number} */ (v) >= 0 && /** @type {number} */ (v) <= 0xffffffffffff,
  'a non-negative safe integer ≤ 2^48 − 1 (Unix ms since epoch)',
);

/** Assert that `value` is a string (may be empty). */
export const makeAssertString = guard(v => typeof v === 'string', 'a string');

/** Assert that `value` is a non-empty string. */
export const makeAssertNonEmptyString = guard(v => typeof v === 'string' && v.length > 0, 'a non-empty string');

/** Assert that `value` is either `undefined` or a string (may be empty). */
export const makeAssertOptionalString = guard(v => v === undefined || typeof v === 'string', 'a string when provided');

/** Assert that `value` is either `undefined` or a non-empty string. */
export const makeAssertOptionalNonEmptyString = guard(
  v => v === undefined || (typeof v === 'string' && v.length > 0),
  'a non-empty string when provided',
);

/** Assert that `value` is a boolean. */
export const makeAssertBoolean = guard(v => typeof v === 'boolean', 'a boolean');

/** Assert that `value` is a function. */
export const makeAssertFunction = guard(v => typeof v === 'function', 'a function');

/**
 * Assert that `value` is a plain object (not `null`, not an array, not a
 * primitive).
 */
export const makeAssertObject = guard(isObject, 'an object');

/**
 * Assert that `value` is either `undefined` or a plain object — the
 * "optional options object" pattern.
 */
export const makeAssertOptionalObject = guard(v => v === undefined || isObject(v), 'an object');

/**
 * Assert that an options argument is `undefined` or a plain object whose
 * own keys are all in `known`. Without it a misspelt option — `prefix`
 * for `keyPrefix` — falls back to its default without a word. The error
 * names the unknown key and lists the valid ones.
 *
 * @type {(wrap: WrapFn) => (options: unknown, name: string, known: readonly string[]) => void}
 */
export const makeAssertKnownOptions = wrap => (options, name, known) => {
  if (options === undefined) {
    return;
  }
  if (!isObject(options)) {
    throw wrap(`${name} must be an object`);
  }
  for (const key of Object.keys(options)) {
    if (!known.includes(key)) {
      throw wrap(`${name} has an unknown option '${key}'; expected one of: ${known.join(', ')}`);
    }
  }
};

/**
 * Assert that `value` is a byte buffer (`Buffer` or `Uint8Array`) —
 * strings are NOT accepted. For already-encoded material where a string
 * would be ambiguous (ciphertext, signatures, raw key bytes).
 */
export const makeAssertBytes = guard(isBytes, 'a Buffer or Uint8Array');

/** Assert that `value` is either a string or a byte buffer. */
export const makeAssertBytesOrString = guard(v => typeof v === 'string' || isBytes(v), 'a string or Buffer');

/**
 * Assert that `encoding` is one of the accepted output/input encodings.
 * Pass `allowBuffer: false` where a `Buffer` output makes no sense
 * (verifying a string signature, decoding a token payload).
 */
export const makeAssertEncoding = guard(
  (value, opts) =>
    (typeof value === 'string' && ENCODINGS.has(value)) || (opts?.allowBuffer !== false && value === 'buffer'),
  opts =>
    opts?.allowBuffer !== false ? "'hex', 'base64', 'base64url', or 'buffer'" : "'hex', 'base64', or 'base64url'",
);
