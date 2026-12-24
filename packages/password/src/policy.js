import { isArray, isBoolean, isNullish, isObject, isString, isUndefined } from '@exortek/shared/predicates';

import { PasswordError, ErrorCode } from './errors.js';
import { strength } from './strength.js';
import { CHAR_CLASSES } from './internal/text.js';
import { isCommonPassword } from './internal/blocklist.js';
import { leetSpellings } from './internal/dictionary.js';
import { invalidArgument } from './internal/guards.js';
import { MAX_PASSWORD_BYTES } from './internal/normalize.js';

/**
 * @typedef {'too-short' | 'too-long' | 'whitespace-only' | 'control-characters' | 'common-password' | 'missing-class' | 'contains-user-info' | 'in-deny-list' | 'below-min-strength'} PolicyViolation
 */

/**
 * @typedef {object} PolicyResult
 * @property {boolean} valid
 * @property {PolicyViolation[]} violations   Empty when `valid === true`.
 * @property {import('./strength.js').StrengthResult} [strength]
 *   Present only when `requireMinScore` was set, so callers avoid the
 *   entropy calc when they don't need it.
 */

/**
 * @typedef {object} PolicyRules
 * @property {number} [minLength=12]
 *   Length in Unicode code points after NFKC normalisation (an emoji is
 *   one, not two). NIST SP 800-63B floor is 8; OWASP prefers 12 for
 *   interactive users.
 * @property {number} [maxLength=1024]
 *   Absolute upper bound, in UTF-8 **bytes** of the normalised password —
 *   the unit `hash()` caps, so a password the policy accepts is one
 *   `hash()` accepts. Memory-hard KDFs turn huge passwords into DoS
 *   surfaces. `minLength` stays a code-point count.
 * @property {boolean} [rejectCommon=true]
 *   Reject common passwords (`common-password`): the bundled 10,000-entry
 *   list, also matched through l33t spellings and with a trailing year,
 *   digits or symbols, and passwords made almost entirely of repeated,
 *   sequential or keyboard-walk characters — the blocklist check NIST
 *   SP 800-63B §5.1.1.2 asks for. Pass `false` to turn it off.
 * @property {Array<'lower' | 'upper' | 'digit' | 'symbol'>} [requireClasses]
 *   Character classes the password MUST contain at least one of. An
 *   unknown class name throws `INVALID_ARGUMENT`.
 *   Prefer just leaning on `requireMinScore` — NIST-2020 explicitly
 *   discourages composition rules because they reduce entropy in
 *   practice — but some regulations still require them.
 * @property {string[]} [denyList]
 *   Strings that MUST NOT appear in the password (case-insensitive
 *   substring match) — company name, product name, common banned
 *   words. Each entry must be a string of at least 3 characters. Common
 *   passwords are covered by `rejectCommon`; pair with `createHibpClient`
 *   (HIBP) for breach data.
 * @property {string[]} [userInfo]
 *   Substrings — typically email, username, first name — that must not
 *   appear in the password, also through l33t spellings (`4l1c3`).
 *   Case-insensitive. `null` / `undefined` entries (a profile field that is
 *   not set) and strings shorter than 3 characters are skipped; other
 *   non-string entries throw `INVALID_ARGUMENT`.
 * @property {0 | 1 | 2 | 3 | 4} [requireMinScore]
 *   If set, the password must score at least this on the coarse
 *   strength meter (0-4). Absent → skip the entropy calc.
 *
 * Every rule is checked before the password: a rule of the wrong type or
 * out of range throws `INVALID_ARGUMENT` rather than being skipped.
 */

/**
 * Validate a candidate password against a set of policy rules. Returns
 * a structured result rather than throwing — callers usually want to
 * render each violation as a form-field error message.
 *
 * @example
 * const result = password.policy(input, {
 *   minLength: 12,
 *   requireClasses: ['lower', 'upper', 'digit'],
 *   denyList: [companyName, product],
 *   userInfo: [user.email, user.firstName],
 *   requireMinScore: 3,
 * })
 * if (!result.valid) return badRequest(result.violations)
 *
 * @param {unknown} password
 * @param {PolicyRules} [rules]
 * @returns {PolicyResult}
 */
export function policy(password, rules = {}) {
  const checked = checkRules(rules);
  if (!isString(password)) {
    return { valid: false, violations: ['too-short'] };
  }
  const { minLength, maxLength } = checked;
  // UTF-8 is never shorter than the UTF-16 length, so this only rejects what
  // the byte check below would, before paying to normalise and scan it.
  if (password.length > maxLength) {
    return { valid: false, violations: ['too-long'] };
  }
  const normalized = password.normalize('NFKC');
  /** @type {PolicyViolation[]} */
  const violations = [];

  if (countCodePoints(normalized) < minLength) {
    violations.push('too-short');
  }
  if (Buffer.byteLength(normalized, 'utf8') > maxLength) {
    violations.push('too-long');
  }
  // A run of spaces is not a secret, and hash() refuses NUL (other hash
  // implementations silently truncate at it); the rest of the C0/C1 range
  // is never typed on purpose.
  if (/^\s+$/u.test(normalized)) {
    violations.push('whitespace-only');
  }
  if (/\p{Cc}/u.test(normalized)) {
    violations.push('control-characters');
  }
  if (checked.rejectCommon && isCommonPassword(normalized)) {
    violations.push('common-password');
  }

  for (const cls of checked.requireClasses) {
    if (!CHAR_CLASSES[cls].re.test(normalized)) {
      violations.push('missing-class');
      break;
    }
  }

  const lower = normalized.toLowerCase();
  if (checked.denyList.some(word => lower.includes(word))) {
    violations.push('in-deny-list');
  }
  if (checked.userInfo.length > 0) {
    const spellings = leetSpellings(lower);
    if (checked.userInfo.some(info => spellings.some(spelling => spelling.includes(info)))) {
      violations.push('contains-user-info');
    }
  }
  let strengthResult;
  const { requireMinScore } = checked;
  if (requireMinScore !== undefined && !violations.includes('too-long')) {
    strengthResult = strength(normalized, { userInfo: checked.userInfo });
    if (strengthResult.score < requireMinScore) {
      violations.push('below-min-strength');
    }
  }

  /** @type {PolicyResult} */
  const out = { valid: violations.length === 0, violations };
  if (strengthResult) {
    out.strength = strengthResult;
  }
  return out;
}

const REQUIRABLE_CLASSES = Object.freeze(['lower', 'upper', 'digit', 'symbol']);
const MIN_NEEDLE_LENGTH = 3;

/** @param {string} s */
function countCodePoints(s) {
  let count = 0;
  for (const _ of s) {
    count++;
  }
  return count;
}

/**
 * @param {unknown} value
 * @param {string} name
 * @param {number} min
 * @param {number} [max]
 * @returns {number}
 */
function intRule(value, name, min, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || /** @type {number} */ (value) < min || /** @type {number} */ (value) > max) {
    throw invalidArgument(`policy.rules.${name} must be an integer in [${min}, ${max}]; got ${JSON.stringify(value)}`);
  }
  return /** @type {number} */ (value);
}

/**
 * Lower-cased needles of at least 3 characters. When `lenient` is true
 * (`userInfo`), `null` / `undefined` entries and strings shorter than 3
 * characters are skipped — matching `strength()`.
 *
 * @param {unknown} list
 * @param {string} name
 * @param {boolean} lenient
 * @returns {string[]}
 */
function needleRule(list, name, lenient) {
  if (isUndefined(list)) {
    return [];
  }
  if (!isArray(list)) {
    throw invalidArgument(`policy.rules.${name} must be an array of strings`);
  }
  /** @type {string[]} */
  const out = [];
  for (const entry of list) {
    if (lenient && isNullish(entry)) {
      continue;
    }
    if (!isString(entry)) {
      throw invalidArgument(
        lenient
          ? `policy.rules.${name} entries must be strings; got ${JSON.stringify(entry)}`
          : `policy.rules.${name} entries must be strings of at least ${MIN_NEEDLE_LENGTH} characters; got ${JSON.stringify(entry)}`,
      );
    }
    if (entry.length < MIN_NEEDLE_LENGTH) {
      if (lenient) {
        continue;
      }
      throw invalidArgument(
        `policy.rules.${name} entries must be strings of at least ${MIN_NEEDLE_LENGTH} characters; got ${JSON.stringify(entry)}`,
      );
    }
    out.push(entry.toLowerCase());
  }
  return out;
}

/**
 * Validate every rule up front: a typo or a value read from the environment
 * must fail loudly, not turn the rule off.
 *
 * @param {unknown} rules
 */
function checkRules(rules) {
  if (!isObject(rules)) {
    throw invalidArgument('policy.rules must be an object');
  }
  const r = /** @type {PolicyRules} */ (rules);
  const minLength = isUndefined(r.minLength) ? 12 : intRule(r.minLength, 'minLength', 0);
  const maxLength = isUndefined(r.maxLength) ? MAX_PASSWORD_BYTES : intRule(r.maxLength, 'maxLength', 1);
  const requireMinScore = isUndefined(r.requireMinScore)
    ? undefined
    : intRule(r.requireMinScore, 'requireMinScore', 0, 4);
  if (!isUndefined(r.rejectCommon) && !isBoolean(r.rejectCommon)) {
    throw invalidArgument('policy.rules.rejectCommon must be a boolean');
  }
  /** @type {Array<'lower' | 'upper' | 'digit' | 'symbol'>} */
  let requireClasses = [];
  if (!isUndefined(r.requireClasses)) {
    if (!isArray(r.requireClasses) || !r.requireClasses.every(cls => REQUIRABLE_CLASSES.includes(cls))) {
      throw invalidArgument(`policy.rules.requireClasses must be an array of ${REQUIRABLE_CLASSES.join(', ')}`);
    }
    requireClasses = r.requireClasses;
  }
  return {
    minLength,
    maxLength,
    requireMinScore,
    rejectCommon: r.rejectCommon !== false,
    requireClasses,
    denyList: needleRule(r.denyList, 'denyList', false),
    userInfo: needleRule(r.userInfo, 'userInfo', true),
  };
}

/**
 * Throw-if-invalid variant. Convenient when you'd otherwise write
 * `if (!result.valid) throw new PasswordError(...)`.
 *
 * @param {unknown} password
 * @param {PolicyRules} [rules]
 * @throws {PasswordError} With `code: POLICY_VIOLATION` and
 *                         `details.violations` listing the failures.
 */
export function assertPolicy(password, rules = {}) {
  const result = policy(password, rules);
  if (!result.valid) {
    throw new PasswordError(ErrorCode.POLICY_VIOLATION, `password policy violated: ${result.violations.join(', ')}`, {
      details: { violations: result.violations, strength: result.strength },
    });
  }
}
