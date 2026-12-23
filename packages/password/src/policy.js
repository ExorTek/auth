import { isArray, isNumber, isString } from '@exortek/shared/predicates';

import { PasswordError, ErrorCode } from './errors.js';
import { strength } from './strength.js';
import { CHAR_CLASSES, containsAny } from './internal/text.js';
import { MAX_PASSWORD_BYTES } from './internal/normalize.js';
import { hasOwnKey } from '@exortek/shared/lookup-own';

/**
 * @typedef {'too-short' | 'too-long' | 'whitespace-only' | 'control-characters' | 'missing-class' | 'contains-user-info' | 'in-deny-list' | 'below-min-strength'} PolicyViolation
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
 *   Character count after Unicode normalization. NIST SP 800-63B floor
 *   is 8; OWASP prefers 12 for interactive users.
 * @property {number} [maxLength=1024]
 *   Absolute upper bound, in UTF-8 **bytes** of the normalised password —
 *   the unit `hash()` caps, so a password the policy accepts is one
 *   `hash()` accepts. Memory-hard KDFs turn huge passwords into DoS
 *   surfaces. `minLength` stays a character count.
 * @property {Array<'lower' | 'upper' | 'digit' | 'symbol'>} [requireClasses]
 *   Character classes the password MUST contain at least one of.
 *   Prefer just leaning on `requireMinScore` — NIST-2020 explicitly
 *   discourages composition rules because they reduce entropy in
 *   practice — but some regulations still require them.
 * @property {string[]} [denyList]
 *   Strings that MUST NOT appear in the password (case-insensitive
 *   substring match) — company name, product name, common banned
 *   words. Common passwords are already covered by
 *   `requireMinScore`; pair with `createHibpClient` (HIBP) for breach data.
 * @property {string[]} [userInfo]
 *   Substrings — typically email, username, first name — that must not
 *   appear in the password. Case-insensitive, min length 3.
 * @property {0 | 1 | 2 | 3 | 4} [requireMinScore]
 *   If set, the password must score at least this on the coarse
 *   strength meter (0-4). Absent → skip the entropy calc.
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
  if (!isString(password)) {
    return { valid: false, violations: ['too-short'] };
  }
  const minLength = rules.minLength ?? 12;
  const maxLength = rules.maxLength ?? MAX_PASSWORD_BYTES;
  // UTF-8 is never shorter than the UTF-16 length, so this only rejects what
  // the byte check below would, before paying to normalise and scan it.
  if (password.length > maxLength) {
    return { valid: false, violations: ['too-long'] };
  }
  const normalized = password.normalize('NFKC');
  /** @type {PolicyViolation[]} */
  const violations = [];

  if (normalized.length < minLength) {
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

  if (isArray(rules.requireClasses) && rules.requireClasses.length > 0) {
    for (const cls of rules.requireClasses) {
      // `other` only feeds the entropy estimate; it is not a requirable class.
      if (
        /** @type {string} */ (cls) === 'other' ||
        !hasOwnKey(CHAR_CLASSES, cls) ||
        !CHAR_CLASSES[cls].re.test(normalized)
      ) {
        violations.push('missing-class');
        break;
      }
    }
  }

  const lower = normalized.toLowerCase();
  if (isArray(rules.denyList) && containsAny(lower, rules.denyList)) {
    violations.push('in-deny-list');
  }
  if (isArray(rules.userInfo) && containsAny(lower, rules.userInfo)) {
    violations.push('contains-user-info');
  }
  let strengthResult;
  if (isNumber(rules.requireMinScore) && !violations.includes('too-long')) {
    strengthResult = strength(normalized, { userInfo: rules.userInfo });
    if (strengthResult.score < rules.requireMinScore) {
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
