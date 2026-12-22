import { OtpError, ErrorCode } from './internal/errors.js';
import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';
import { isInteger, isString, isUndefined } from '@exortek/shared/predicates';
import { isDigits, isPeriod, SUPPORTED_ALGORITHMS } from './internal/params.js';

// Google's Key URI Format (the de facto QR standard used by every
// mainstream 2FA app) only lists SHA1 / SHA256 / SHA512. SHA224 and
// SHA384 work at the HMAC layer but no Authenticator app will parse
// them from a QR — refuse them here so a caller can't accidentally
// mint an unusable enrollment code.
const BASE32_SECRET = /^[A-Za-z2-7]+$/;

const URI_SUPPORTED_ALGORITHMS = new Set(['SHA1', 'SHA256', 'SHA512']);

/**
 * @typedef {'totp' | 'hotp'} ProvisioningType
 */

/**
 * @typedef {object} ProvisioningOptions
 * @property {string} label
 *   Account identifier — typically the user's email or username.
 *   Rendered in the Authenticator app's list.
 * @property {string} secret
 *   Base32-encoded secret. Do NOT pass the raw Buffer.
 * @property {string} [issuer]
 *   Your app name. Shows above the account label in the app UI and
 *   is duplicated into the label per the Google Authenticator
 *   Key URI Format recommendation.
 * @property {ProvisioningType} [type='totp']
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 * @property {number} [period=30]                   TOTP only.
 * @property {number} [counter]                     HOTP only — required for hotp type.
 * @property {'SHA1' | 'SHA256' | 'SHA512'} [algorithm='SHA1']
 */

/**
 * Build an `otpauth://` provisioning URI — the string you render as a
 * QR code on the enrollment screen. Compatible with Google
 * Authenticator, Authy, 1Password, Bitwarden, Yubico Authenticator,
 * Aegis, and every other mainstream 2FA app.
 *
 * The format is documented at:
 *   https://github.com/google/google-authenticator/wiki/Key-Uri-Format
 *
 * @param {ProvisioningOptions} options
 * @returns {string}
 */
export function provisioningUri(options) {
  assertObject(options, 'provisioningUri.options');
  const type = options.type ?? 'totp';
  if (type !== 'totp' && type !== 'hotp') {
    throw invalidArgument(`provisioningUri.options.type must be 'totp' or 'hotp'; got '${type}'`);
  }
  assertNonEmptyString(options.label, 'provisioningUri.options.label');
  assertNonEmptyString(options.secret, 'provisioningUri.options.secret', { hint: 'base32 string' });
  if (type === 'hotp' && (!isInteger(options.counter) || options.counter < 0)) {
    throw invalidArgument('provisioningUri.options.counter must be an integer >= 0 when type is hotp');
  }
  // The Key URI Format uses ':' to split "Issuer:Account", so a ':' in either
  // part lets an attacker-chosen account name pose as another issuer.
  if (options.label.includes(':')) {
    throw invalidArgument("provisioningUri.options.label must not contain ':'");
  }
  if (!isUndefined(options.issuer)) {
    assertNonEmptyString(options.issuer, 'provisioningUri.options.issuer');
    if (/** @type {string} */ (options.issuer).includes(':')) {
      throw invalidArgument("provisioningUri.options.issuer must not contain ':'");
    }
  }
  if (!isUndefined(options.digits) && !isDigits(options.digits)) {
    throw invalidArgument('provisioningUri.options.digits must be an integer from 6 to 10');
  }
  if (!isUndefined(options.period) && !isPeriod(options.period)) {
    throw invalidArgument('provisioningUri.options.period must be an integer from 1 to 3600');
  }
  if (options.algorithm && !URI_SUPPORTED_ALGORITHMS.has(options.algorithm)) {
    throw new OtpError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `provisioningUri: algorithm '${options.algorithm}' is not in Google's Key URI Format spec (SHA1 / SHA256 / SHA512). No Authenticator app will parse a QR with this value. Use SHA1 for maximum compatibility; SHA256 and SHA512 work in Authy / 1Password / Bitwarden / Aegis but NOT stock Google Authenticator pre-2023 (SHA512 still unsupported).`,
    );
  }

  // Per Google's Key URI Format, when both an `issuer=` parameter and
  // an "Issuer:Account" label are present, apps SHOULD prefer the
  // parameter — but historic apps rely on the label prefix. So we
  // always emit both when an issuer is given.
  const label = options.issuer
    ? `${encodeURIComponent(options.issuer)}:${encodeURIComponent(options.label)}`
    : encodeURIComponent(options.label);

  // Built by hand: URLSearchParams encodes a space as '+', which several
  // authenticator apps show literally (RFC 3986 wants %20).
  const params = [];
  // Strip padding for max compatibility — some scanners choke on `=`.
  // Linear scan, not `/=+$/` (which backtracks O(n^2) on hostile input).
  const secret = options.secret;
  let secEnd = secret.length;
  while (secEnd > 0 && secret.charCodeAt(secEnd - 1) === 0x3d /* '=' */) {
    secEnd -= 1;
  }
  const bareSecret = secEnd === secret.length ? secret : secret.slice(0, secEnd);
  if (!BASE32_SECRET.test(bareSecret)) {
    throw invalidArgument('provisioningUri.options.secret must be a base32 string (A-Z, 2-7)');
  }
  params.push(`secret=${bareSecret}`);
  if (options.issuer) {
    params.push(`issuer=${encodeURIComponent(options.issuer)}`);
  }
  if (options.algorithm && options.algorithm !== 'SHA1') {
    params.push(`algorithm=${options.algorithm}`);
  }
  if (options.digits && options.digits !== 6) {
    params.push(`digits=${options.digits}`);
  }
  if (type === 'totp' && options.period && options.period !== 30) {
    params.push(`period=${options.period}`);
  }
  if (type === 'hotp') {
    params.push(`counter=${options.counter}`);
  }

  return `otpauth://${type}/${label}?${params.join('&')}`;
}

// `parseInt` would read '6abc' as 6 and '30.5' as 30. Anything that is not a
// plain run of digits comes back as NaN, which every range check refuses.
function parseInteger(/** @type {string | null} */ raw) {
  if (!raw) {
    return undefined;
  }
  return /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
}

/**
 * @typedef {object} ParsedProvisioning
 * @property {'totp' | 'hotp'} type
 * @property {string} label            The account identifier — the
 *                                     "Issuer:" prefix (if any) is stripped.
 * @property {string} secret           Base32, unpadded — pass straight into `totp` / `hotp`.
 * @property {string | undefined} issuer
 * @property {6 | 7 | 8 | 9 | 10 | undefined} digits
 * @property {number | undefined} period    TOTP only.
 * @property {number | undefined} counter   HOTP only.
 * @property {'SHA1' | 'SHA224' | 'SHA256' | 'SHA384' | 'SHA512' | undefined} algorithm
 */

/**
 * Parse an `otpauth://` provisioning URI back into its parts — the
 * inverse of {@link provisioningUri}. Handy for migration flows where
 * you decode a QR the user scanned from another app.
 *
 * Returns `null` for anything that isn't a well-formed provisioning URI,
 * including an `algorithm`, `digits`, `period` or `counter` that
 * {@link provisioningUri}, `hotp` or `totp` would refuse. Never throws on
 * malformed input.
 *
 *   const info = parseProvisioningUri(qrPayload)
 *   if (!info) return res.status(400).end('invalid QR')
 *   await db.users.upsert(userId, { secret: info.secret })
 *
 * @param {unknown} input
 * @returns {ParsedProvisioning | null}
 */
export function parseProvisioningUri(input) {
  if (!isString(input) || input.length === 0) {
    return null;
  }
  let url;
  try {
    url = new URL(input);
  } catch {
    return null;
  }
  if (url.protocol !== 'otpauth:') {
    return null;
  }
  // WHATWG URL parses `otpauth://totp/Issuer:user` with `totp` as the
  // host and `/Issuer:user` as the pathname.
  const type = url.hostname.toLowerCase();
  if (type !== 'totp' && type !== 'hotp') {
    return null;
  }

  // Pathname always starts with '/'. The label may itself be URL-encoded.
  const rawPath = url.pathname.slice(1);
  if (!rawPath) {
    return null;
  }
  let labelSegment;
  try {
    labelSegment = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  // Split off an "Issuer:" prefix, if present.
  const colon = labelSegment.indexOf(':');
  const labelIssuer = colon > 0 ? labelSegment.slice(0, colon).trim() : undefined;
  const label = colon > 0 ? labelSegment.slice(colon + 1).trim() : labelSegment.trim();
  if (!label) {
    return null;
  }

  const params = url.searchParams;
  const secret = (params.get('secret') ?? '').replace(/\s+/g, '');
  if (!secret) {
    return null;
  }
  const issuerParam = params.get('issuer') ?? undefined;
  // Prefer the query-parameter issuer per the Key URI Format spec —
  // fall back to the label prefix. Both are lenient inputs, so we trust
  // whichever showed up.
  const issuer = issuerParam || labelIssuer;

  const algorithmRaw = params.get('algorithm');
  const algorithm = algorithmRaw ? algorithmRaw.toUpperCase() : undefined;

  const digits = parseInteger(params.get('digits'));
  const period = parseInteger(params.get('period'));
  const counter = parseInteger(params.get('counter'));

  if (
    (algorithm !== undefined && !SUPPORTED_ALGORITHMS.has(algorithm)) ||
    (digits !== undefined && !isDigits(digits)) ||
    (period !== undefined && !isPeriod(period)) ||
    (counter !== undefined && !Number.isSafeInteger(counter))
  ) {
    return null;
  }

  // HOTP MUST carry a counter; without one the QR is unusable.
  if (type === 'hotp' && counter === undefined) {
    return null;
  }

  return {
    type,
    label,
    secret,
    issuer,
    algorithm: /** @type {ParsedProvisioning['algorithm']} */ (algorithm),
    digits: /** @type {ParsedProvisioning['digits']} */ (digits),
    period,
    counter,
  };
}
