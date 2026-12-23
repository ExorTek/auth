import { generateSecret } from './secret.js';
import { provisioningUri } from './uri.js';
import { backupCodes, hashBackupCodes } from './backup.js';
import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';

/**
 * @typedef {object} EnrollOptions
 * @property {string} label
 *   Account identifier — usually the user's email or username.
 *   Rendered in the Authenticator app.
 * @property {string} [issuer]
 *   Your app name. Shows above the account label in the app UI.
 * @property {'totp' | 'hotp'} [type='totp']
 * @property {6 | 7 | 8 | 9 | 10} [digits=6]
 * @property {number} [period=30]                 TOTP only.
 * @property {number} [counter=0]                 HOTP only — starting counter.
 * @property {import('./hotp.js').OtpAlgorithm} [algorithm='SHA1']
 * @property {import('./secret.js').SecretOptions} [secretOptions]
 *   Overrides for the underlying `generateSecret` call — bytes, encoding.
 *   `encoding` must be `'base32'` (default) or `'base32padded'`: the URI
 *   carries the secret as base32.
 * @property {number} [backupCodeCount=10]
 *   Set to `0` to skip generating backup codes.
 * @property {import('./backup.js').BackupCodesOptions} [backupCodeOptions]
 *   Passed straight to `backupCodes` — shape, alphabet, groups.
 * @property {string | Buffer | Uint8Array} [backupCodeSecret]
 *   Server secret (at least 32 bytes). When set, the bundle also carries
 *   `backupCodeHashes` — HMAC digests to store instead of the plaintext.
 */

/**
 * @typedef {object} EnrollmentBundle
 * @property {string} secret            Base32-encoded secret to save.
 * @property {string} uri               `otpauth://` URI — render as QR.
 * @property {string[]} backupCodes     One-time recovery codes. Empty
 *                                      array when `backupCodeCount: 0`.
 * @property {string[]} [backupCodeHashes]
 *                                      Hashes of `backupCodes` to persist;
 *                                      present only with `backupCodeSecret`.
 */

/**
 * One-call enrollment — mint a secret, build the provisioning URI, and
 * generate backup codes in a single step.
 *
 *   const { secret, uri, backupCodes } = enroll({
 *     label: 'alice@example.com',
 *     issuer: 'MyApp',
 *   })
 *   // Save `secret` and the hashed backup codes (pass `backupCodeSecret`) server-side.
 *   // Render `uri` as a QR on the enrollment page.
 *
 * The bundle is composed from `generateSecret` + `provisioningUri` +
 * `backupCodes` — everything each helper accepts is passed through so
 * you can still tune individual pieces (algorithm, period, backup code
 * format, etc.) without dropping down to primitives.
 *
 * @param {EnrollOptions} options
 * @returns {EnrollmentBundle}
 */
export function enroll(options) {
  assertObject(options, 'enroll.options');
  assertNonEmptyString(options.label, 'enroll.options.label');
  const type = options.type ?? 'totp';
  const backupCodeCount = options.backupCodeCount ?? 10;
  // The URI carries the secret as base32, the only form authenticator apps
  // read. A hex or raw secret would only fail later inside provisioningUri,
  // with a message about an option the caller never passed.
  const encoding = options.secretOptions?.encoding;
  if (encoding !== undefined && encoding !== 'base32' && encoding !== 'base32padded') {
    throw invalidArgument(
      `enroll.options.secretOptions.encoding must be 'base32' or 'base32padded' (authenticator apps read base32 only); got ${JSON.stringify(encoding)}`,
    );
  }

  const secret = /** @type {string} */ (generateSecret(options.secretOptions));
  const uri = provisioningUri({
    label: options.label,
    secret,
    issuer: options.issuer,
    type,
    digits: options.digits,
    period: options.period,
    counter: type === 'hotp' ? (options.counter ?? 0) : undefined,
    algorithm: /** @type {'SHA1' | 'SHA256' | 'SHA512' | undefined} */ (options.algorithm),
  });
  const codes = backupCodeCount > 0 ? backupCodes(backupCodeCount, options.backupCodeOptions) : [];

  if (options.backupCodeSecret !== undefined) {
    return { secret, uri, backupCodes: codes, backupCodeHashes: hashBackupCodes(codes, options.backupCodeSecret) };
  }
  return { secret, uri, backupCodes: codes };
}
