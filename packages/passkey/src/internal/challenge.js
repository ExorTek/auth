/**
 * Thin wrapper around `@exortek/challenge` that maps the
 * challenge-lib's compact token payload onto the WebAuthn
 * `challenge` value.
 *
 * The challenge library issues a signed compact token
 * `<prefix>.<payload_b64u>.<mac_b64u>` whose payload includes a
 * random `jti` (128 bits). WebAuthn's spec (§5.4.4) requires the
 * `challenge` field to carry ≥ 128 random bits, base64url-encoded
 * in the options JSON. We reuse the `jti` — no separate randomness
 * needed, single-use / TTL / method-step binding come for free
 * from the challenge library.
 */

import * as base64url from './base64url.js';
import { createChallenge, verifyChallenge, ChallengeError } from '@exortek/challenge';
import { PasskeyError, ErrorCode } from '../errors.js';
import { isString } from '@exortek/shared/predicates';
import { invalidArgument } from './guards.js';

/**
 * An owner id is either absent or a non-empty string; the challenge library
 * refuses '' and this keeps the failure a `PasskeyError`.
 *
 * @param {unknown} userId
 * @param {string} name
 */
function assertOwnerId(userId, name) {
  if (userId !== undefined && !(isString(userId) && userId.length > 0)) {
    throw invalidArgument(`${name} must be a non-empty string when provided`);
  }
}

/**
 * The challenge library throws `ChallengeError` for a bad secret, store or
 * prefix. Callers of this package branch on `PasskeyError`.
 *
 * @template T
 * @param {() => Promise<T>} call
 * @returns {Promise<T>}
 */
async function asPasskeyError(call) {
  try {
    return await call();
  } catch (err) {
    if (!(err instanceof ChallengeError)) {
      throw err;
    }
    throw invalidArgument(`passkey: ${/** @type {Error} */ (err).message}`, { cause: err });
  }
}

/**
 * The challenge step of a registration. A conditional create (no user
 * gesture, UP may be 0) gets its own step, so a token issued for a regular
 * registration cannot be finished as conditional, nor the other way round.
 *
 * @param {boolean} conditional
 * @returns {'register' | 'register-conditional'}
 */
export function registrationStep(conditional) {
  return conditional ? 'register-conditional' : 'register';
}

/**
 * Decode a challenge-lib token's payload without verifying the MAC.
 * We only use this at `begin` time — the token was just minted, so
 * we can trust ourselves. Verification happens at `finish` time via
 * `verifyChallenge`.
 *
 * @param {string} token
 * @returns {{ jti: string }}
 */
export function readIssuedJti(token) {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new PasskeyError(
      ErrorCode.CHALLENGE_INVALID,
      'passkey: challenge token has wrong shape (expected <prefix>.<payload>.<mac>)',
    );
  }
  let payload;
  try {
    const raw = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(base64url.decode(parts[1])));
    payload = JSON.parse(raw);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.CHALLENGE_INVALID,
      `passkey: challenge token payload not decodable (${/** @type {Error} */ (err).message})`,
    );
  }
  if (!payload || !isString(payload.jti) || payload.jti.length === 0) {
    throw new PasskeyError(ErrorCode.CHALLENGE_INVALID, 'passkey: challenge token payload missing jti');
  }
  return { jti: payload.jti };
}

/**
 * Issue a challenge for a passkey flow. Returns the compact token
 * (the app hands this back at `finish`) and the base64url challenge
 * value the browser will echo in `clientDataJSON`.
 *
 * @param {object} options
 * @param {string | Buffer} options.secret
 * @param {import('@exortek/challenge').IncrStore} options.store
 * @param {string} options.step        `'register'` | `'authenticate'`
 * @param {string} [options.userId]
 * @param {string | number} [options.expiresIn=300_000]  challenge TTL
 * @param {string} [options.prefix]
 * @returns {Promise<{ challengeToken: string, challengeBase64Url: string }>}
 */
export async function issuePasskeyChallenge(options) {
  const { secret, store, step, userId, expiresIn = 5 * 60_000, prefix } = options;
  assertOwnerId(userId, 'userId');
  const challengeToken = await asPasskeyError(() =>
    createChallenge({
      secret,
      method: 'passkey',
      step,
      userId,
      expiresIn,
      singleUse: true,
      store,
      prefix,
    }),
  );
  const { jti } = readIssuedJti(challengeToken);
  return { challengeToken, challengeBase64Url: jti };
}

/**
 * @param {string} reason  a `verifyChallenge` failure reason
 * @returns {PasskeyError}
 */
function challengeFailure(reason) {
  if (reason === 'expired') {
    return new PasskeyError(ErrorCode.CHALLENGE_EXPIRED, `passkey: challenge expired`);
  }
  if (reason === 'replay') {
    return new PasskeyError(ErrorCode.CHALLENGE_ALREADY_USED, `passkey: challenge already used`);
  }
  if (reason === 'store_unavailable' || reason === 'store_full') {
    return new PasskeyError(ErrorCode.STORE_ERROR, `passkey: challenge store failed (${reason})`);
  }
  return new PasskeyError(ErrorCode.CHALLENGE_INVALID, `passkey: challenge verify failed (${reason})`);
}

/**
 * Check a challenge token's MAC, expiry and bindings without consuming it,
 * so work that should only run for a genuine ceremony can run before the
 * single-use marker is spent. The token is still consumed afterwards.
 *
 * @param {object} options
 * @param {string} options.challengeToken
 * @param {string | Buffer} options.secret
 * @param {string} options.step
 * @param {string} [options.userId]
 * @param {string} [options.prefix]
 */
export async function precheckPasskeyChallenge(options) {
  const { challengeToken, secret, step, userId, prefix } = options;
  assertOwnerId(userId, 'expectedUserId');
  const result = await asPasskeyError(() =>
    verifyChallenge(challengeToken, {
      secret,
      expectedMethod: 'passkey',
      expectedStep: step,
      expectedUserId: userId,
      prefix,
    }),
  );
  // Every check but the single-use marker passed: that one is left to
  // consumePasskeyChallenge.
  if (!result.valid && result.reason !== 'consume_required') {
    throw challengeFailure(result.reason);
  }
}

/**
 * Verify a challenge token and confirm it matches the challenge
 * carried in `clientDataJSON`.
 *
 * @param {object} options
 * @param {string} options.challengeToken
 * @param {string} options.challengeBase64UrlFromClient
 * @param {string | Buffer} options.secret
 * @param {import('@exortek/challenge').IncrStore} options.store
 * @param {string} options.step
 * @param {string} [options.userId]
 * @param {string} [options.prefix]
 * @returns {Promise<{ userId: string | undefined }>}  the user the challenge was issued for
 */
export async function consumePasskeyChallenge(options) {
  const { challengeToken, challengeBase64UrlFromClient, secret, store, step, userId, prefix } = options;
  assertOwnerId(userId, 'expectedUserId');
  const result = await asPasskeyError(() =>
    verifyChallenge(challengeToken, {
      secret,
      consume: true,
      store,
      expectedMethod: 'passkey',
      expectedStep: step,
      expectedUserId: userId,
      prefix,
    }),
  );
  if (!result.valid) {
    throw challengeFailure(result.reason);
  }
  if (result.payload.jti !== challengeBase64UrlFromClient) {
    throw new PasskeyError(
      ErrorCode.CHALLENGE_MISMATCH,
      `passkey: challenge in clientDataJSON does not match issued challenge`,
    );
  }
  return { userId: result.payload.userId };
}
