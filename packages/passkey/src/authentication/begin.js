/**
 * `authentication.begin` — build a
 * `PublicKeyCredentialRequestOptionsJSON` for
 * `navigator.credentials.get()`.
 */

import { issuePasskeyChallenge } from '../internal/challenge.js';
import { buildAuthenticationExtensions } from '../webauthn/extensions.js';
import {
  DEFAULT_CHALLENGE_TTL,
  assertChallengeConfig,
  assertCredentialDescriptors,
  assertHints,
  resolveTimeout,
  toCredentialDescriptors,
} from '../internal/ceremony.js';
import { invalidArgument } from '../internal/guards.js';
import { isString, isArray, isObject } from '@exortek/shared/predicates';

const UV_VALUES = new Set(['required', 'preferred', 'discouraged']);

/**
 * @param {object} params
 * @param {string | string[]} params.rpId
 * @param {string | Buffer} params.challengeSecret
 * @param {import('@exortek/challenge').IncrStore} params.challengeStore
 * @param {Array<{ id: string | Uint8Array, type?: string, transports?: string[] }>} [params.allowCredentials]
 * @param {'required' | 'preferred' | 'discouraged'} [params.userVerification='required']
 *   Matches `authentication.finish`'s default `requireUserVerification: true`;
 *   pass `'preferred'` together with `requireUserVerification: false`.
 * @param {Array<'security-key' | 'client-device' | 'hybrid'>} [params.hints]
 * @param {number} [params.timeoutMs=60_000]
 * @param {object} [params.extensions]
 * @param {boolean} [params.conditional]
 *   Autofill (conditional mediation). `allowCredentials` is sent empty so the
 *   browser can offer any discoverable passkey; mark the input
 *   `autocomplete="username webauthn"`. The result then carries
 *   `mediation: 'conditional'`: pass it to the browser beside the options,
 *   `navigator.credentials.get({ publicKey, mediation })`.
 * @param {string} [params.userId]
 * @param {string | number} [params.challengeExpiresIn='5m']
 * @param {string} [params.challengePrefix]
 * @returns {Promise<{
 *   options: Record<string, unknown>,
 *   challengeToken: string,
 *   mediation?: 'conditional',
 * }>}
 */
export async function begin(params) {
  if (!isObject(params)) {
    throw invalidArgument('authentication.begin: options object required');
  }
  const rpId = params.rpId;
  const rpIdOk = isArray(rpId)
    ? rpId.length > 0 && rpId.every(id => isString(id) && id.length > 0)
    : isString(rpId) && rpId.length > 0;
  if (!rpIdOk) {
    throw invalidArgument('authentication.begin: rpId (a non-empty string or a non-empty array of them) is required');
  }
  assertChallengeConfig(params, 'authentication.begin');
  if (params.userVerification !== undefined && !UV_VALUES.has(params.userVerification)) {
    throw invalidArgument(
      `authentication.begin: userVerification must be 'required' | 'preferred' | 'discouraged' (got "${params.userVerification}")`,
    );
  }
  assertHints(params.hints, 'authentication.begin');
  assertCredentialDescriptors(params.allowCredentials, 'allowCredentials', 'authentication.begin');

  const primaryRpId = isArray(rpId) ? rpId[0] : rpId;
  const timeout = resolveTimeout(params.timeoutMs, 'authentication.begin');
  const extensions = buildAuthenticationExtensions(params.extensions ?? {});

  const { challengeToken, challengeBase64Url } = await issuePasskeyChallenge({
    secret: params.challengeSecret,
    store: params.challengeStore,
    step: 'authenticate',
    userId: params.userId,
    expiresIn: params.challengeExpiresIn ?? DEFAULT_CHALLENGE_TTL,
    prefix: params.challengePrefix,
  });

  /** @type {Record<string, unknown>} */
  const options = {
    challenge: challengeBase64Url,
    timeout,
    rpId: primaryRpId,
    allowCredentials: params.conditional === true ? [] : toCredentialDescriptors(params.allowCredentials),
    // finish requires user verification by default: ask the browser for it.
    userVerification: params.userVerification ?? 'required',
  };
  if (params.hints !== undefined) {
    options.hints = [...new Set(params.hints)];
  }
  if (Object.keys(extensions).length > 0) {
    options.extensions = extensions;
  }
  if (params.conditional === true) {
    // Deprecated: `mediation` belongs to CredentialRequestOptions, beside
    // `publicKey`, and browsers ignore it inside the public-key options. Use
    // the top-level `mediation` of the result; this copy goes in the next major.
    options.mediation = 'conditional';
    return { options, challengeToken, mediation: /** @type {const} */ ('conditional') };
  }

  return { options, challengeToken };
}
