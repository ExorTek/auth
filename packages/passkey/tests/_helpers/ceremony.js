/** A full registration and login round-trip against an in-memory authenticator. */
import { begin as regBegin, finish as regFinish } from '../../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../../src/authentication/index.js';
import { makeNoneResponse, makeAssertionResponse } from './webauthnFixture.js';

export const RP_ID = 'example.com';
export const ORIGIN = 'https://example.com';
export const SECRET = 'a'.repeat(64);

const common = store => ({
  expectedRpId: RP_ID,
  expectedOrigin: ORIGIN,
  challengeSecret: SECRET,
  challengeStore: store,
});

/**
 * @param {import('@exortek/challenge').IncrStore} store
 * @param {object} [options]
 * @param {boolean} [options.crossOrigin]
 * @param {string} [options.topOrigin]
 * @param {number} [options.flags]  authenticator data flags
 * @param {object} [options.extra]  extra `registration.finish` options
 * @param {object} [options.clientExtensionResults]  what the client reports
 * @param {unknown} [options.attachment]  the client's authenticatorAttachment
 */
export async function register(
  store,
  { crossOrigin, topOrigin, flags, clientExtensionResults, attachment, extra = {} } = {},
) {
  const begin = await regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({
    rpId: RP_ID,
    challengeBase64Url: begin.options.challenge,
    origin: ORIGIN,
    crossOrigin,
    topOrigin,
    flags,
  });
  const res = await regFinish({
    response: { ...fixture.response, clientExtensionResults, authenticatorAttachment: attachment },
    challengeToken: begin.challengeToken,
    ...common(store),
    expectedUserId: 'u_1',
    ...extra,
  });
  return { res, credential: res.credential, userHandle: res.userHandle, privateKey: fixture.privateKey };
}

/**
 * @param {import('@exortek/challenge').IncrStore} store
 * @param {object} options
 * @param {any} [options.credential]  the stored credential passed to `authentication.finish`
 * @param {import('node:crypto').KeyObject} options.privateKey
 * @param {Uint8Array} options.credentialId
 * @param {number} [options.counter=5]
 * @param {number} [options.flags]
 * @param {boolean} [options.crossOrigin]
 * @param {string} [options.topOrigin]
 * @param {string} [options.responseHandle]  user id the authenticator returns as userHandle
 * @param {unknown} [options.attachment]  the client's authenticatorAttachment
 * @param {object} [options.extra]  extra `authentication.finish` options
 */
export async function login(store, options) {
  const { credential, privateKey, credentialId, counter = 5, flags, crossOrigin, topOrigin } = options;
  const begin = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
  const assertion = makeAssertionResponse({
    rpId: RP_ID,
    challengeBase64Url: begin.options.challenge,
    origin: ORIGIN,
    privateKey,
    counter,
    flags,
    credentialId,
    crossOrigin,
    topOrigin,
    userHandle: options.responseHandle,
  });
  return authFinish({
    response: { ...assertion, authenticatorAttachment: options.attachment },
    challengeToken: begin.challengeToken,
    ...common(store),
    credential,
    ...options.extra,
  });
}
