/**
 * Policy and configuration options of both `finish` calls are type-checked
 * before anything is decoded or the single-use challenge is consumed: a value
 * from JSON config or an environment variable must fail with INVALID_ARGUMENT,
 * never switch a check off, and never burn the challenge.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin, finish as regFinish } from '../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../src/authentication/index.js';
import { PasskeyError, ErrorCode } from '../src/errors.js';
import { makeNoneResponse, makeAssertionResponse } from './_helpers/webauthnFixture.js';
import { memoryIncrStore } from './_helpers/challengeStore.js';
import { RP_ID, ORIGIN, SECRET, register } from './_helpers/ceremony.js';

const invalidArgument = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;

async function registrationAttempt() {
  const store = memoryIncrStore();
  const { options, challengeToken } = await regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({ rpId: RP_ID, challengeBase64Url: options.challenge, origin: ORIGIN });
  return {
    params: {
      response: fixture.response,
      challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
    },
  };
}

async function authenticationAttempt() {
  const store = memoryIncrStore();
  const { credential, privateKey } = await register(store);
  const { options, challengeToken } = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
  const response = makeAssertionResponse({
    rpId: RP_ID,
    challengeBase64Url: options.challenge,
    origin: ORIGIN,
    privateKey,
    counter: 5,
    credentialId: credential.idBytes,
  });
  return {
    params: {
      response,
      challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
      credential: { id: credential.id, publicKeyBase64Url: credential.publicKeyBase64Url, counter: 0 },
    },
  };
}

const BAD_FLAG_VALUES = [null, 0, '', 'false', 1];
const COMMON_FLAGS = [
  'requireUserVerification',
  'requireBackupEligible',
  'requireBackedUp',
  'allowCrossOriginCeremony',
  'allowAnyTopOrigin',
];

const COMMON_BAD_CONFIG = [
  // An unknown or misspelt option used to be ignored: the setting it meant never applied.
  ['unknown option requireUV', { requireUV: false }],
  ['misspelt expectedUserID', { expectedUserID: 'u_1' }],
  ['expectedRpId: [""]', { expectedRpId: [''] }],
  ['expectedRpId: []', { expectedRpId: [] }],
  ['expectedRpId: object', { expectedRpId: { id: RP_ID } }],
  ['expectedRpId: number', { expectedRpId: 5 }],
  ['expectedOrigin: number', { expectedOrigin: 5 }],
  ['expectedOrigin: [5]', { expectedOrigin: [5] }],
  ['expectedOrigin: []', { expectedOrigin: [] }],
  ['expectedTopOrigin: number', { expectedTopOrigin: 5 }],
];

const FLOWS = [
  {
    name: 'registration.finish',
    attempt: registrationAttempt,
    finish: regFinish,
    flags: [...COMMON_FLAGS, 'requireTrustAnchor', 'allowWeakCertAlgorithms'],
    badConfig: [
      ...COMMON_BAD_CONFIG,
      ['supportedAlgorithms: "x"', { supportedAlgorithms: 'x' }],
      ['supportedAlgorithms: []', { supportedAlgorithms: [] }],
      ['supportedAlgorithms: [-999]', { supportedAlgorithms: [-999] }],
      ['allowedAttestationFormats: "none"', { allowedAttestationFormats: 'none' }],
      ['allowedAttestationFormats: [5]', { allowedAttestationFormats: [5] }],
      ['allowCriticalExtensions: "1.2.3"', { allowCriticalExtensions: '1.2.3' }],
      // The shape a docs page once showed; the real option is attestationOptions['android-safetynet'].
      ['attestation: { androidSafetynet }', { attestation: { androidSafetynet: { enforceCtsCheck: false } } }],
      ...['maxAttestationObjectBytes', 'maxX5c', 'maxX5cCertBytes'].flatMap(limit =>
        [NaN, 0, -1, 1.5, '10', Infinity].map(value => [`${limit}: ${String(value)}`, { [limit]: value }]),
      ),
    ],
  },
  {
    name: 'authentication.finish',
    attempt: authenticationAttempt,
    finish: authFinish,
    flags: [...COMMON_FLAGS, 'returnUnverifiedUserHandle'],
    badConfig: [
      ...COMMON_BAD_CONFIG,
      ...[NaN, -1, 1.5, 2 ** 32, '5'].map(counter => [
        `credential.counter: ${String(counter)}`,
        { credential: 'counter', counter },
      ]),
    ],
  },
];

for (const flow of FLOWS) {
  describe(`${flow.name} — option types`, () => {
    /**
     * @param {object} override
     */
    async function expectRefusedThenUsable(override) {
      const { params } = await flow.attempt();
      const bad =
        override.credential === 'counter'
          ? { ...params, credential: { ...params.credential, counter: override.counter } }
          : { ...params, ...override };
      await assert.rejects(() => flow.finish(bad), invalidArgument);
      // The challenge was not spent by the configuration error.
      const result = await flow.finish(params);
      assert.ok(result);
    }

    for (const flag of flow.flags) {
      for (const value of BAD_FLAG_VALUES) {
        test(`${flag}: ${JSON.stringify(value)} → INVALID_ARGUMENT, challenge still usable`, async () => {
          await expectRefusedThenUsable({ [flag]: value });
        });
      }
    }

    for (const [label, override] of flow.badConfig) {
      test(`${label} → INVALID_ARGUMENT, challenge still usable`, async () => {
        await expectRefusedThenUsable(override);
      });
    }

    test('an unknown option is named in the error', async () => {
      const { params } = await flow.attempt();
      await assert.rejects(
        () => flow.finish({ ...params, requireUV: false }),
        err => invalidArgument(err) && /requireUV/.test(err.message),
      );
    });

    test('booleans and undefined are accepted', async () => {
      const { params } = await flow.attempt();
      const result = await flow.finish({ ...params, requireBackupEligible: false, allowAnyTopOrigin: undefined });
      assert.ok(result);
    });
  });
}

test('authentication.finish — a non-uint32 counter from a stored row is refused', async () => {
  const { params } = await authenticationAttempt();
  await assert.rejects(
    () => authFinish({ ...params, credential: { ...params.credential, counter: Number.MAX_SAFE_INTEGER } }),
    invalidArgument,
  );
});
