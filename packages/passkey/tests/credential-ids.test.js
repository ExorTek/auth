/**
 * Credential ids and transports come from the client. The result must carry
 * the ids the authenticator data and the stored record vouch for, and only
 * transports from the WebAuthn set.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin, finish as regFinish } from '../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../src/authentication/index.js';
import { PasskeyError, ErrorCode } from '../src/errors.js';
import { makeNoneResponse, makeAssertionResponse } from './_helpers/webauthnFixture.js';
import { memoryIncrStore } from './_helpers/challengeStore.js';
import { RP_ID, ORIGIN, SECRET, register, login } from './_helpers/ceremony.js';

const isCode = code => err => err instanceof PasskeyError && err.code === code;

async function registration(mutate) {
  const store = memoryIncrStore();
  const { options, challengeToken } = await regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({ rpId: RP_ID, challengeBase64Url: options.challenge, origin: ORIGIN });
  const response = structuredClone(fixture.response);
  mutate(response);
  return regFinish({
    response,
    challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: store,
  });
}

describe('registration.finish binds the presented id to the authenticator data', () => {
  test('rawId = id = another id → CREDENTIAL_MISMATCH', async () => {
    await assert.rejects(
      () =>
        registration(r => {
          r.id = 'AAAAAAAA';
          r.rawId = 'AAAAAAAA';
        }),
      isCode(ErrorCode.CREDENTIAL_MISMATCH),
    );
  });

  test('missing id and rawId → INVALID_ARGUMENT', async () => {
    await assert.rejects(
      () =>
        registration(r => {
          delete r.id;
          delete r.rawId;
        }),
      isCode(ErrorCode.INVALID_ARGUMENT),
    );
  });

  test('the matching id registers', async () => {
    const res = await registration(() => {});
    assert.equal(res.credential.id, 'q83vASNFZ4k');
  });

  test('transports: only known strings survive, de-duplicated', async () => {
    const res = await registration(r => {
      r.response.transports = ['usb', { $where: 'x' }, 'x'.repeat(5000), 7, '<img>', 'usb', 'hybrid'];
    });
    assert.deepEqual(res.credential.transports, ['usb', 'hybrid']);
  });

  test('transports that are not an array are dropped', async () => {
    const res = await registration(r => {
      r.response.transports = 'usb';
    });
    assert.equal(res.credential.transports, undefined);
  });
});

describe('authentication.finish reports the stored credential id', () => {
  async function setup() {
    const store = memoryIncrStore();
    const { credential, privateKey } = await register(store);
    const stored = { id: credential.id, publicKeyBase64Url: credential.publicKeyBase64Url, counter: 0 };
    return { store, credential, privateKey, stored };
  }

  test('happy path: credentialId is the stored id', async () => {
    const { store, credential, privateKey, stored } = await setup();
    const res = await login(store, { credential: stored, privateKey, credentialId: credential.idBytes });
    assert.equal(res.credentialId, stored.id);
  });

  for (const id of [{ $ne: null }, 5, ['x']]) {
    test(`response.id ${JSON.stringify(id)} with a valid rawId → INVALID_ARGUMENT`, async () => {
      const { store, credential, privateKey, stored } = await setup();
      const b = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
      const response = makeAssertionResponse({
        rpId: RP_ID,
        challengeBase64Url: b.options.challenge,
        origin: ORIGIN,
        privateKey,
        counter: 5,
        credentialId: credential.idBytes,
      });
      response.id = id;
      await assert.rejects(
        () =>
          authFinish({
            response,
            challengeToken: b.challengeToken,
            expectedRpId: RP_ID,
            expectedOrigin: ORIGIN,
            challengeSecret: SECRET,
            challengeStore: store,
            credential: stored,
          }),
        isCode(ErrorCode.INVALID_ARGUMENT),
      );
    });
  }
});
