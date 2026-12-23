/**
 * Request fields are bounded before they are decoded, and the application's
 * resolveCredential is only called for a challenge token that is genuine and
 * unexpired.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin, finish as regFinish } from '../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../src/authentication/index.js';
import { PasskeyError, ErrorCode } from '../src/errors.js';
import { makeNoneResponse, makeAssertionResponse } from './_helpers/webauthnFixture.js';
import { memoryIncrStore } from './_helpers/challengeStore.js';
import { RP_ID, ORIGIN, SECRET, register } from './_helpers/ceremony.js';

const isCode = code => err => err instanceof PasskeyError && err.code === code;
const b64u = n => Buffer.alloc(n, 1).toString('base64url');

async function loginAttempt() {
  const store = memoryIncrStore();
  const { credential, privateKey, userHandle } = await register(store);
  const { options, challengeToken } = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
  const response = makeAssertionResponse({
    rpId: RP_ID,
    challengeBase64Url: options.challenge,
    origin: ORIGIN,
    privateKey,
    counter: 5,
    credentialId: credential.idBytes,
    userHandle: 'u_1',
  });
  const stored = {
    id: credential.id,
    publicKeyBase64Url: credential.publicKeyBase64Url,
    counter: 0,
    userHandle,
  };
  return {
    stored,
    params: {
      response,
      challengeToken,
      expectedRpId: RP_ID,
      expectedOrigin: ORIGIN,
      challengeSecret: SECRET,
      challengeStore: store,
    },
  };
}

describe('authentication.finish — field limits', () => {
  for (const [field, size] of [
    ['clientDataJSON', 4097],
    ['authenticatorData', 66_001],
    ['signature', 2049],
    ['userHandle', 65],
  ]) {
    test(`response.${field} of ${size} bytes → INVALID_ARGUMENT`, async () => {
      const { params, stored } = await loginAttempt();
      params.response.response[field] = b64u(size);
      await assert.rejects(() => authFinish({ ...params, credential: stored }), isCode(ErrorCode.INVALID_ARGUMENT));
    });
  }

  for (const [label, id] of [
    ['1,365 characters', 'A'.repeat(1365)],
    ['not base64url', 'a+b/c='],
  ]) {
    test(`response.id ${label} → INVALID_ARGUMENT, resolver not called`, async () => {
      const { params, stored } = await loginAttempt();
      params.response.id = id;
      params.response.rawId = id;
      let calls = 0;
      const resolveCredential = async () => {
        calls += 1;
        return stored;
      };
      await assert.rejects(() => authFinish({ ...params, resolveCredential }), isCode(ErrorCode.INVALID_ARGUMENT));
      assert.equal(calls, 0);
    });
  }

  test('the regular response passes', async () => {
    const { params, stored } = await loginAttempt();
    const res = await authFinish({ ...params, credential: stored });
    assert.equal(res.verified, true);
  });
});

describe('authentication.finish — resolveCredential runs after the token check', () => {
  for (const [label, tamper, code] of [
    ['forged MAC', t => `${t.slice(0, -2)}${t.endsWith('AA') ? 'BB' : 'AA'}`, ErrorCode.CHALLENGE_INVALID],
    ['another secret', null, ErrorCode.CHALLENGE_INVALID],
  ]) {
    test(`${label} → ${code}, resolver not called`, async () => {
      const { params, stored } = await loginAttempt();
      let calls = 0;
      const resolveCredential = async () => {
        calls += 1;
        return stored;
      };
      const bad = tamper
        ? { ...params, challengeToken: tamper(params.challengeToken) }
        : { ...params, challengeSecret: 'b'.repeat(64) };
      await assert.rejects(() => authFinish({ ...bad, resolveCredential }), isCode(code));
      assert.equal(calls, 0);
    });
  }

  test('expired token → CHALLENGE_EXPIRED, resolver not called', async t => {
    t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
    const { params, stored } = await loginAttempt();
    t.mock.timers.tick(10 * 60_000);
    let calls = 0;
    await assert.rejects(
      () =>
        authFinish({
          ...params,
          resolveCredential: async () => {
            calls += 1;
            return stored;
          },
        }),
      isCode(ErrorCode.CHALLENGE_EXPIRED),
    );
    assert.equal(calls, 0);
  });

  test('a genuine token reaches the resolver and verifies', async () => {
    const { params, stored } = await loginAttempt();
    const res = await authFinish({ ...params, resolveCredential: async () => stored });
    assert.equal(res.verified, true);
  });
});

describe('registration.finish — field limits', () => {
  test('clientDataJSON over 4,096 bytes → INVALID_ARGUMENT', async () => {
    const store = memoryIncrStore();
    const { options, challengeToken } = await regBegin({
      rp: { id: RP_ID, name: 'Example' },
      user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
      challengeSecret: SECRET,
      challengeStore: store,
    });
    const fixture = makeNoneResponse({ rpId: RP_ID, challengeBase64Url: options.challenge, origin: ORIGIN });
    fixture.response.response.clientDataJSON = b64u(4097);
    await assert.rejects(
      () =>
        regFinish({
          response: fixture.response,
          challengeToken,
          expectedRpId: RP_ID,
          expectedOrigin: ORIGIN,
          challengeSecret: SECRET,
          challengeStore: store,
        }),
      isCode(ErrorCode.INVALID_ARGUMENT),
    );
  });
});
