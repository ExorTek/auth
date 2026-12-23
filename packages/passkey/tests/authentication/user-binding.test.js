import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin, finish } from '../../src/authentication/index.js';
import { ErrorCode } from '../../src/errors.js';
import { makeAssertionResponse } from '../_helpers/webauthnFixture.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register, RP_ID, ORIGIN, SECRET } from '../_helpers/ceremony.js';

// A step-up flow knows the pending user, starts the ceremony for them with
// begin({ userId }), and looks the credential up by response.id. The
// credential must then belong to that user even when finish is not told
// the user a second time.
async function attempt(store, { challengeUserId, owner, extra = {} }) {
  const { credential, privateKey } = await register(store);
  const stored = owner === undefined ? credential : { ...credential, userId: owner };
  const started = await begin({
    rpId: RP_ID,
    challengeSecret: SECRET,
    challengeStore: store,
    ...(challengeUserId === undefined ? {} : { userId: challengeUserId }),
  });
  const response = makeAssertionResponse({
    rpId: RP_ID,
    challengeBase64Url: started.options.challenge,
    origin: ORIGIN,
    privateKey,
    counter: 5,
    credentialId: credential.idBytes,
  });
  return finish({
    response,
    challengeToken: started.challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: store,
    credential: stored,
    ...extra,
  });
}

describe('authentication.finish — the user named at begin', () => {
  test("another user's credential is refused without expectedUserId", async () => {
    await assert.rejects(
      attempt(memoryIncrStore(), { challengeUserId: 'alice', owner: 'bob' }),
      err => err.code === ErrorCode.CREDENTIAL_MISMATCH && /challenge was issued for/.test(err.message),
    );
  });

  test("another user's credential is refused through resolveCredential too", async () => {
    const store = memoryIncrStore();
    const { credential, privateKey, userHandle } = await register(store);
    const started = await begin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store, userId: 'alice' });
    const response = makeAssertionResponse({
      rpId: RP_ID,
      challengeBase64Url: started.options.challenge,
      origin: ORIGIN,
      privateKey,
      counter: 5,
      credentialId: credential.idBytes,
      userHandle: 'u_1',
    });
    await assert.rejects(
      finish({
        response,
        challengeToken: started.challengeToken,
        expectedRpId: RP_ID,
        expectedOrigin: ORIGIN,
        challengeSecret: SECRET,
        challengeStore: store,
        resolveCredential: () => ({ ...credential, userHandle, userId: 'bob' }),
      }),
      err => err.code === ErrorCode.CREDENTIAL_MISMATCH && /challenge was issued for/.test(err.message),
    );
  });

  test("the user's own credential verifies and the result names the user", async () => {
    const result = await attempt(memoryIncrStore(), { challengeUserId: 'alice', owner: 'alice' });
    assert.equal(result.verified, true);
    assert.equal(result.userId, 'alice');
  });

  test('a credential without userId is refused when the challenge names a user', async () => {
    await assert.rejects(attempt(memoryIncrStore(), { challengeUserId: 'alice', owner: undefined }), {
      code: ErrorCode.INVALID_ARGUMENT,
    });
  });

  test('a challenge issued without userId is unchanged', async () => {
    const result = await attempt(memoryIncrStore(), { challengeUserId: undefined, owner: undefined });
    assert.equal(result.verified, true);
    assert.equal(result.userId, undefined);
  });

  test('expectedUserId still applies and is returned', async () => {
    const result = await attempt(memoryIncrStore(), {
      challengeUserId: 'alice',
      owner: 'alice',
      extra: { expectedUserId: 'alice' },
    });
    assert.equal(result.userId, 'alice');
  });
});
