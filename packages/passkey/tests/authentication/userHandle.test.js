import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin, finish as regFinish } from '../../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../../src/authentication/index.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeNoneResponse, makeAssertionResponse } from '../_helpers/webauthnFixture.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const SECRET = 'a'.repeat(64);

function memoryIncrStore() {
  const map = new Map();
  return {
    async incr(key, ttlMs) {
      const now = Date.now();
      const entry = map.get(key);
      if (!entry || entry.expiresAt <= now) {
        const fresh = { count: 1, expiresAt: now + ttlMs };
        map.set(key, fresh);
        return fresh;
      }
      entry.count += 1;
      return entry;
    },
  };
}

async function register(store) {
  const beginRes = await regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({ rpId: RP_ID, challengeBase64Url: beginRes.options.challenge, origin: ORIGIN });
  const res = await regFinish({
    response: fixture.response,
    challengeToken: beginRes.challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: store,
    expectedUserId: 'u_1',
  });
  return { credential: res.credential, userHandle: res.userHandle, privateKey: fixture.privateKey };
}

async function login(store, { credential, privateKey, responseHandle, extra = {} }) {
  const beginRes = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
  const assertion = makeAssertionResponse({
    rpId: RP_ID,
    challengeBase64Url: beginRes.options.challenge,
    origin: ORIGIN,
    privateKey,
    counter: 5,
    credentialId: credential.idBytes,
    userHandle: responseHandle,
  });
  return authFinish({
    response: assertion,
    challengeToken: beginRes.challengeToken,
    expectedRpId: RP_ID,
    expectedOrigin: ORIGIN,
    challengeSecret: SECRET,
    challengeStore: store,
    credential,
    ...extra,
  });
}

describe('registration.finish userHandle', () => {
  test('returns the base64url of the user id that begin encoded', async () => {
    const { userHandle } = await register(memoryIncrStore());
    assert.equal(userHandle, Buffer.from('u_1').toString('base64url'));
  });
});

describe('authentication.finish userHandle', () => {
  test('is returned and marked verified when it matches the stored handle', async () => {
    const store = memoryIncrStore();
    const reg = await register(store);
    const res = await login(store, {
      ...reg,
      credential: { ...reg.credential, userHandle: reg.userHandle },
      responseHandle: 'u_1',
    });
    assert.equal(res.userHandleVerified, true);
    assert.equal(Buffer.from(res.userHandle).toString(), 'u_1');
  });

  test('a client-chosen handle is not returned when nothing stored vouches for it', async () => {
    const store = memoryIncrStore();
    const reg = await register(store);
    const res = await login(store, { ...reg, responseHandle: 'admin' });
    assert.equal(res.verified, true);
    assert.equal(res.userHandle, null);
    assert.equal(res.userHandleVerified, false);
  });

  test('returnUnverifiedUserHandle restores the raw value but never marks it verified', async () => {
    const store = memoryIncrStore();
    const reg = await register(store);
    const res = await login(store, {
      ...reg,
      responseHandle: 'admin',
      extra: { returnUnverifiedUserHandle: true },
    });
    assert.equal(Buffer.from(res.userHandle).toString(), 'admin');
    assert.equal(res.userHandleVerified, false);
  });

  test('a handle that contradicts the stored one still throws CREDENTIAL_MISMATCH', async () => {
    const store = memoryIncrStore();
    const reg = await register(store);
    await assert.rejects(
      () =>
        login(store, {
          ...reg,
          credential: { ...reg.credential, userHandle: reg.userHandle },
          responseHandle: 'admin',
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.CREDENTIAL_MISMATCH,
    );
  });

  test('no handle in the response yields null and unverified', async () => {
    const store = memoryIncrStore();
    const reg = await register(store);
    const res = await login(store, {
      ...reg,
      credential: { ...reg.credential, userHandle: reg.userHandle },
    });
    assert.equal(res.userHandle, null);
    assert.equal(res.userHandleVerified, false);
  });
});
