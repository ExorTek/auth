import { describe, test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import assert from 'node:assert/strict';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register, login as ceremonyLogin } from '../_helpers/ceremony.js';
const login = (store, args) => ceremonyLogin(store, { ...args, credentialId: args.credential.idBytes });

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

describe('authentication.finish userHandle is compared only after the signature', () => {
  const otherKey = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;

  for (const guess of ['mallory', 'u_1']) {
    test(`no valid signature, userHandle "${guess}" → SIGNATURE_INVALID (no handle oracle)`, async () => {
      const store = memoryIncrStore();
      const reg = await register(store);
      await assert.rejects(
        () =>
          login(store, {
            ...reg,
            privateKey: otherKey,
            credential: { ...reg.credential, userHandle: reg.userHandle },
            responseHandle: guess,
          }),
        err => err instanceof PasskeyError && err.code === ErrorCode.SIGNATURE_INVALID,
      );
    });

    test(`resolver path, no valid signature, userHandle "${guess}" → SIGNATURE_INVALID`, async () => {
      const store = memoryIncrStore();
      const reg = await register(store);
      const stored = { ...reg.credential, userHandle: reg.userHandle };
      await assert.rejects(
        () =>
          ceremonyLogin(store, {
            ...reg,
            credentialId: reg.credential.idBytes,
            privateKey: otherKey,
            credential: undefined,
            responseHandle: guess,
            extra: { resolveCredential: async () => stored },
          }),
        err => err instanceof PasskeyError && err.code === ErrorCode.SIGNATURE_INVALID,
      );
    });
  }

  test('resolver path, valid signature, wrong userHandle → CREDENTIAL_MISMATCH', async () => {
    const store = memoryIncrStore();
    const reg = await register(store);
    const stored = { ...reg.credential, userHandle: reg.userHandle };
    await assert.rejects(
      () =>
        ceremonyLogin(store, {
          ...reg,
          credentialId: reg.credential.idBytes,
          credential: undefined,
          responseHandle: 'mallory',
          extra: { resolveCredential: async () => stored },
        }),
      err => err instanceof PasskeyError && err.code === ErrorCode.CREDENTIAL_MISMATCH,
    );
  });
});
