import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { serializeCredential, deserializeCredential } from '../../src/credential.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register, login } from '../_helpers/ceremony.js';

describe('credential codec', () => {
  test('a serialised record survives JSON and authenticates', async () => {
    const store = memoryIncrStore();
    const { res, privateKey } = await register(store);
    const record = JSON.parse(JSON.stringify(serializeCredential(res)));

    assert.equal(record.userId, 'u_1');
    assert.equal(record.userHandle, res.userHandle);
    assert.equal(record.aaguid, res.aaguid);
    assert.equal(record.backupEligible, false);

    const result = await login(store, {
      credential: deserializeCredential(record),
      privateKey,
      credentialId: res.credential.idBytes,
      responseHandle: 'u_1',
    });
    assert.equal(result.verified, true);
    assert.equal(result.userHandleVerified, true);
  });

  test('takes an explicit owner id', async () => {
    const { res } = await register(memoryIncrStore());
    assert.equal(serializeCredential(res, { userId: 'row-7' }).userId, 'row-7');
  });

  test('reads a counter that a database returned as a string or bigint', () => {
    const row = { id: 'AQID', publicKeyBase64Url: 'AAAA', algorithm: -7 };
    assert.equal(deserializeCredential({ ...row, counter: '42' }).counter, 42);
    assert.equal(deserializeCredential({ ...row, counter: 42n }).counter, 42);
  });

  test('rejects an incomplete or malformed row', () => {
    const row = { id: 'AQID', publicKeyBase64Url: 'AAAA', algorithm: -7, counter: 0 };
    const invalid = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;
    for (const bad of [
      null,
      { ...row, id: '' },
      { ...row, publicKeyBase64Url: undefined },
      { ...row, algorithm: '-7' },
      { ...row, counter: -1 },
      { ...row, counter: '' },
      { ...row, counter: null },
    ]) {
      assert.throws(() => deserializeCredential(bad), invalid, JSON.stringify(bad));
    }
    assert.throws(() => serializeCredential({}), invalid);
  });
});
