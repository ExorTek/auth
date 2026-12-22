import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { serializeCredential, deserializeCredential } from '../../src/credential.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register, login } from '../_helpers/ceremony.js';

/** Discoverable login: the app only learns who it is from the assertion. */
async function discover({ row, responseHandle = 'u_1', extra = {}, resolver } = {}) {
  const store = memoryIncrStore();
  const { res, privateKey } = await register(store);
  const record = { ...serializeCredential(res), ...row };
  const calls = [];
  const resolveCredential =
    resolver ??
    (async (id, userHandle) => {
      calls.push({ id, userHandle });
      return id === record.id ? deserializeCredential(record) : null;
    });
  const result = await login(store, {
    privateKey,
    credentialId: res.credential.idBytes,
    responseHandle: responseHandle ?? undefined,
    extra: { resolveCredential, ...extra },
  });
  return { result, calls, record };
}

const code = expected => err => err instanceof PasskeyError && err.code === expected;

describe('authentication.finish — resolveCredential', () => {
  test('looks the credential up and verifies against it', async () => {
    const { result, calls, record } = await discover();
    assert.equal(result.verified, true);
    assert.equal(result.userHandleVerified, true);
    assert.equal(result.credential.userId, 'u_1');
    assert.deepEqual(calls, [{ id: record.id, userHandle: record.userHandle }]);
  });

  test('refuses an unknown credential', async () => {
    await assert.rejects(discover({ resolver: async () => null }), code(ErrorCode.CREDENTIAL_MISMATCH));
  });

  test('refuses a row for a different credential id', async () => {
    const other = async () => ({ id: 'AQID', counter: 0, userHandle: 'dV8x', publicKeyBase64Url: 'AAAA' });
    await assert.rejects(discover({ resolver: other }), code(ErrorCode.CREDENTIAL_MISMATCH));
  });

  test("refuses another user's userHandle", async () => {
    await assert.rejects(discover({ responseHandle: 'u_2' }), code(ErrorCode.CREDENTIAL_MISMATCH));
  });

  test('requires a userHandle when no user was named up front', async () => {
    await assert.rejects(discover({ responseHandle: null }), code(ErrorCode.CREDENTIAL_MISMATCH));
    await assert.rejects(discover({ row: { userHandle: undefined } }), code(ErrorCode.INVALID_ARGUMENT));
  });

  test('takes exactly one of credential and resolveCredential', async () => {
    await assert.rejects(
      discover({ extra: { credential: { id: 'AQID', counter: 0 } } }),
      code(ErrorCode.INVALID_ARGUMENT),
    );
    await assert.rejects(discover({ extra: { resolveCredential: 'no' } }), code(ErrorCode.INVALID_ARGUMENT));
  });
});
