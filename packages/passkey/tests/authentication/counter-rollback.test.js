import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register, login } from '../_helpers/ceremony.js';

async function assertWithCounter(stored, received, extra) {
  const store = memoryIncrStore();
  const { credential, privateKey } = await register(store);
  return login(store, {
    credential: { ...credential, counter: stored },
    privateKey,
    credentialId: credential.idBytes,
    counter: received,
    extra,
  });
}

describe('authentication.finish — onCounterRollback', () => {
  test('throws by default and with "throw"', async () => {
    for (const extra of [{}, { onCounterRollback: 'throw' }]) {
      await assert.rejects(
        assertWithCounter(10, 3, extra),
        err => err instanceof PasskeyError && err.code === ErrorCode.COUNTER_ROLLBACK,
      );
    }
  });

  test('"report" returns cloneWarning and never lowers the counter', async () => {
    const result = await assertWithCounter(10, 3, { onCounterRollback: 'report' });
    assert.equal(result.cloneWarning, true);
    assert.equal(result.newCounter, 10);
  });

  test('cloneWarning is false when the counter increased', async () => {
    const result = await assertWithCounter(1, 2, { onCounterRollback: 'report' });
    assert.equal(result.cloneWarning, false);
    assert.equal(result.newCounter, 2);
  });

  test('report mode still rejects a bad signature', async () => {
    const store = memoryIncrStore();
    const { credential } = await register(store);
    const other = await register(store);
    await assert.rejects(
      login(store, {
        credential: { ...credential, counter: 10 },
        privateKey: other.privateKey,
        credentialId: credential.idBytes,
        counter: 3,
        extra: { onCounterRollback: 'report' },
      }),
      err => err.code === ErrorCode.SIGNATURE_INVALID,
    );
  });

  test('refuses another value before the challenge is consumed', async () => {
    await assert.rejects(
      assertWithCounter(1, 2, { onCounterRollback: 'ignore' }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});
