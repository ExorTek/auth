import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createChallenge, verifyChallenge, ChallengeError } from '../src/index.js';
import { redisStore } from '../src/stores/redis.js';

const SECRET = 'x'.repeat(32);
const driverError = new Error('connection reset');
const client = {
  eval: async () => {
    throw driverError;
  },
};

test('an EVAL failure is STORE_ERROR with the driver error as cause', async () => {
  await assert.rejects(redisStore(client).incr('k', 1000), err => {
    assert.ok(err instanceof ChallengeError);
    assert.equal(err.code, 'STORE_ERROR');
    assert.equal(err.status, 500);
    assert.equal(err.cause, driverError);
    return true;
  });
});

test('verifyChallenge still reports store_unavailable', async () => {
  const store = redisStore(client);
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m', singleUse: true, store });
  const result = await verifyChallenge(token, { secret: SECRET, store, consume: true });
  assert.deepEqual(result, { valid: false, reason: 'store_unavailable' });
});

test('a bad client is INVALID_ARGUMENT', () => {
  assert.throws(() => redisStore({}), { code: 'INVALID_ARGUMENT', message: /redisStore\.client:/ });
});
