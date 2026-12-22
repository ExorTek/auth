import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ChallengeError, ErrorCode, createChallenge, verifyChallenge } from '../src/index.js';

const secret = 'x'.repeat(32);
const badPrefixes = ['', 'has.dot', 'has space', 'a'.repeat(33), null, 7];

const isInvalidPrefix = err => {
  assert.ok(err instanceof ChallengeError);
  assert.equal(err.code, ErrorCode.INVALID_PREFIX);
  assert.equal(err.status, 400);
  return true;
};

test('createChallenge: a badly shaped prefix throws INVALID_PREFIX', async () => {
  for (const prefix of badPrefixes) {
    await assert.rejects(() => createChallenge({ secret, expiresIn: '5m', prefix }), isInvalidPrefix);
  }
});

test('verifyChallenge: a badly shaped prefix throws INVALID_PREFIX', async () => {
  const token = await createChallenge({ secret, expiresIn: '5m' });
  for (const prefix of badPrefixes) {
    await assert.rejects(() => verifyChallenge(token, { secret, prefix }), isInvalidPrefix);
  }
});

test('verifyChallenge: a token carrying another prefix is refused', async () => {
  const token = await createChallenge({ secret, expiresIn: '5m', prefix: 'other_v1' });
  assert.deepEqual(await verifyChallenge(token, { secret }), { valid: false, reason: 'malformed' });
});
