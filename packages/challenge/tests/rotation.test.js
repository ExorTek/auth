import { test } from 'node:test';
import assert from 'node:assert/strict';

import { ChallengeError, ErrorCode, createChallenge, verifyChallenge } from '../src/index.js';
import { memoryStore } from '../src/stores/index.js';

const oldSecret = 'o'.repeat(32);
const newSecret = 'n'.repeat(32);
const otherSecret = 'z'.repeat(32);

const issue = (secret, extra) => createChallenge({ secret, userId: 'usr_1', expiresIn: '5m', ...extra });

const hasCode = code => err => {
  assert.ok(err instanceof ChallengeError);
  assert.equal(err.code, code);
  return true;
};

test('create signs with the first secret of the list', async () => {
  const token = await issue([newSecret, oldSecret]);
  assert.equal((await verifyChallenge(token, { secret: newSecret })).valid, true);
  assert.deepEqual(await verifyChallenge(token, { secret: oldSecret }), { valid: false, reason: 'bad_signature' });
});

test('verify accepts a token signed with any listed secret', async () => {
  for (const signer of [newSecret, oldSecret]) {
    const token = await issue(signer);
    const res = await verifyChallenge(token, { secret: [newSecret, Buffer.from(oldSecret)] });
    assert.equal(res.valid, true);
  }
});

test('verify rejects a token signed with an unlisted secret', async () => {
  const token = await issue(otherSecret);
  const res = await verifyChallenge(token, { secret: [newSecret, oldSecret] });
  assert.deepEqual(res, { valid: false, reason: 'bad_signature' });
});

test('single-use still holds across a rotation', async () => {
  const store = memoryStore();
  const token = await issue(oldSecret, { singleUse: true, store });
  const first = await verifyChallenge(token, { secret: oldSecret, consume: true, store });
  const second = await verifyChallenge(token, { secret: [newSecret, oldSecret], consume: true, store });
  assert.equal(first.valid, true);
  assert.deepEqual(second, { valid: false, reason: 'replay' });
  store._stop();
});

test('an empty secret list is refused', async () => {
  const token = await issue(newSecret);
  await assert.rejects(() => issue([]), hasCode(ErrorCode.INVALID_ARGUMENT));
  await assert.rejects(() => verifyChallenge(token, { secret: [] }), hasCode(ErrorCode.INVALID_ARGUMENT));
});

test('every listed secret is validated, including ones after a match', async () => {
  const token = await issue(newSecret);
  await assert.rejects(() => issue([newSecret, 'short']), hasCode(ErrorCode.INVALID_SECRET));
  await assert.rejects(
    () => verifyChallenge(token, { secret: [newSecret, 'short'] }),
    hasCode(ErrorCode.INVALID_SECRET),
  );
  await assert.rejects(() => verifyChallenge(token, { secret: [newSecret, 42] }), hasCode(ErrorCode.INVALID_ARGUMENT));
});
