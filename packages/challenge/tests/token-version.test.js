import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { signToken } from '@exortek/shared/signed-token';
import { DEFAULT_PREFIX, createChallenge, verifyChallenge } from '../src/index.js';

const SECRET = randomBytes(32);
const OLDER = randomBytes(32);
const nowSec = () => Math.floor(Date.now() / 1000);
const claims = () => ({ jti: 'AAAAAAAAAAAAAAAAAAAAAA', iat: nowSec(), exp: nowSec() + 300, userId: 'u1' });
const subKey = secret => createHmac('sha256', secret).update('exortek/challenge/v2/sig').digest();

test('new tokens are chall_v2, signed with a sub-key derived from the secret', async () => {
  assert.equal(DEFAULT_PREFIX, 'chall_v2');
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m', userId: 'u1' });
  assert.match(token, /^chall_v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  const [prefix, body, tag] = token.split('.');
  const expected = createHmac('sha256', subKey(SECRET)).update(`${prefix}.${body}`).digest('base64url');
  assert.equal(tag, expected);
  assert.equal((await verifyChallenge(token, { secret: SECRET })).valid, true);
});

test('a chall_v2 token does not verify under the raw secret, with any prefix', async () => {
  for (const prefix of ['chall_v2', 'chall_v1', 'mlink_v1', 'myapp_v1']) {
    const forged = signToken(claims(), SECRET, prefix);
    const res = await verifyChallenge(forged, { secret: SECRET, prefix });
    if (prefix === 'chall_v2') {
      assert.deepEqual(res, { valid: false, reason: 'bad_signature' }, prefix);
    } else if (prefix === 'chall_v1') {
      // The legacy format: verified with the raw secret until it is removed.
      assert.equal(res.valid, true, prefix);
    } else {
      // A custom prefix carries no version: the raw-secret fallback still
      // accepts tokens issued before chall_v2.
      assert.equal(res.valid, true, prefix);
    }
  }
  // The other direction: a raw-secret tag under chall_v2 is refused, and a
  // sub-key tag under chall_v1 is refused.
  assert.deepEqual(await verifyChallenge(signToken(claims(), SECRET, 'chall_v2'), { secret: SECRET }), {
    valid: false,
    reason: 'bad_signature',
  });
  assert.deepEqual(await verifyChallenge(signToken(claims(), subKey(SECRET), 'chall_v1'), { secret: SECRET }), {
    valid: false,
    reason: 'bad_signature',
  });
});

test('chall_v1 tokens still verify, with the default prefix or prefix: chall_v1', async () => {
  const legacy = signToken(claims(), SECRET, 'chall_v1');
  for (const options of [{}, { prefix: 'chall_v1' }, { prefix: 'chall_v2' }]) {
    const res = await verifyChallenge(legacy, { secret: SECRET, ...options });
    assert.equal(res.valid, true, JSON.stringify(options));
    assert.equal(res.payload.userId, 'u1');
  }
  // From an older secret in a rotation list too.
  const rotated = signToken(claims(), OLDER, 'chall_v1');
  assert.equal((await verifyChallenge(rotated, { secret: [SECRET, OLDER] })).valid, true);
});

test('prefix: chall_v1 at create time mints chall_v2', async () => {
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m', prefix: 'chall_v1' });
  assert.ok(token.startsWith('chall_v2.'));
});

test('a custom prefix signs with the sub-key and still reads raw-secret tokens', async () => {
  const token = await createChallenge({ secret: [SECRET, OLDER], expiresIn: '5m', prefix: 'myapp_v1' });
  const [prefix, body, tag] = token.split('.');
  assert.equal(prefix, 'myapp_v1');
  assert.equal(tag, createHmac('sha256', subKey(SECRET)).update(`${prefix}.${body}`).digest('base64url'));
  assert.equal((await verifyChallenge(token, { secret: [OLDER, SECRET], prefix: 'myapp_v1' })).valid, true);
  const legacy = signToken(claims(), OLDER, 'myapp_v1');
  assert.equal((await verifyChallenge(legacy, { secret: [SECRET, OLDER], prefix: 'myapp_v1' })).valid, true);
  assert.deepEqual(await verifyChallenge(legacy, { secret: SECRET, prefix: 'myapp_v1' }), {
    valid: false,
    reason: 'bad_signature',
  });
});
