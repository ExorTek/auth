import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { createChallenge, verifyChallenge } from '../src/index.js';

const SECRET = randomBytes(32);
const UA = 'Mozilla/5.0 (X11; Linux x86_64)';

test('expectedUa: matching ua passes, another ua or none fails with ua_mismatch', async () => {
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m', ua: UA });
  assert.equal((await verifyChallenge(token, { secret: SECRET, expectedUa: UA })).valid, true);
  assert.deepEqual(await verifyChallenge(token, { secret: SECRET, expectedUa: 'curl/8.0' }), {
    valid: false,
    reason: 'ua_mismatch',
  });
  const bare = await createChallenge({ secret: SECRET, expiresIn: '5m' });
  assert.deepEqual(await verifyChallenge(bare, { secret: SECRET, expectedUa: UA }), {
    valid: false,
    reason: 'ua_mismatch',
  });
  // Without expectedUa the ua claim is not compared.
  assert.equal((await verifyChallenge(token, { secret: SECRET })).valid, true);
});

test('expectedUa: a non-string throws INVALID_ARGUMENT', async () => {
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m', ua: UA });
  await assert.rejects(verifyChallenge(token, { secret: SECRET, expectedUa: 42 }), {
    name: 'ChallengeError',
    code: 'INVALID_ARGUMENT',
  });
});

test('ipBinding: two spellings of one address match', async () => {
  const pairs = [
    ['::1', '0:0:0:0:0:0:0:1'],
    ['2001:DB8::1', '2001:db8:0:0:0:0:0:1'],
    ['2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001'],
    ['::ffff:192.0.2.7', '192.0.2.7'],
    ['192.0.2.7', '::FFFF:c000:207'],
    ['fe80::1%eth0', 'fe80::1'],
  ];
  for (const [minted, seen] of pairs) {
    const token = await createChallenge({ secret: SECRET, expiresIn: '5m', ipBinding: true, ip: minted });
    assert.equal((await verifyChallenge(token, { secret: SECRET, ip: seen })).valid, true, `${minted} vs ${seen}`);
  }
});

test('ipBinding: different addresses still mismatch', async () => {
  const pairs = [
    ['::1', '::2'],
    ['192.0.2.7', '192.0.2.8'],
    ['192.0.2.7', '::192.0.2.7'],
    ['2001:db8::1', '2001:db8::1:0'],
    ['not-an-ip', 'NOT-AN-IP'],
  ];
  for (const [minted, seen] of pairs) {
    const token = await createChallenge({ secret: SECRET, expiresIn: '5m', ipBinding: true, ip: minted });
    assert.deepEqual(
      await verifyChallenge(token, { secret: SECRET, ip: seen }),
      { valid: false, reason: 'ip_mismatch' },
      `${minted} vs ${seen}`,
    );
  }
});
