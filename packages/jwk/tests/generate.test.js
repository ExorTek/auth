import { test } from 'node:test';
import assert from 'node:assert/strict';

import { generate } from '../src/generate.js';

test('generate rejects an invalid use, key_ops or kid before generating', async () => {
  for (const bad of [{ use: 'signing' }, { key_ops: 'sign' }, { key_ops: [1] }, { kid: 42 }, { alg: 7 }]) {
    for (const kty of ['EC', 'RSA', 'OKP', 'oct']) {
      await assert.rejects(
        () => generate(kty, bad),
        err => err.code === 'INVALID_ARGUMENT',
        `${kty} ${JSON.stringify(bad)}`,
      );
    }
  }
});

test('generate still accepts valid common options next to kty-specific ones', async () => {
  const { publicJwk } = await generate('EC', {
    curve: 'P-384',
    use: 'sig',
    kid: 'k',
    alg: 'ES384',
    key_ops: ['verify'],
  });
  assert.equal(publicJwk.crv, 'P-384');
  assert.deepEqual(publicJwk.key_ops, ['verify']);
});
