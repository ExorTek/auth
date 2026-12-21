import { test } from 'node:test';
import assert from 'node:assert/strict';

import { thumbprint, validate } from '../src/index.js';
import { canonicalise } from '../src/internal/canonical.js';

const NAMES = ['constructor', '__proto__', 'toString', 'hasOwnProperty'];

test('thumbprint: inherited names are not a kty', async () => {
  for (const kty of NAMES) {
    await assert.rejects(thumbprint({ kty }), err => err.code === 'UNSUPPORTED_KTY', kty);
    assert.throws(
      () => canonicalise({ kty }),
      err => err.code === 'UNSUPPORTED_KTY',
      kty,
    );
  }
});

test('thumbprint: inherited names are not a digest', async () => {
  const jwk = { kty: 'oct', k: 'AAAA' };
  for (const digest of NAMES) {
    await assert.rejects(thumbprint(jwk, digest), err => err.code === 'UNSUPPORTED_ALGORITHM', digest);
  }
});

test('validate: inherited names are not a curve', () => {
  for (const crv of NAMES) {
    for (const kty of ['EC', 'OKP']) {
      assert.throws(
        () => validate({ kty, crv, x: 'AA', y: 'AA' }),
        err => err.code === 'UNSUPPORTED_CURVE',
        `${kty} ${crv}`,
      );
    }
  }
});
