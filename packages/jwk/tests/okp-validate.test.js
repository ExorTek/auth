import { test } from 'node:test';
import assert from 'node:assert/strict';

import { generate, validate, isValid, ErrorCode } from '../src/index.js';

const code = c => err => err.code === c;

// The small-order Ed25519 encodings (identity, order 2, 4 and 8 points,
// and the non-canonical encodings of 0 and 1), as libsodium lists them.
const SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
];

test('validate: a small-order Ed25519 public key is refused, with or without the sign bit', () => {
  for (const hex of SMALL_ORDER) {
    const bytes = Buffer.from(hex, 'hex');
    const signed = Buffer.from(bytes);
    signed[31] |= 0x80;
    for (const x of [bytes, signed]) {
      const jwk = { kty: 'OKP', crv: 'Ed25519', x: x.toString('base64url') };
      assert.throws(() => validate(jwk), code(ErrorCode.INVALID_JWK), hex);
      assert.equal(isValid(jwk), false);
    }
  }
});

test('validate: an ordinary Ed25519 key and the RFC 8032 test key still pass', async () => {
  const { publicJwk } = await generate('OKP', { curve: 'Ed25519' });
  assert.doesNotThrow(() => validate(publicJwk));
  // RFC 8032 §7.1 TEST 1 public key
  const rfc = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
  assert.doesNotThrow(() => validate({ kty: 'OKP', crv: 'Ed25519', x: rfc.toString('base64url') }));
});
