import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EC_CURVES,
  EC_CURVES_INVERSE,
  EC_COORD_BYTES,
  OKP_CURVES,
  OKP_CURVES_INVERSE,
  OKP_KEY_BYTES,
} from '../src/curves.js';

test('curves: EC tables agree', () => {
  assert.equal(EC_CURVES['P-256'], 'prime256v1');
  assert.equal(EC_CURVES_INVERSE.secp384r1, 'P-384');
  assert.deepEqual(Object.keys(EC_CURVES), Object.keys(EC_COORD_BYTES));
  assert.equal(EC_COORD_BYTES['P-256'], 32);
  assert.equal(EC_COORD_BYTES['P-384'], 48);
  assert.equal(EC_COORD_BYTES['P-521'], 66);
  assert.equal(EC_COORD_BYTES.secp256k1, 32);
});

test('curves: OKP tables agree', () => {
  assert.equal(OKP_CURVES.Ed25519, 'ed25519');
  assert.equal(OKP_CURVES_INVERSE.x448, 'X448');
  assert.deepEqual(Object.keys(OKP_CURVES), Object.keys(OKP_KEY_BYTES));
});

test('isSmallOrderEd25519: the identity point with and without the sign bit, not an ordinary key', async () => {
  const { isSmallOrderEd25519 } = await import('../src/curves.js');
  const identity = Buffer.alloc(32);
  identity[0] = 1;
  assert.equal(isSmallOrderEd25519(identity), true);
  identity[31] = 0x80;
  assert.equal(isSmallOrderEd25519(identity), true);
  const rfc8032 = Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex');
  assert.equal(isSmallOrderEd25519(rfc8032), false);
  assert.equal(isSmallOrderEd25519(Buffer.alloc(31)), false);
});
