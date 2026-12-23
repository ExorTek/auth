/**
 * Key construction: `keys.secret` / `keys.public` accept Ed25519 material
 * only, and refuse public keys that would let one signature verify every
 * message.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createPublicKey } from 'node:crypto';

import { keys, sign, verify, generateKeyPair, PasetoError, ErrorCode } from '../src/index.js';

const isInvalidKey = err => err instanceof PasetoError && err.code === ErrorCode.INVALID_KEY;

for (const [name, type, opts] of [
  ['P-256', 'ec', { namedCurve: 'P-256' }],
  ['X25519', 'x25519', {}],
  ['Ed448', 'ed448', {}],
  ['RSA', 'rsa', { modulusLength: 2048 }],
]) {
  test(`keys.secret / keys.public refuse a ${name} KeyObject`, () => {
    const { privateKey, publicKey } = generateKeyPairSync(/** @type {any} */ (type), opts);
    assert.throws(() => keys.secret(privateKey), isInvalidKey);
    assert.throws(() => keys.public(publicKey), isInvalidKey);
  });
}

test('keys.secret / keys.public accept Ed25519 KeyObjects', () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const token = sign({ a: 1 }, keys.secret(privateKey), { expiresIn: '1h' });
  assert.equal(verify(token, keys.public(publicKey)).a, 1);
});

// Small-order Ed25519 encodings: identity, order 2, order 4, an order-8 point,
// and the identity with the sign bit set.
const SMALL_ORDER = [
  '0100000000000000000000000000000000000000000000000000000000000000',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  '0000000000000000000000000000000000000000000000000000000000000000',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  '0100000000000000000000000000000000000000000000000000000000000080',
];

for (const hex of SMALL_ORDER) {
  test(`keys.public refuses the small-order point ${hex.slice(0, 8)}…`, () => {
    assert.throws(() => keys.public(Buffer.from(hex, 'hex')), isInvalidKey);
  });
}

test('keys.public refuses a small-order point given as a KeyObject', () => {
  const x = Buffer.from(SMALL_ORDER[0], 'hex').toString('base64url');
  const keyObject = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
  assert.throws(() => keys.public(keyObject), isInvalidKey);
});

test('a regular Ed25519 public key still imports', () => {
  const { publicKey } = generateKeyPair();
  assert.equal(keys.public(publicKey.export()).purpose, 'public');
});
