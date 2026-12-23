/**
 * Registered-claim defaults: `exp` is required unless the caller opts out,
 * a future `iat` is refused, impossible calendar dates are refused, and a
 * negative clock tolerance is an argument error.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { encrypt, decrypt, sign, verify, generateKey, generateKeyPair, PasetoError, ErrorCode } from '../src/index.js';
import { validateClaims } from '../src/internal/claims.js';

const code = expected => err => err instanceof PasetoError && err.code === expected;

test('a token without exp is refused by default', () => {
  const key = generateKey();
  const { secretKey, publicKey } = generateKeyPair();
  const local = encrypt({ a: 1 }, key);
  const pub = sign({ a: 1 }, secretKey);
  assert.throws(() => decrypt(local, key), code(ErrorCode.CLAIM_MISMATCH));
  assert.throws(() => verify(pub, publicKey), code(ErrorCode.CLAIM_MISMATCH));
});

test('requireExp: false accepts a token without exp', () => {
  const key = generateKey();
  assert.equal(decrypt(encrypt({ a: 1 }, key), key, { requireExp: false }).a, 1);
});

test('a token with exp passes the default', () => {
  const key = generateKey();
  assert.equal(decrypt(encrypt({ a: 1 }, key, { expiresIn: '1h' }), key).a, 1);
});

test('a future iat is refused by default, within clockTolerance it passes', () => {
  const key = generateKey();
  const iat = new Date(Date.now() + 60_000).toISOString();
  const token = encrypt({ iat }, key, { iat: false, expiresIn: '1h' });
  assert.throws(() => decrypt(token, key), code(ErrorCode.CLAIM_MISMATCH));
  assert.equal(decrypt(token, key, { clockTolerance: '2m' }).iat, iat);
});

test('exp boundary: refused at the exact second, accepted one millisecond before', () => {
  const now = new Date('2030-01-01T00:00:00.000Z');
  assert.throws(() => validateClaims({ exp: '2030-01-01T00:00:00Z' }, {}, now), code(ErrorCode.TOKEN_EXPIRED));
  validateClaims({ exp: '2030-01-01T00:00:00.001Z' }, {}, now);
});

for (const bad of [
  '2027-02-31T00:00:00Z',
  '2027-02-29T00:00:00Z',
  '2027-04-31T00:00:00Z',
  '2027-13-01T00:00:00Z',
  '2027-01-01T24:00:00Z',
  '2027-01-01T23:60:00Z',
  '2027-02-30T10:00:00+02:00',
]) {
  test(`impossible date ${bad} is refused`, () => {
    const key = generateKey();
    const token = encrypt({ exp: bad }, key, { iat: false });
    assert.throws(() => decrypt(token, key), code(ErrorCode.INVALID_TOKEN));
  });
}

test('real dates with an offset and a leap day still parse', () => {
  const now = new Date('2020-01-01T00:00:00Z');
  for (const ok of ['2028-02-29T00:00:00Z', '2099-01-01T00:30:00+05:30', '2099-01-01T00:00:00.123-08:00']) {
    validateClaims({ exp: ok }, {}, now);
  }
});

test('a negative clockTolerance is refused', () => {
  const key = generateKey();
  const token = encrypt({ a: 1 }, key, { expiresIn: '1h' });
  for (const clockTolerance of ['-1h', '-1s']) {
    assert.throws(() => decrypt(token, key, { clockTolerance }), code(ErrorCode.INVALID_ARGUMENT));
  }
});
