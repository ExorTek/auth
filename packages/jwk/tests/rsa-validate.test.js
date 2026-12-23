import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

import { generate, validate, isValid, ErrorCode } from '../src/index.js';

const code = c => err => err.code === c;

test('validate: RSA 1024-bit modulus is rejected by default', () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
  const jwk = privateKey.export({ format: 'jwk' });
  assert.throws(() => validate(jwk), code(ErrorCode.INVALID_JWK));
  assert.equal(isValid(jwk), false);
});

test('validate: minModulusBits lowers or raises the floor', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
  const jwk = privateKey.export({ format: 'jwk' });
  assert.doesNotThrow(() => validate(jwk, { minModulusBits: 1024 }));
  const { publicJwk } = await generate('RSA', { modulusLength: 2048 });
  assert.doesNotThrow(() => validate(publicJwk));
  assert.throws(() => validate(publicJwk, { minModulusBits: 3072 }), code(ErrorCode.INVALID_JWK));
});

test('validate: minModulusBits must be a positive integer', async () => {
  const { publicJwk } = await generate('RSA');
  for (const bad of [0, -1, 1.5, '2048', NaN]) {
    assert.throws(() => validate(publicJwk, { minModulusBits: bad }), code(ErrorCode.INVALID_ARGUMENT));
  }
});

test('validate: RSA exponent must be odd and >= 3', async () => {
  const { publicJwk } = await generate('RSA');
  // e = 1 -> AQ, e = 4 -> BA, e = 2 -> Ag
  for (const e of ['AQ', 'Ag', 'BA']) {
    assert.throws(() => validate({ ...publicJwk, e }), code(ErrorCode.INVALID_JWK), e);
  }
  assert.doesNotThrow(() => validate({ ...publicJwk, e: 'AQAB' }));
  assert.doesNotThrow(() => validate({ ...publicJwk, e: 'Aw' }));
});

test('validate: RSA private key with "oth" is rejected', async () => {
  const { privateJwk } = await generate('RSA');
  assert.throws(
    () => validate({ ...privateJwk, oth: [{ r: 'AQAB', d: 'AQAB', t: 'AQAB' }] }),
    code(ErrorCode.INVALID_JWK),
  );
});

test('validate: the RSA exponent must be minimally encoded, at least 3 and at most 32 bits', async () => {
  const { publicJwk } = await generate('RSA', { modulusLength: 2048 });
  const withE = e => ({ ...publicJwk, e: Buffer.from(e).toString('base64url') });
  // leading zero bytes: the value 1, and a second encoding of 65537
  assert.throws(() => validate({ ...publicJwk, e: 'AAE' }), code(ErrorCode.INVALID_JWK));
  assert.throws(() => validate({ ...publicJwk, e: 'AAEAAQ' }), code(ErrorCode.INVALID_JWK));
  // 5 bytes and 384 bytes
  assert.throws(() => validate(withE([1, 0, 0, 0, 1])), code(ErrorCode.INVALID_JWK));
  const big = Buffer.alloc(384, 0xff);
  assert.throws(() => validate(withE(big)), code(ErrorCode.INVALID_JWK));
  // 3, 65537 and the largest 32-bit odd value pass
  assert.doesNotThrow(() => validate(withE([3])));
  assert.doesNotThrow(() => validate(publicJwk));
  assert.doesNotThrow(() => validate(withE([0xff, 0xff, 0xff, 0xff])));
});

test('validate: the RSA modulus is capped at 8192 bits by default; maxModulusBits moves the cap', () => {
  const n16k = Buffer.alloc(2048, 0xff); // 16384 bits
  const jwk = { kty: 'RSA', n: n16k.toString('base64url'), e: 'AQAB' };
  assert.throws(() => validate(jwk), code(ErrorCode.INVALID_JWK));
  assert.doesNotThrow(() => validate(jwk, { maxModulusBits: 16384 }));
  assert.throws(() => validate(jwk, { maxModulusBits: 'x' }), code(ErrorCode.INVALID_ARGUMENT));
  assert.throws(() => validate(jwk, { minModulusBits: 4096, maxModulusBits: 2048 }), code(ErrorCode.INVALID_ARGUMENT));
});
