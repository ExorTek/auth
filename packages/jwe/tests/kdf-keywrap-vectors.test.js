/**
 * Known-answer tests for the two key-management primitives that sit under
 * ECDH-ES and A*KW: the Concat KDF (RFC 7518 Appendix C) and AES Key Wrap
 * (RFC 3394 section 4).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { concatKdf } from '../src/internal/concatkdf.js';
import { aesKeyWrap, aesKeyUnwrap } from '../src/internal/keywrap.js';
import { JweError, ErrorCode } from '../src/index.js';

const hex = value => Buffer.from(value.replace(/\s+/g, ''), 'hex');

test('Concat KDF matches RFC 7518 Appendix C (A128GCM, apu Alice, apv Bob)', () => {
  const z = Buffer.from([
    158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128, 106, 72,
    246, 218, 167, 121, 140, 254, 144, 196,
  ]);
  const key = concatKdf(z, 128, 'A128GCM', Buffer.from('Alice'), Buffer.from('Bob'));
  assert.equal(key.toString('base64url'), 'VqqN6vgjbSBcIijNcacQGg');
});

test('Concat KDF fills a 512-bit key from two digest blocks and binds the length', () => {
  const z = Buffer.alloc(32, 7);
  const long = concatKdf(z, 512, 'A256CBC-HS512');
  assert.equal(long.length, 64);
  assert.notDeepEqual(long.subarray(0, 32), long.subarray(32));
  // The bit length is bound into OtherInfo, so a shorter request is not a prefix.
  assert.notDeepEqual(concatKdf(z, 256, 'A256CBC-HS512'), long.subarray(0, 32));
});

const KEK_128 = hex('000102030405060708090A0B0C0D0E0F');
const KEK_256 = hex('000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F');
const DATA_128 = hex('00112233445566778899AABBCCDDEEFF');
const DATA_256 = hex('00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F');

const RFC3394 = [
  ['4.1 128-bit data under a 128-bit KEK', KEK_128, DATA_128, '1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5'],
  ['4.3 128-bit data under a 256-bit KEK', KEK_256, DATA_128, '64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7'],
  [
    '4.6 256-bit data under a 256-bit KEK',
    KEK_256,
    DATA_256,
    '28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21',
  ],
];

for (const [name, kek, data, expected] of RFC3394) {
  test(`AES Key Wrap matches RFC 3394 §${name}`, () => {
    const wrapped = aesKeyWrap(kek, data);
    assert.equal(wrapped.toString('hex').toUpperCase(), expected);
    assert.deepEqual(aesKeyUnwrap(kek, wrapped), data);
  });
}

test('AES Key Unwrap refuses a tampered wrap with DECRYPTION_FAILED', () => {
  const wrapped = aesKeyWrap(KEK_128, DATA_128);
  wrapped[3] ^= 0x01;
  assert.throws(
    () => aesKeyUnwrap(KEK_128, wrapped),
    err => err instanceof JweError && err.code === ErrorCode.DECRYPTION_FAILED,
  );
  assert.throws(
    () => aesKeyUnwrap(KEK_256, aesKeyWrap(KEK_128, DATA_128)),
    err => err.code === ErrorCode.DECRYPTION_FAILED,
  );
});
