/**
 * Byte payloads and footers pass through untouched (not JSON-stringified).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { encrypt, decrypt, sign, verify, decode, generateKey, generateKeyPair } from '../src/index.js';

const bytes = Buffer.from('raw bytes, not json');
const footerBytes = Buffer.from('footer-bytes');

test('v4.local Buffer payload round-trips as the original bytes', () => {
  const key = generateKey();
  const out = decrypt(encrypt(bytes, key), key);
  assert.equal(out, 'raw bytes, not json');
});

test('v4.local Uint8Array payload round-trips as the original bytes', () => {
  const key = generateKey();
  const out = decrypt(encrypt(new Uint8Array(bytes), key), key);
  assert.equal(out, 'raw bytes, not json');
});

test('v4.local Buffer footer is carried verbatim', () => {
  const key = generateKey();
  const token = encrypt({ a: 1 }, key, { footer: footerBytes, expiresIn: '1h' });
  const res = decrypt(token, key, { complete: true });
  assert.equal(res.footer, 'footer-bytes');
});

test('v4.public Buffer payload round-trips as the original bytes', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const out = verify(sign(bytes, secretKey), publicKey);
  assert.equal(out, 'raw bytes, not json');
});

test('v4.public Buffer footer is carried verbatim', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const token = sign({ a: 1 }, secretKey, { footer: footerBytes, expiresIn: '1h' });
  assert.equal(verify(token, publicKey, { complete: true }).footer, 'footer-bytes');
  assert.equal(decode(token).footer, 'footer-bytes');
});
