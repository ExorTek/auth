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

// raw: true returns the exact bytes

const binary = Buffer.from([0xff, 0xfe, 0x00, 0x41]);

test('raw: true returns a binary v4.local payload as the original bytes', () => {
  const key = generateKey();
  const out = decrypt(encrypt(binary, key), key, { raw: true });
  assert.ok(Buffer.isBuffer(out));
  assert.deepEqual(out, binary);
});

test('raw: true returns a binary v4.public payload and footer as bytes', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const token = sign(binary, secretKey, { footer: Buffer.from([0x80, 0x01]) });
  const res = verify(token, publicKey, { raw: true, complete: true });
  assert.deepEqual(res.payload, binary);
  assert.deepEqual(res.footer, Buffer.from([0x80, 0x01]));
  assert.equal(res.purpose, 'public');
});

test('without raw the payload is still decoded as text', () => {
  const key = generateKey();
  assert.equal(typeof decrypt(encrypt(binary, key), key), 'string');
});

test('raw: true still validates the claims of a claims payload', () => {
  const key = generateKey();
  const expired = encrypt({ exp: new Date(Date.now() - 1000).toISOString() }, key);
  assert.throws(() => decrypt(expired, key, { raw: true }), { code: 'TOKEN_EXPIRED' });
  const ok = encrypt({ a: 1 }, key, { expiresIn: '1h' });
  assert.equal(JSON.parse(decrypt(ok, key, { raw: true }).toString('utf8')).a, 1);
});
