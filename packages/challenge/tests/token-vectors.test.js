import { test } from 'node:test';
import assert from 'node:assert/strict';

import { LEGACY_PREFIX, assertPrefix, decode, decodeVersioned, sign, signVersioned } from '../src/token.js';

// Fixed secrets and payloads: these strings are the wire format. A change here
// breaks every outstanding token.
const secret = Buffer.alloc(32, 0x61);
const older = Buffer.alloc(32, 0x62);

const payload = { jti: 'AAAAAAAAAAAAAAAAAAAAAA', iat: 1700000000, exp: 1700000300, userId: 'usr_1' };
// The v1 format, signed with the raw secret: still verified, never issued.
const token =
  'chall_v1.eyJqdGkiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjE3MDAwMDAzMDAsInVzZXJJZCI6InVzcl8xIn0.OZo1bwSOqMIKcbfLQz2ybqsBf56jQ4pk_bZjkjASMmA';
// The v2 format, signed with HMAC-SHA256(secret, 'exortek/challenge/v2/sig').
const tokenV2 =
  'chall_v2.eyJqdGkiOiJBQUFBQUFBQUFBQUFBQUFBQUFBQUFBIiwiaWF0IjoxNzAwMDAwMDAwLCJleHAiOjE3MDAwMDAzMDAsInVzZXJJZCI6InVzcl8xIn0.aAvPOXgAxLVcuAaF0Bah7fPpWQpvqh4lwO46Kn06kt0';
const custom = 'server_challenge.eyJqdGkiOiJ4IiwiaWF0IjoxLCJleHAiOjJ9.9OWTzzZxxbjzJCJUjFZFIDvkkcPoYEbtEFfo3HaAQlo';

const flipTagByte = (value, index) => {
  const [prefix, body, tag] = value.split('.');
  const bytes = Buffer.from(tag, 'base64url');
  bytes[index] ^= 0x01;
  return `${prefix}.${body}.${bytes.toString('base64url')}`;
};

test('sign: exact token output is stable', () => {
  assert.equal(sign(payload, secret, LEGACY_PREFIX), token);
  assert.equal(signVersioned(payload, secret, 'chall_v2'), tokenV2);
  assert.equal(sign({ jti: 'x', iat: 1, exp: 2 }, older, 'server_challenge'), custom);
});

test('decode: accepts the pinned tokens, alone or from a rotation list', () => {
  assert.deepEqual(decode(token, secret, LEGACY_PREFIX), { payload });
  assert.deepEqual(decode(token, [older, secret], LEGACY_PREFIX), { payload });
  assert.deepEqual(decodeVersioned(token, [older, secret], 'chall_v2'), { payload });
  assert.deepEqual(decodeVersioned(tokenV2, [older, secret], 'chall_v2'), { payload });
  assert.deepEqual(decodeVersioned(tokenV2, [secret], 'chall_v1'), { payload });
  assert.deepEqual(decode(custom, [secret, older], 'server_challenge'), { payload: { jti: 'x', iat: 1, exp: 2 } });
});

test('decode: a single flipped tag byte → bad_signature', () => {
  for (const index of [0, 15, 31]) {
    assert.deepEqual(decode(flipTagByte(token, index), [secret, older], LEGACY_PREFIX), { reason: 'bad_signature' });
    assert.deepEqual(decodeVersioned(flipTagByte(tokenV2, index), [secret, older], 'chall_v2'), {
      reason: 'bad_signature',
    });
  }
});

test('decode: truncated or extended tag → bad_signature', () => {
  const [prefix, body, tag] = token.split('.');
  const bytes = Buffer.from(tag, 'base64url');
  for (const changed of [bytes.subarray(0, 31), Buffer.concat([bytes, Buffer.alloc(1)]), Buffer.alloc(0)]) {
    assert.deepEqual(decode(`${prefix}.${body}.${changed.toString('base64url')}`, secret, LEGACY_PREFIX), {
      reason: 'bad_signature',
    });
  }
});

test('assertPrefix: returns a valid prefix, else throws the factory error with the pinned message', () => {
  assert.equal(
    assertPrefix('a_B-1', 'f.prefix', m => new TypeError(m)),
    'a_B-1',
  );
  assert.throws(
    () => assertPrefix('has.dot', 'f.prefix', m => new RangeError(m)),
    err =>
      err instanceof RangeError &&
      err.message ===
        `f.prefix must match /^[A-Za-z0-9_-]{1,32}$/ (letters, digits, '_' or '-', 1-32 chars — no '.' since it's the token delimiter); got "has.dot"`,
  );
});
