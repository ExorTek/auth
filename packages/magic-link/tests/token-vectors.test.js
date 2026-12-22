import { test } from 'node:test';
import assert from 'node:assert/strict';

import { assertPrefix, decode, decodeVersioned, deriveKeys, emailDigest, sign } from '../src/token.js';

// Fixed secret and payloads: these strings are the wire format. A change here
// breaks every outstanding link.
const secret = Buffer.alloc(32, 0x61);
const keys = deriveKeys(secret);

const payload = {
  id: 'AAAAAAAAAAAAAAAAAAAAAA',
  iat: 1700000000,
  exp: 1700000900,
  eh: 'dMeZ1nUTKk3aTFWri6RwuHY3ib6ERfE3SgepMAND-6I',
};
const token =
  'mlink_v2.eyJpZCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUEiLCJpYXQiOjE3MDAwMDAwMDAsImV4cCI6MTcwMDAwMDkwMCwiZWgiOiJkTWVaMW5VVEtrM2FURldyaTZSd3VIWTNpYjZFUmZFM1NnZXBNQU5ELTZJIn0.n6wzeYP_zrJounnXNs0wuVZ35i7vDU5lv-EqqarlpS4';
const legacy = 'mlink_v1.eyJpZCI6IngiLCJpYXQiOjEsImV4cCI6Mn0.MPiZSCPbIipdDFt8f1NiP4gfWKPpj50ewCUPBMMnf4A';

const flipTagByte = (value, index) => {
  const [prefix, body, tag] = value.split('.');
  const bytes = Buffer.from(tag, 'base64url');
  bytes[index] ^= 0x01;
  return `${prefix}.${body}.${bytes.toString('base64url')}`;
};

test('sign: exact token output is stable', () => {
  assert.equal(emailDigest(keys.email, 'user@example.com'), payload.eh);
  assert.equal(sign(payload, keys.sig), token);
  assert.equal(sign({ id: 'x', iat: 1, exp: 2 }, secret, 'mlink_v1'), legacy);
});

test('decodeVersioned: accepts the pinned v2 and v1 tokens', () => {
  assert.deepEqual(decode(token, keys.sig), { payload });
  assert.deepEqual(decodeVersioned(token, secret, 'mlink_v2'), { payload, emailKey: keys.email });
  assert.deepEqual(decodeVersioned(legacy, secret, 'mlink_v2'), {
    payload: { id: 'x', iat: 1, exp: 2 },
    emailKey: secret,
  });
});

test('decode: a single flipped tag byte → bad_signature', () => {
  for (const index of [0, 15, 31]) {
    assert.deepEqual(decode(flipTagByte(token, index), keys.sig), { reason: 'bad_signature' });
  }
});

test('decode: truncated or extended tag → bad_signature', () => {
  const [prefix, body, tag] = token.split('.');
  const bytes = Buffer.from(tag, 'base64url');
  for (const changed of [bytes.subarray(0, 31), Buffer.concat([bytes, Buffer.alloc(1)]), Buffer.alloc(0)]) {
    assert.deepEqual(decode(`${prefix}.${body}.${changed.toString('base64url')}`, keys.sig), {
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
