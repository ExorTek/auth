import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';

import { assertPrefix, decodeToken, hmacSha256, newTokenId, signToken } from '../src/signed-token.js';

const key = Buffer.alloc(32, 0x61);
const other = Buffer.alloc(32, 0x62);

const tagOf = body => createHmac('sha256', key).update(body).digest('base64url');
const forge = encodedPayload => `p.${encodedPayload}.${tagOf(`p.${encodedPayload}`)}`;
const b64u = text => Buffer.from(text).toString('base64url');

test('signToken: <prefix>.<payload>.<HMAC-SHA256 over prefix.payload>', () => {
  assert.equal(signToken({ a: 1 }, key, 'p'), forge(b64u('{"a":1}')));
});

test('hmacSha256: matches node:crypto', () => {
  assert.deepEqual(hmacSha256(key, 'data'), createHmac('sha256', key).update('data').digest());
});

test('decodeToken: round-trip, with one key or a list in any position', () => {
  const token = signToken({ a: 1 }, key, 'p');
  for (const keys of [key, [key, other], [other, key]]) {
    assert.deepEqual(decodeToken(token, keys, 'p'), { payload: { a: 1 } });
  }
});

test('decodeToken: flipped tag byte, wrong key or empty list → bad_signature', () => {
  const token = signToken({ a: 1 }, key, 'p');
  const [prefix, body, tag] = token.split('.');
  const bytes = Buffer.from(tag, 'base64url');
  bytes[0] ^= 0x01;
  assert.deepEqual(decodeToken(`${prefix}.${body}.${bytes.toString('base64url')}`, key, 'p'), {
    reason: 'bad_signature',
  });
  assert.deepEqual(decodeToken(token, other, 'p'), { reason: 'bad_signature' });
  assert.deepEqual(decodeToken(token, [], 'p'), { reason: 'bad_signature' });
});

test('decodeToken: bad shape, wrong prefix or non-canonical tag → malformed', () => {
  const token = signToken({ a: 1 }, key, 'p');
  for (const bad of ['', null, 7, 'p.x', `${token}.x`, `q${token.slice(1)}`, `${token}=`]) {
    assert.deepEqual(decodeToken(bad, key, 'p'), { reason: 'malformed' }, String(bad));
  }
});

test('decodeToken: an authentic but non-object or unparsable payload → malformed', () => {
  for (const raw of ['[]', '1', 'null', '{']) {
    assert.deepEqual(decodeToken(forge(b64u(raw)), key, 'p'), { reason: 'malformed' }, raw);
  }
});

test('assertPrefix: 1-32 chars of [A-Za-z0-9_-], else the factory error', () => {
  const invalid = message => new RangeError(message);
  assert.equal(assertPrefix('a'.repeat(32), 'f.prefix', invalid), 'a'.repeat(32));
  for (const bad of ['', 'a'.repeat(33), 'a.b', 'a b', 'a\n', 7, null, undefined]) {
    assert.throws(() => assertPrefix(bad, 'f.prefix', invalid), RangeError, String(bad));
  }
});

test('newTokenId: 22 base64url characters, fresh each call', () => {
  const id = newTokenId();
  assert.match(id, /^[A-Za-z0-9_-]{22}$/);
  assert.notEqual(id, newTokenId());
});
