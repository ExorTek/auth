import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createHash } from 'node:crypto';

import { resolveOrCall, resolveHashFn, resolveEncoding, randomBuffer } from '../src/polymorphic.js';

test('resolveOrCall: passes value through unchanged', async () => {
  assert.equal(await resolveOrCall(42), 42);
  assert.equal(await resolveOrCall('x'), 'x');
});

test('resolveOrCall: invokes fn with args, awaits result', async () => {
  assert.equal(await resolveOrCall((a, b) => a + b, 2, 3), 5);
  assert.equal(await resolveOrCall(async () => 'y'), 'y');
});

test('polymorphic re-exports randomBuffer from crypto/random', () => {
  const b = randomBuffer(8);
  assert.equal(b.length, 8);
});

class TestError extends Error {}
const fail = message => new TestError(message);

test('resolveHashFn: defaults to sha256 hex', async () => {
  const h = await resolveHashFn(undefined, fail)('abc');
  assert.equal(h, createHash('sha256').update('abc').digest('hex'));
});

test('resolveHashFn: honours built-in hashAlgo', async () => {
  const h = await resolveHashFn({ hashAlgo: 'sha512' }, fail)('abc');
  assert.equal(h, createHash('sha512').update('abc').digest('hex'));
});

test('resolveHashFn: custom hashFn wins over hashAlgo', async () => {
  const fn = resolveHashFn({ hashAlgo: 'bogus', hashFn: pt => `x:${pt}` }, fail);
  assert.equal(await fn('a'), 'x:a');
});

test('resolveHashFn: unknown hashAlgo throws via fail callback', () => {
  assert.throws(() => resolveHashFn({ hashAlgo: 'md5' }, fail), TestError);
});

test('resolveEncoding: built-ins, case-insensitive', () => {
  const b = Buffer.from([0xfb, 0xff, 0x01]);
  assert.equal(resolveEncoding(undefined, fail)(b), b.toString('base64url'));
  assert.equal(resolveEncoding('BASE64', fail)(b), b.toString('base64'));
  assert.equal(resolveEncoding('hex', fail)(b), 'fbff01');
  assert.match(resolveEncoding('crockford', fail)(b), /^[0-9A-HJKMNP-TV-Z]+$/i);
  assert.match(resolveEncoding('uuid', fail)(b), /^[0-9a-f-]{36}$/);
});

test('resolveEncoding: unknown encoding throws via fail callback', () => {
  assert.throws(() => resolveEncoding('rot13', fail), TestError);
});
