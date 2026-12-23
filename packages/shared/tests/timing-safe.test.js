import { test } from 'node:test';
import assert from 'node:assert/strict';

import { timingSafeEqual, timingSafeEqualString } from '../src/timing-safe.js';

test('equal buffers → true', () => {
  const a = Buffer.from('secret');
  const b = Buffer.from('secret');
  assert.equal(timingSafeEqual(a, b), true);
});

test('unequal-content buffers → false', () => {
  assert.equal(timingSafeEqual(Buffer.from('secret'), Buffer.from('secreT')), false);
});

test('unequal-length buffers → false, NEVER throws', () => {
  assert.equal(timingSafeEqual(Buffer.from('a'), Buffer.from('aaa')), false);
  assert.equal(timingSafeEqual(Buffer.from(''), Buffer.from('a')), false);
});

test('accepts Uint8Array input', () => {
  const a = new Uint8Array([1, 2, 3]);
  const b = new Uint8Array([1, 2, 3]);
  assert.equal(timingSafeEqual(a, b), true);
});

test('timingSafeEqualString compares the code units and never throws on length', () => {
  assert.equal(timingSafeEqualString('sécret', 'sécret'), true);
  assert.equal(timingSafeEqualString('secret', 'secreT'), false);
  assert.equal(timingSafeEqualString('a', 'aaa'), false);
  // Same UTF-16 length, different byte length.
  assert.equal(timingSafeEqualString('e', 'é'), false);
});

test('timingSafeEqualString keeps lone surrogates apart', () => {
  // UTF-8 encoding maps every lone surrogate to U+FFFD, so these compared equal.
  assert.equal(timingSafeEqualString('abc\uD800', 'abc\uDBFF'), false);
  assert.equal(timingSafeEqualString('abc\uD800', 'abc\uFFFD'), false);
  assert.equal(timingSafeEqualString('\uD83D\uDE00', '\uD83D\uDE00'), true);
});

test('timingSafeEqualString returns false for a non-string, never coerces or throws', () => {
  const cases = [
    [{ type: 'Buffer', data: [97, 98] }, 'ab'],
    ['ab', { type: 'Buffer', data: [97, 98] }],
    [[97, 98], 'ab'],
    [Buffer.from('ab'), 'ab'],
    [undefined, 'a'],
    ['a', undefined],
    [null, null],
    [undefined, undefined],
    [1, '1'],
  ];
  for (const [a, b] of cases) {
    assert.equal(timingSafeEqualString(/** @type {any} */ (a), /** @type {any} */ (b)), false);
  }
});
