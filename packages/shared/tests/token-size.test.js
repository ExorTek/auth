import { test } from 'node:test';
import assert from 'node:assert/strict';

import { DEFAULT_MAX_TOKEN_SIZE, DEFAULT_MAX_JSON_SIZE, assertTokenSize } from '../src/token-size.js';

const fail = (bytes, max) => new RangeError(`${bytes} > ${max}`);

test('defaults', () => {
  assert.equal(DEFAULT_MAX_TOKEN_SIZE, 8192);
  assert.equal(DEFAULT_MAX_JSON_SIZE, 65_536);
});

test('a string at the limit passes, one byte over throws the caller error', () => {
  assertTokenSize('a'.repeat(10), 10, fail);
  assert.throws(() => assertTokenSize('a'.repeat(11), 10, fail), { name: 'RangeError', message: '11 > 10' });
});

test('size is measured in UTF-8 bytes, not UTF-16 code units', () => {
  assert.throws(() => assertTokenSize('é'.repeat(6), 10, fail), { message: '12 > 10' });
});

test('a non-string is left for the parser to reject', () => {
  assertTokenSize(undefined, 1, fail);
  assertTokenSize({}, 1, fail);
});
