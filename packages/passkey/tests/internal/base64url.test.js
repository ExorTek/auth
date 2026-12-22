import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { encode, decode } from '../../src/internal/base64url.js';

describe('internal/base64url', () => {
  test('round-trips bytes without padding', () => {
    assert.equal(encode(new TextEncoder().encode('hello')), 'aGVsbG8');
    assert.equal(decode('aGVsbG8').toString(), 'hello');
  });

  test('accepts canonical = padding', () => {
    assert.equal(decode('aGVsbG8=').toString(), 'hello');
    assert.equal(decode('cXE=').toString(), 'qq');
    assert.equal(decode('cQ==').toString(), 'q');
  });

  test('rejects wrong padding, other alphabets and non-canonical endings', () => {
    for (const bad of ['cQ=', 'aGVsbG8==', 'cQ===', 'a+b/', 'aGVs bG8', 'aGVsbG9']) {
      assert.throws(() => decode(bad), Error, bad);
    }
  });
});
