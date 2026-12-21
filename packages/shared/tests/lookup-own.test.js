import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { lookupOwn, hasOwnKey } from '../src/lookup-own.js';

const TABLE = Object.freeze({ a: 1, b: 2 });

describe('lookupOwn', () => {
  test('returns own entries', () => {
    assert.equal(lookupOwn(TABLE, 'a'), 1);
  });

  test('returns undefined for inherited and missing keys', () => {
    for (const key of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'zzz']) {
      assert.equal(lookupOwn(TABLE, key), undefined, key);
      assert.equal(hasOwnKey(TABLE, key), false, key);
    }
  });

  test('returns undefined for non-string keys', () => {
    for (const key of [undefined, null, 1, {}, Symbol('a')]) {
      assert.equal(lookupOwn(TABLE, key), undefined);
      assert.equal(hasOwnKey(TABLE, key), false);
    }
  });
});
