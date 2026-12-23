import { test } from 'node:test';
import assert from 'node:assert/strict';

import { makeMergeHeaderBag, makeAssertHeaderString } from '../src/header-bag.js';

class E extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
const Code = { INVALID_ARGUMENT: 'INVALID_ARGUMENT', INVALID_HEADER: 'INVALID_HEADER' };
const merge = makeMergeHeaderBag(E, Code, ['alg', 'crit']);
const code = c => err => err instanceof E && err.code === c;

test('copies own members and leaves an absent bag alone', () => {
  assert.deepEqual(merge({ alg: 'HS256' }, { x: 1, kid: 'k' }, 'f'), { alg: 'HS256', x: 1, kid: 'k' });
  assert.deepEqual(merge({ alg: 'HS256' }, undefined, 'f'), { alg: 'HS256' });
  assert.deepEqual(merge({ alg: 'HS256' }, null, 'f'), { alg: 'HS256' });
});

test('a bag that is not an object is refused', () => {
  for (const bag of ['str', 5, ['a'], true]) {
    assert.throws(() => merge({}, bag, 'f'), code('INVALID_ARGUMENT'));
  }
});

test('reserved names and an own __proto__ member are refused', () => {
  assert.throws(() => merge({}, { alg: 'none' }, 'f'), code('INVALID_HEADER'));
  assert.throws(() => merge({}, { crit: ['x'] }, 'f'), code('INVALID_HEADER'));
  const target = {};
  assert.throws(() => merge(target, JSON.parse('{"__proto__":{"alg":"none"}}'), 'f'), code('INVALID_HEADER'));
  assert.equal(Object.getPrototypeOf(target), Object.prototype);
});

test('typ, kid and cty must be strings', () => {
  for (const name of ['typ', 'kid', 'cty']) {
    for (const value of [123, null, { a: 1 }]) {
      assert.throws(() => merge({}, { [name]: value }, 'f'), code('INVALID_HEADER'));
    }
  }
  const assertString = makeAssertHeaderString(E, Code);
  assert.throws(() => assertString('kid', 5, 'f'), code('INVALID_HEADER'));
  assertString('kid', undefined, 'f');
  assertString('kid', 'k', 'f');
});
