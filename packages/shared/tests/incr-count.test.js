import { test } from 'node:test';
import assert from 'node:assert/strict';

import { readIncrCount } from '../src/incr-count.js';

const makeError = message => new RangeError(message);

test('returns a positive integer count', () => {
  assert.equal(readIncrCount({ count: 1 }, 'store.incr', makeError), 1);
  assert.equal(readIncrCount({ count: 7, expiresAt: 0 }, 'store.incr', makeError), 7);
});

for (const [label, reply] of [
  ['undefined', undefined],
  ['null', null],
  ['a bare number', 1],
  ['a [count, ttl] pair', [1, 30]],
  ['an object without count', {}],
  ['a string count', { count: '1' }],
  ['count 0', { count: 0 }],
  ['a negative count', { count: -3 }],
  ['a fractional count', { count: 1.5 }],
  ['NaN', { count: Number.NaN }],
  ['Infinity', { count: Infinity }],
]) {
  test(`throws the caller's error for ${label}`, () => {
    assert.throws(
      () => readIncrCount(reply, 'verifyX.store.incr', makeError),
      err => {
        assert.ok(err instanceof RangeError);
        assert.match(err.message, /^verifyX\.store\.incr must resolve to \{ count: <positive integer> \}; got /);
        return true;
      },
    );
  });
}

test('the message names what came back without echoing the reply', () => {
  assert.throws(() => readIncrCount([1, 30], 'x', makeError), { message: /got an array$/ });
  assert.throws(() => readIncrCount(5, 'x', makeError), { message: /got the number 5$/ });
  assert.throws(() => readIncrCount({ count: '1' }, 'x', makeError), { message: /got \{ count: string \}$/ });
  assert.throws(() => readIncrCount({ count: 0 }, 'x', makeError), { message: /got \{ count: 0 \}$/ });
});
