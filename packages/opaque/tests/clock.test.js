import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { create, verify } from '../src/index.js';
import { OpaqueError, ErrorCode } from '../src/errors.js';

// A store that keeps whatever it is given and never expires anything, so the
// package's own expiry check is the only one in play.
function rawStore() {
  const map = new Map();
  return {
    map,
    async set(key, value) {
      map.set(key, value);
    },
    async get(key) {
      return map.get(key) ?? null;
    },
    async delete(key) {
      return map.delete(key);
    },
  };
}

const isInvalidArgument = err =>
  err instanceof OpaqueError && err.code === ErrorCode.INVALID_ARGUMENT && /now/.test(err.message);

describe('now — must be a finite number of milliseconds', () => {
  for (const now of [NaN, Infinity, -Infinity, '0', String(Date.now()), null]) {
    test(`create refuses now: ${String(now)}`, async () => {
      const store = rawStore();
      await assert.rejects(create({ format: 'hex', store, expiresIn: 1000, now }), isInvalidArgument);
      assert.equal(store.map.size, 0, 'nothing was written');
    });

    test(`verify refuses now: ${String(now)}`, async () => {
      const store = rawStore();
      const { token } = await create({ format: 'hex', store, expiresIn: 1000 });
      await assert.rejects(verify(token, { store, now }), isInvalidArgument);
    });
  }

  test('an explicit numeric now is still honoured', async () => {
    const store = rawStore();
    const { token, expiresAt } = await create({ format: 'hex', store, expiresIn: 1000, now: 5000 });
    assert.equal(expiresAt.getTime(), 6000);
    assert.equal((await verify(token, { store, now: 5999 })).valid, true);
    assert.equal((await verify(token, { store, now: 6000 })).valid, false);
  });
});

describe('a stored expiry that is not a number counts as expired', () => {
  for (const exp of [null, '01000', 'later', NaN, {}]) {
    test(`_exp: ${JSON.stringify(exp)} → not_found`, async () => {
      const store = rawStore();
      const { token, hash } = await create({ format: 'hex', store, expiresIn: null });
      await store.set(hash, { sub: 'u1', _exp: exp });
      assert.deepEqual(await verify(token, { store }), { valid: false, reason: 'not_found' });
    });
  }
});
