import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { create, verify, revoke, generate, introspectionHandler, revocationHandler } from '../src/index.js';
import { OpaqueError, ErrorCode } from '../src/errors.js';

const isInvalidArgument = err => err instanceof OpaqueError && err.code === ErrorCode.INVALID_ARGUMENT;

// A store that counts every call, to prove an oversized token never reaches it.
function countingStore() {
  const map = new Map();
  const calls = { set: 0, get: 0, delete: 0 };
  return {
    calls,
    async set(key, value) {
      calls.set += 1;
      map.set(key, value);
    },
    async get(key) {
      calls.get += 1;
      return map.get(key) ?? null;
    },
    async delete(key) {
      calls.delete += 1;
      return map.delete(key);
    },
  };
}

describe('generate — entropy has an upper bound', () => {
  test('bytes above 128 is refused with a typed error, not a raw runtime error', () => {
    assert.throws(() => generate({ format: 'hex', bytes: 1e9 }), isInvalidArgument);
    assert.throws(() => generate({ format: 'base64url', bytes: 129 }), isInvalidArgument);
    assert.throws(() => generate({ format: 'prefixed', prefix: 'usr', bytes: 129 }), isInvalidArgument);
  });

  test('length above 256 is refused for alphanumeric', () => {
    assert.throws(() => generate({ format: 'alphanumeric', length: 257 }), isInvalidArgument);
    assert.throws(() => generate({ format: 'alphanumeric', length: 1e9 }), isInvalidArgument);
  });

  test('the largest sizes are accepted', () => {
    assert.equal(generate({ format: 'hex', bytes: 128 }).length, 256);
    assert.equal(generate({ format: 'alphanumeric', length: 256 }).length, 256);
  });
});

describe('tokens longer than 512 characters', () => {
  test('create refuses a token that verify could never accept', async () => {
    const store = countingStore();
    await assert.rejects(
      create({ format: 'prefixed', prefix: 'p'.repeat(500), store, expiresIn: '1h' }),
      isInvalidArgument,
    );
    assert.equal(store.calls.set, 0);
  });

  test('verify answers not_found without hashing or touching the store', async () => {
    const store = countingStore();
    assert.deepEqual(await verify('a'.repeat(1_000_000), { store }), { valid: false, reason: 'not_found' });
    assert.deepEqual(await verify('a'.repeat(513), { store }), { valid: false, reason: 'not_found' });
    assert.equal(store.calls.get, 0);
  });

  test('revoke answers false without touching the store', async () => {
    const store = countingStore();
    assert.equal(await revoke('a'.repeat(513), { store }), false);
    assert.equal(store.calls.delete, 0);
  });

  test('the HTTP handlers never reach the store', async () => {
    const store = countingStore();
    const introspect = introspectionHandler({ store, authorize: () => true });
    assert.deepEqual((await introspect({ body: { token: 'a'.repeat(513) } })).body, { active: false });
    const revocation = revocationHandler({ store });
    assert.equal((await revocation({ body: { token: 'a'.repeat(513) } })).status, 200);
    assert.deepEqual(store.calls, { set: 0, get: 0, delete: 0 });
  });

  test('a 512-character token is still looked up', async () => {
    const store = countingStore();
    assert.equal((await verify('a'.repeat(512), { store })).valid, false);
    assert.equal(store.calls.get, 1);
  });
});
