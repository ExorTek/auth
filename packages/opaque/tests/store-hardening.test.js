import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { create, verify } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';
import { OpaqueError, ErrorCode } from '../src/errors.js';

describe('verify — expiry is enforced by the package', () => {
  // A store that ignores `expiresIn`, as a careless custom store might.
  function forgetfulStore() {
    const map = new Map();
    return {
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

  test('an expired token is not valid even when the store never drops it', async () => {
    const store = forgetfulStore();
    const { token } = await create({
      format: 'hex',
      store,
      expiresIn: '1h',
      metadata: { sub: 'u1' },
      now: Date.now() - 2 * 3600_000,
    });
    assert.deepEqual(await verify(token, { store }), { valid: false, reason: 'not_found' });
  });

  test('a live token still verifies and its metadata carries no internal fields', async () => {
    const store = forgetfulStore();
    const { token } = await create({ format: 'hex', store, expiresIn: '1h', metadata: { sub: 'u1' } });
    const res = await verify(token, { store });
    assert.equal(res.valid, true);
    assert.deepEqual(res.metadata, { sub: 'u1' });
  });

  test('a non-expiring token has no expiry to enforce', async () => {
    const store = forgetfulStore();
    const { token } = await create({ format: 'hex', store, expiresIn: null, metadata: { sub: 'u1' }, now: 0 });
    assert.equal((await verify(token, { store })).valid, true);
  });

  test('a record written before expiry was stored (no _exp) still verifies', async () => {
    const store = forgetfulStore();
    const { token, hash } = await create({ format: 'hex', store, expiresIn: null });
    await store.set(hash, { sub: 'legacy' });
    assert.deepEqual((await verify(token, { store })).metadata, { sub: 'legacy' });
  });

  test('caller metadata may not use the reserved _exp key', async () => {
    await assert.rejects(
      create({ format: 'hex', store: forgetfulStore(), expiresIn: null, metadata: { _exp: 0 } }),
      err => err instanceof OpaqueError && err.code === ErrorCode.INVALID_ARGUMENT && /_exp/.test(err.message),
    );
  });
});

describe('memoryStore — isolation and bounds', () => {
  test('mutating a verified record does not change the stored one', async () => {
    const store = memoryStore();
    const { token } = await create({ format: 'hex', store, expiresIn: '1h', metadata: { scope: 'read' } });
    const first = await verify(token, { store });
    first.metadata.scope = 'admin';
    assert.equal((await verify(token, { store })).metadata.scope, 'read');
    store.stop();
  });

  test('mutating the object passed to create does not change the stored one', async () => {
    const store = memoryStore();
    const metadata = { scope: 'read' };
    const { token } = await create({ format: 'hex', store, expiresIn: '1h', metadata });
    metadata.scope = 'admin';
    assert.equal((await verify(token, { store })).metadata.scope, 'read');
    store.stop();
  });

  test('a full store refuses a new token instead of evicting a live one', async () => {
    const store = memoryStore({ maxEntries: 2 });
    await store.set('a', {});
    await store.set('b', {});
    await assert.rejects(store.set('c', {}), err => err.code === 'STORE_FULL');
    assert.ok(await store.get('a'), 'the oldest live token survives');
    assert.ok(await store.get('b'));
    store.stop();
  });

  test('expired entries make room', async () => {
    const store = memoryStore({ maxEntries: 1 });
    await store.set('a', {}, { expiresIn: 1 });
    await new Promise(r => setTimeout(r, 15));
    await store.set('b', {});
    assert.ok(await store.get('b'));
    store.stop();
  });

  test('overwriting an existing key never counts as growth', async () => {
    const store = memoryStore({ maxEntries: 1 });
    await store.set('a', { v: 1 });
    await store.set('a', { v: 2 });
    assert.deepEqual(await store.get('a'), { v: 2 });
    store.stop();
  });
});
