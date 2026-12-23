import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { create, verify, introspectionHandler } from '../src/index.js';
import { OpaqueError, ErrorCode } from '../src/errors.js';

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

describe('introspection reply carries exp and iat (RFC 7662 §2.2)', () => {
  test('a token with an expiry reports exp and iat in seconds', async () => {
    const store = rawStore();
    const now = Date.now();
    const { token, expiresAt } = await create({
      format: 'hex',
      store,
      expiresIn: '1h',
      metadata: { sub: 'u1' },
      now,
    });
    const handler = introspectionHandler({ store, authorize: () => true });
    const { body } = await handler({ body: { token } });
    assert.deepEqual(body, {
      sub: 'u1',
      exp: Math.floor(expiresAt.getTime() / 1000),
      iat: Math.floor(now / 1000),
      active: true,
    });
  });

  test('a non-expiring token reports iat only', async () => {
    const store = rawStore();
    const { token } = await create({ format: 'hex', store, expiresIn: null, metadata: { sub: 'u1' }, now: 5_000 });
    const { body } = await introspectionHandler({ store, authorize: () => true })({ body: { token } });
    assert.deepEqual(body, { sub: 'u1', iat: 5, active: true });
  });

  test('a record written before iat was stored reports neither', async () => {
    const store = rawStore();
    const { token, hash } = await create({ format: 'hex', store, expiresIn: null });
    await store.set(hash, { sub: 'legacy' });
    const { body } = await introspectionHandler({ store, authorize: () => true })({ body: { token } });
    assert.deepEqual(body, { sub: 'legacy', active: true });
  });

  test('the record times win over metadata keys of the same name', async () => {
    const store = rawStore();
    const now = Date.now();
    const { token } = await create({
      format: 'hex',
      store,
      expiresIn: 60_000,
      metadata: { exp: 1, iat: 1 },
      now,
    });
    const { body } = await introspectionHandler({ store, authorize: () => true })({ body: { token } });
    assert.equal(body.exp, Math.floor((now + 60_000) / 1000));
    assert.equal(body.iat, Math.floor(now / 1000));
  });

  test('verify still returns only the caller metadata', async () => {
    const store = rawStore();
    const { token } = await create({ format: 'hex', store, expiresIn: '1h', metadata: { sub: 'u1' } });
    assert.deepEqual((await verify(token, { store })).metadata, { sub: 'u1' });
  });

  test('caller metadata may not use the reserved _iat key', async () => {
    await assert.rejects(
      create({ format: 'hex', store: rawStore(), expiresIn: null, metadata: { _iat: 0 } }),
      err => err instanceof OpaqueError && err.code === ErrorCode.INVALID_ARGUMENT && /_iat/.test(err.message),
    );
  });
});
