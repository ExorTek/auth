import { test } from 'node:test';
import assert from 'node:assert/strict';

import { create, verify, revoke, introspectionHandler, OpaqueError, ErrorCode } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const store = { set: down, get: down, delete: down };

function isStoreError(err) {
  assert.ok(err instanceof OpaqueError, `got ${err.name}: ${err.message}`);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.cause, driverError);
  return true;
}

test('every opaque function reports a store outage in its own shape', async () => {
  await assert.rejects(create({ format: 'hex', store, expiresIn: '1h' }), isStoreError);
  assert.deepEqual(await verify('some-token', { store }), { valid: false, reason: 'store_unavailable' });
  await assert.rejects(revoke('some-token', { store }), isStoreError);
});

test('introspection stays inactive on an outage and still reports it to onError', async () => {
  const errors = [];
  const handle = introspectionHandler({ store, authorize: () => true, onError: err => errors.push(err) });
  const res = await handle({ body: { token: 'some-token' } });
  assert.deepEqual(res.body, { active: false });
  assert.equal(errors.length, 1);
  isStoreError(errors[0]);
});

test('create: a full store is STORE_FULL on the package error', async () => {
  const full = memoryStore({ maxEntries: 1 });
  try {
    await create({ format: 'hex', store: full, expiresIn: '1h' });
    await assert.rejects(
      create({ format: 'hex', store: full, expiresIn: '1h' }),
      err => err instanceof OpaqueError && err.code === ErrorCode.STORE_FULL && err.status === 503,
    );
  } finally {
    full.stop();
  }
});

test('create: a bad or non-positive expiresIn is an OpaqueError', async () => {
  const set = async () => {};
  for (const expiresIn of ['abc', 0, -1000, '0s']) {
    await assert.rejects(
      create({ format: 'hex', store: { ...store, set }, expiresIn }),
      err => err instanceof OpaqueError && /create\.options\.expiresIn/.test(err.message),
      String(expiresIn),
    );
  }
});

test('verify accepts the now hook create takes', async () => {
  const memory = memoryStore();
  try {
    const { token } = await create({ format: 'hex', store: memory, expiresIn: '1h', now: Date.now() });
    assert.equal((await verify(token, { store: memory })).valid, true);
    assert.equal((await verify(token, { store: memory, now: Date.now() + 7_200_000 })).valid, false);
  } finally {
    memory.stop();
  }
});
