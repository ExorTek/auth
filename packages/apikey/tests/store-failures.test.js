import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  createApiKey,
  verifyApiKey,
  revokeApiKey,
  revokeAllForUser,
  listApiKeys,
  rehashApiKey,
  ApiKeyError,
  ErrorCode,
} from '../src/index.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const store = {
  put: down,
  getById: down,
  update: down,
  revoke: down,
  revokeAllForUser: down,
  listByUser: down,
};
const peppers = ['a-pepper-of-sixteen-bytes-or-more'];

function isStoreError(err) {
  assert.ok(err instanceof ApiKeyError, `got ${err.name}: ${err.message}`);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.cause, driverError);
  return true;
}

test('every apikey function reports a store outage in its own shape', async () => {
  const working = new Map();
  const { key } = await createApiKey({
    prefix: 'sk_test',
    userId: 'u1',
    scopes: ['a'],
    store: { ...store, put: async record => working.set(record.id, record) },
  });

  await assert.rejects(createApiKey({ prefix: 'sk_test', userId: 'u1', scopes: ['a'], store }), isStoreError);
  assert.deepEqual(await verifyApiKey(key, { store }), { valid: false, reason: 'store_unavailable' });
  await assert.rejects(revokeApiKey(key, { store }), isStoreError);
  await assert.rejects(revokeAllForUser('u1', { store }), isStoreError);
  await assert.rejects(listApiKeys('u1', { store }), isStoreError);
  await assert.rejects(rehashApiKey(key, { store, peppers }), isStoreError);
  // The read succeeds, the write fails.
  const [record] = working.values();
  const readOnly = { ...store, getById: async () => ({ ...record }) };
  const plain = await createApiKey({
    prefix: 'sk_test',
    userId: 'u1',
    scopes: ['a'],
    peppers,
    store: { ...store, put: async r => working.set(r.id, r) },
  });
  readOnly.getById = async () => ({ ...plain.record });
  await assert.rejects(rehashApiKey(plain.key, { store: readOnly, peppers }), isStoreError);
});
