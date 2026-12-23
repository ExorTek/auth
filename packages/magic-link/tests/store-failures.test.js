import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  createMagicLink,
  verifyMagicLink,
  listPendingForEmail,
  revokeAllForEmail,
  MagicLinkError,
  ErrorCode,
} from '../src/index.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const store = { put: down, getById: down, consume: down, incrRate: down, listByEmail: down, revokeByEmail: down };
const options = {
  secret: 'thirty-two-byte-secret-for-magic-tests!',
  email: 'a@x.com',
  baseUrl: 'https://app.example/verify',
  expiresIn: '15m',
};

function isStoreError(err) {
  assert.ok(err instanceof MagicLinkError, `got ${err.name}: ${err.message}`);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.cause, driverError);
  return true;
}

test('every magic-link function reports a store outage in its own shape', async () => {
  const { token } = await createMagicLink({
    ...options,
    maxPendingPerEmail: Infinity,
    store: { ...store, put: async () => {} },
  });

  await assert.rejects(createMagicLink({ ...options, store }), isStoreError);
  await assert.rejects(createMagicLink({ ...options, store, maxPerEmail: { count: 3, window: '1m' } }), isStoreError);
  assert.deepEqual(await verifyMagicLink(token, { secret: options.secret, store }), {
    valid: false,
    reason: 'store_unavailable',
  });
  await assert.rejects(listPendingForEmail('a@x.com', { store }), isStoreError);
  await assert.rejects(revokeAllForEmail('a@x.com', { store }), isStoreError);
});

test('a failure while trimming older links is a STORE_ERROR, not a raw driver error', async () => {
  const put = async () => {};
  await assert.rejects(createMagicLink({ ...options, maxPendingPerEmail: 1, store: { ...store, put } }), isStoreError);
});

test('listPendingForEmail accepts the now hook the other calls take', async () => {
  const expiresAt = 2_000;
  const listByEmail = async () => [{ id: 'a', email: 'a@x.com', createdAt: 0, expiresAt }];
  const at = now => listPendingForEmail('a@x.com', { store: { ...store, listByEmail }, now });
  assert.equal((await at(1_000)).length, 1);
  assert.equal((await at(3_000)).length, 0);
});
