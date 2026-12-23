import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { createApiKey, verifyApiKey, rehashApiKey } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

test('turning peppers on keeps a key minted without one working, flagged for rehash', async () => {
  const store = memoryStore();
  const pepper = randomBytes(32);
  const { key, id } = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store });

  const res = await verifyApiKey(key, { store, peppers: [pepper] });
  assert.equal(res.valid, true);
  assert.equal(res.needsRehash, true);

  assert.equal(await rehashApiKey(key, { store, peppers: [pepper] }), true);
  const record = await store.getById(id);
  assert.equal(record.pepperVersion, 0);

  const after = await verifyApiKey(key, { store, peppers: [pepper] });
  assert.equal(after.valid, true);
  assert.equal(after.needsRehash, undefined);
  // Once migrated, the unpeppered hash is gone: without the pepper the key no longer verifies.
  assert.deepEqual(await verifyApiKey(key, { store }), { valid: false, reason: 'bad_secret' });
});

test('a peppered record never falls back to the unpeppered hash', async () => {
  const store = memoryStore();
  const pepper = randomBytes(32);
  const { key, id } = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store });
  // Simulate a record that claims a pepper but holds an unpeppered hash.
  await store.update(id, { pepperVersion: 0 });
  assert.deepEqual(await verifyApiKey(key, { store, peppers: [pepper] }), { valid: false, reason: 'bad_secret' });
  assert.equal(await rehashApiKey(key, { store, peppers: [pepper] }), false);
});

test('a wrong secret is still bad_secret for an unpeppered record', async () => {
  const store = memoryStore();
  const { key } = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store });
  const other = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store: memoryStore() });
  const forged = `${key.slice(0, key.lastIndexOf('_'))}${other.key.slice(other.key.lastIndexOf('_'))}`;
  assert.deepEqual(await verifyApiKey(forged, { store, peppers: [randomBytes(32)] }), {
    valid: false,
    reason: 'bad_secret',
  });
  assert.equal(await rehashApiKey(forged, { store, peppers: [randomBytes(32)] }), false);
});
