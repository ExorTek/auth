import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createApiKey, listApiKeys } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

test('listApiKeys leaves the storage hash out of every row by default', async () => {
  const store = memoryStore();
  await createApiKey({ prefix: 'sk_live', userId: 'u', scopes: ['read'], store });
  await createApiKey({ prefix: 'sk_live', userId: 'u', scopes: ['write'], store });
  const rows = await listApiKeys('u', { store });
  assert.equal(rows.length, 2);
  for (const row of rows) {
    assert.equal(Object.hasOwn(row, 'hash'), false);
    assert.equal(typeof row.id, 'string');
  }
  // The store itself still holds the hash.
  assert.equal(typeof (await store.getById(rows[0].id)).hash, 'string');
});

test('listApiKeys returns the hash with includeHash: true', async () => {
  const store = memoryStore();
  const { record } = await createApiKey({ prefix: 'sk_live', userId: 'u', scopes: ['read'], store });
  const [row] = await listApiKeys('u', { store, includeHash: true });
  assert.equal(row.hash, record.hash);
});
