import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { createApiKey, verifyApiKey, ApiKeyError, ErrorCode } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

// Peppers are normalised once per array; a change to the array must still be seen.
test('a peppers array changed in place between calls is re-read', async () => {
  const store = memoryStore();
  const first = 'p'.repeat(32);
  const second = 'q'.repeat(32);
  const peppers = [first];
  const { key } = await createApiKey({ prefix: 'sk_live', userId: 'u', scopes: ['read'], store, peppers });
  assert.equal((await verifyApiKey(key, { store, peppers })).valid, true);

  peppers[0] = second;
  assert.deepEqual(await verifyApiKey(key, { store, peppers }), { valid: false, reason: 'bad_secret' });

  peppers.push(first);
  const res = await verifyApiKey(key, { store, peppers });
  assert.equal(res.valid, true);
  assert.equal(res.needsRehash, true);

  peppers.push('short');
  await assert.rejects(
    verifyApiKey(key, { store, peppers }),
    err => err instanceof ApiKeyError && err.code === ErrorCode.INVALID_PEPPER,
  );
});

test('the same peppers array verifies many keys', async () => {
  const store = memoryStore();
  const peppers = [randomBytes(32), randomBytes(32)];
  const keys = [];
  for (let i = 0; i < 5; i++) {
    keys.push((await createApiKey({ prefix: 'sk_live', userId: 'u', scopes: ['read'], store, peppers })).key);
  }
  for (const key of keys) {
    assert.equal((await verifyApiKey(key, { store, peppers })).valid, true);
  }
});
