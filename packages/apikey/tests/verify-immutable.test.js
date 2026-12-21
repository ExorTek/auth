import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createApiKey, verifyApiKey } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

test('verifyApiKey: the returned scopes are frozen and cannot escalate the stored key', async () => {
  const store = memoryStore();
  const { key } = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read:users'], store });

  const first = await verifyApiKey(key, { store });
  assert.equal(first.valid, true);
  assert.throws(() => first.scopes.push('admin:*'), TypeError);
  assert.ok(Object.isFrozen(first.scopes));

  const second = await verifyApiKey(key, { store, requiredScopes: ['admin:x'] });
  assert.equal(second.valid, false);
  assert.equal(second.reason, 'missing_scope');
});
