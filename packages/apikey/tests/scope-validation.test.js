import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createApiKey, ApiKeyError, ErrorCode } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

const isInvalidArgument = err =>
  err instanceof ApiKeyError && err.code === ErrorCode.INVALID_ARGUMENT && /scopes/.test(err.message);

const create = scopes => createApiKey({ prefix: 'sk_live', userId: 'u1', scopes, store: memoryStore() });

test('a malformed scope is refused at create', async () => {
  for (const bad of ['', ' ', 'read write', 'read\twrite', 'x'.repeat(129), 'read\n', 'read\x00', 'ünicode', 'a,b']) {
    await assert.rejects(create([bad]), isInvalidArgument, JSON.stringify(bad));
  }
});

test('more than 64 scopes is refused at create', async () => {
  const many = Array.from({ length: 65 }, (_, i) => `s${i}`);
  await assert.rejects(create(many), isInvalidArgument);
  const { record } = await create(many.slice(0, 64));
  assert.equal(record.scopes.length, 64);
});

test('well-formed scopes, wildcards included, are accepted', async () => {
  const scopes = [
    'read',
    'write:posts',
    'read:*',
    '*',
    'org.team_a-1',
    'repo/read',
    'https://api.example.com/read',
    'x'.repeat(128),
  ];
  const { record } = await create(scopes);
  assert.deepEqual(record.scopes, scopes);
});
