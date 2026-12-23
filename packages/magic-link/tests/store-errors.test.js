import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createMagicLink, revokeAllForEmail, MagicLinkError } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';
import { redisStore } from '../src/stores/redis.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = { isOpen: true, eval: down, get: down, set: down, del: down, sadd: down, srem: down, smembers: down };

function isStoreError(err) {
  assert.ok(err instanceof MagicLinkError);
  assert.equal(err.code, 'STORE_ERROR');
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

test('createMagicLink: a failing rate-limit EVAL is STORE_ERROR', async () => {
  await assert.rejects(
    createMagicLink({
      secret: 'x'.repeat(32),
      email: 'user@example.com',
      baseUrl: 'https://app.example.com/login',
      expiresIn: '15m',
      maxPerEmail: { count: 3, window: '1h' },
      store: redisStore(client),
    }),
    isStoreError,
  );
});

test('a failing record read is STORE_ERROR', async () => {
  await assert.rejects(revokeAllForEmail('user@example.com', { store: redisStore(client) }), isStoreError);
  await assert.rejects(redisStore(client).getById('a'), isStoreError);
});

test('a failing consume EVAL is STORE_ERROR', async () => {
  await assert.rejects(redisStore(client).consume('a'), isStoreError);
});

test('memoryStore rejects bad maxRateKeys with MagicLinkError', () => {
  assert.throws(
    () => memoryStore({ maxRateKeys: 0 }),
    err => err instanceof MagicLinkError && err.code === 'INVALID_ARGUMENT',
  );
});
