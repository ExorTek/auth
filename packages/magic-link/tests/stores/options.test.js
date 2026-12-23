import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { memoryStore } from '../../src/stores/memory.js';
import { redisStore } from '../../src/stores/redis.js';
import { MagicLinkError, ErrorCode } from '../../src/index.js';

// A misspelt option used to fall back to its default without a word:
// `{ prefix: 'app1:' }` left the keys under the default prefix, so two
// applications on one Redis shared a key space.
// Only the factory runs here; no command reaches the client.
const fakeClient = () => createFakeRedis({ eval: () => null });

const refused = (/** @type {RegExp} */ message) => (/** @type {any} */ err) =>
  err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT && message.test(err.message);

test('redisStore refuses an unknown option and names the valid ones', () => {
  const client = fakeClient();
  assert.throws(() => redisStore(client, /** @type {any} */ ({ prefix: 'app1:' })), refused(/'prefix'.*keyPrefix/));
});

test('redisStore refuses a non-object options argument', () => {
  assert.throws(() => redisStore(fakeClient(), /** @type {any} */ ('app1:')), refused(/options/));
});

test('redisStore accepts keyPrefix', () => {
  assert.doesNotThrow(() => redisStore(fakeClient(), { keyPrefix: 'app1:' }));
});

test('memoryStore refuses an unknown option and names the valid ones', () => {
  assert.throws(() => memoryStore(/** @type {any} */ ({ maxKeys: 10 })), refused(/'maxKeys'.*maxRecords/));
});

test('memoryStore accepts its documented options', () => {
  const store = /** @type {any} */ (memoryStore({ maxRecords: 10 }));
  store._stop?.();
});
