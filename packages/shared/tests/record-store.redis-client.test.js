import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRedisRecordStore } from '../src/record-store.js';
import { createRedisHelpers } from '../src/redis-helpers.js';

const wrap = message => new RangeError(`CUSTOM: ${message}`);
const config = { kind: 't', idField: 'id', indexField: 'userId', wrap };
const noop = async () => null;

// node-redis shape, with only the commands named in `methods`.
const clientWith = (...methods) => Object.fromEntries([['isOpen', true], ...methods.map(m => [m, noop])]);

// Without the set commands the owner index was silently never written, and
// "revoke every key of this user" found nothing and returned 0.
test('the record store refuses a client without the set commands of its index', () => {
  for (const missing of ['sadd', 'srem', 'smembers']) {
    const present = ['get', 'set', 'del', 'sadd', 'srem', 'smembers'].filter(m => m !== missing);
    assert.throws(
      () => createRedisRecordStore(clientWith(...present), config),
      err => err instanceof RangeError && err.message.startsWith('CUSTOM:') && err.message.includes(missing),
    );
  }
});

test('either driver spelling of a set command is accepted', () => {
  assert.doesNotThrow(() =>
    createRedisRecordStore(clientWith('get', 'set', 'del', 'sAdd', 'sRem', 'sMembers'), config),
  );
});

test('a TTL store also needs eval, or PTTL and PEXPIRE, to expire its index', () => {
  const base = ['get', 'set', 'del', 'sadd', 'srem', 'smembers'];
  assert.throws(
    () => createRedisRecordStore(clientWith(...base), { ...config, ttl: true }),
    err => err instanceof RangeError && /eval/.test(err.message),
  );
  assert.throws(
    () => createRedisRecordStore(clientWith(...base, 'pttl'), { ...config, ttl: true }),
    err => err instanceof RangeError && /pexpire/.test(err.message),
  );
  assert.doesNotThrow(() => createRedisRecordStore(clientWith(...base, 'eval'), { ...config, ttl: true }));
  assert.doesNotThrow(() => createRedisRecordStore(clientWith(...base, 'pTTL', 'pExpire'), { ...config, ttl: true }));
  assert.doesNotThrow(() => createRedisRecordStore(clientWith(...base), config));
});

test('the helpers throw for a set command the client does not have', async () => {
  const helpers = createRedisHelpers(clientWith('get', 'set'));
  await assert.rejects(helpers.sadd('k', 'm'), /sadd/);
  await assert.rejects(helpers.srem('k', 'm'), /srem/);
  await assert.rejects(helpers.smembers('k'), /smembers/);
  await assert.rejects(helpers.expireAtLeast('k', 1000), /pexpire/);
});
