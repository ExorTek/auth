import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createBoundedMap } from '../src/bounded-map.js';
import { assertRedisClient } from '../src/redis-guard.js';
import { createRedisRecordStore } from '../src/record-store.js';

// `wrap` returns the error; the shared module throws it.
const wrap = message => new RangeError(`CUSTOM: ${message}`);
const config = { kind: 't', idField: 'id', indexField: 'userId' };

describe('returning wrap', () => {
  test('assertRedisClient throws what wrap returns', () => {
    assert.throws(() => assertRedisClient(null, ['get'], wrap), /CUSTOM: client is required/);
    assert.throws(() => assertRedisClient({}, ['get'], wrap), /CUSTOM: client is missing 'get\(\)'/);
  });

  test('createBoundedMap rejects bad options', () => {
    const isExpired = () => false;
    assert.throws(() => createBoundedMap({ maxKeys: 0, isExpired }, wrap), /CUSTOM: store\.maxKeys/);
    assert.throws(() => createBoundedMap({}, wrap), /CUSTOM: store\.isExpired/);
    assert.throws(() => createBoundedMap({ isExpired, isProtected: 1 }, wrap), /CUSTOM: store\.isProtected/);
  });

  test('createRedisRecordStore rejects a bad client', () => {
    assert.throws(() => createRedisRecordStore({}, { ...config, wrap }), /CUSTOM:/);
  });

  test('createRedisRecordStore refuses a client of neither driver', () => {
    const noop = async () => null;
    const client = { get: noop, set: noop, del: noop, sadd: noop, srem: noop, smembers: noop, mget: noop };
    assert.throws(
      () => createRedisRecordStore(client, { ...config, wrap }),
      /CUSTOM: .*neither ioredis nor node-redis/,
    );
  });
});

describe('record store driver failures', () => {
  const driverError = new Error('connection reset');
  const down = async () => {
    throw driverError;
  };
  const client = { isOpen: true, get: down, set: down, del: down, sadd: down, srem: down, smembers: down, mget: down };

  const calls = {
    put: store => store.put({ id: 'a', userId: 'u' }),
    getById: store => store.getById('a'),
    update: store => store.update('a', {}),
    listByIndex: store => store.listByIndex('u'),
    'helpers.setIfAbsent': store => store.helpers.setIfAbsent('k', '1', 1000),
  };

  for (const [name, call] of Object.entries(calls)) {
    test(`${name} rejects with StoreError by default`, async () => {
      await assert.rejects(call(createRedisRecordStore(client, config)), err => {
        assert.equal(err.code, 'STORE_ERROR');
        assert.equal(err.cause, driverError);
        return true;
      });
    });

    test(`${name} rejects with what wrapRuntime returns`, async () => {
      const wrapRuntime = (message, { cause }) => new RangeError(message, { cause });
      await assert.rejects(call(createRedisRecordStore(client, { ...config, wrapRuntime })), RangeError);
    });
  }
});
