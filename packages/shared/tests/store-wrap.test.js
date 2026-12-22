import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createBoundedMap } from '../src/bounded-map.js';
import { assertRedisClient } from '../src/redis-guard.js';
import { createRedisRecordStore } from '../src/record-store.js';

// `wrap` returns the error; the shared module throws it.
const wrap = message => new RangeError(`CUSTOM: ${message}`);
const config = { idField: 'id', indexField: 'userId' };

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
});
