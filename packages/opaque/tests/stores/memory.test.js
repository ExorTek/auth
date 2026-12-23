import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { memoryStore } from '../../src/stores/memory.js';
import { OpaqueError } from '../../src/errors.js';

describe('memoryStore', () => {
  test('set + get round-trip', async () => {
    const store = memoryStore();
    await store.set('hash1', { userId: 'usr_1' });
    assert.deepEqual(await store.get('hash1'), { userId: 'usr_1' });
    store.stop();
  });

  test('get returns null for an unknown key', async () => {
    const store = memoryStore();
    assert.equal(await store.get('nope'), null);
    store.stop();
  });

  test('entries expire after expiresIn', async () => {
    const store = memoryStore();
    await store.set('hash1', { a: 1 }, { expiresIn: 5 });
    await new Promise(r => setTimeout(r, 20));
    assert.equal(await store.get('hash1'), null);
    store.stop();
  });

  test('no expiresIn means no expiry', async () => {
    const store = memoryStore();
    await store.set('hash1', { a: 1 });
    await new Promise(r => setTimeout(r, 20));
    assert.deepEqual(await store.get('hash1'), { a: 1 });
    store.stop();
  });

  test('delete removes the entry and is idempotent', async () => {
    const store = memoryStore();
    await store.set('hash1', { a: 1 });
    assert.equal(await store.delete('hash1'), true);
    assert.equal(await store.get('hash1'), null);
    assert.equal(await store.delete('hash1'), false);
    store.stop();
  });

  test('background sweep prunes expired entries', async t => {
    t.mock.timers.enable({ apis: ['setInterval', 'Date'] });
    const store = memoryStore({ sweepMs: 1000 });
    await store.set('hash1', { a: 1 }, { expiresIn: 5 });
    t.mock.timers.tick(1000);
    assert.equal(store._size(), 0);
    store.stop();
  });
});

describe('memoryStore — bounded', () => {
  test('refuses a new key beyond maxEntries rather than evicting a live one', async () => {
    const store = memoryStore({ maxEntries: 2 });
    await store.set('a', {});
    await store.set('b', {});
    await assert.rejects(store.set('c', {}), err => err.code === 'STORE_FULL');
    assert.ok(await store.get('a'));
    store.stop();
  });

  // The errors name the option this store takes, not the shared map's own.
  test('the STORE_FULL and validation messages name maxEntries', async () => {
    const store = memoryStore({ maxEntries: 1 });
    await store.set('a', {});
    await assert.rejects(
      store.set('b', {}),
      err => /raise maxEntries/.test(err.message) && !/maxKeys/.test(err.message),
    );
    store.stop();
    assert.throws(
      () => memoryStore({ maxEntries: 0 }),
      err => /maxEntries/.test(err.message) && !/maxKeys/.test(err.message),
    );
  });
});

describe('memoryStore — options', () => {
  test('rejects a sweepMs that is not an integer of at least 1000', () => {
    for (const sweepMs of [0, -1, 1, 999, 1.5, 1000.5, Number.NaN, '60000']) {
      assert.throws(
        () => memoryStore({ sweepMs }),
        err => err instanceof OpaqueError && err.code === 'INVALID_ARGUMENT',
        `sweepMs: ${sweepMs}`,
      );
    }
  });

  test('_stop is available like in the other packages, stop still works', () => {
    const store = memoryStore();
    assert.equal(typeof store._stop, 'function');
    assert.equal(typeof store.stop, 'function');
    store._stop();
    store.stop();
  });
});

test('memory store shares no object with its caller (same as Redis)', async () => {
  const store = memoryStore();
  await assertStoreIsolation({
    put: value => store.set('h1', value),
    get: () => store.get('h1'),
  });
  store._stop();
});
