import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { createBoundedMap, isStoreFull, StoreFullError } from '../src/bounded-map.js';

const isExpired = (entry, now) => entry.expiresAt <= now;
const sleep = ms => new Promise(r => setTimeout(r, ms));

describe('createBoundedMap', () => {
  test('stores and returns live entries', () => {
    const m = createBoundedMap({ maxKeys: 2, isExpired });
    m.set('a', { expiresAt: Date.now() + 10_000 });
    assert.equal(m.size, 1);
    assert.ok(m.get('a'));
    assert.equal(m.get('missing'), undefined);
  });

  test('get drops an expired entry', async () => {
    const m = createBoundedMap({ maxKeys: 2, isExpired });
    m.set('a', { expiresAt: Date.now() + 1 });
    await sleep(5);
    assert.equal(m.get('a'), undefined);
    assert.equal(m.size, 0);
  });

  test('reclaims expired entries before refusing a new key', async () => {
    const m = createBoundedMap({ maxKeys: 2, isExpired });
    m.set('a', { expiresAt: Date.now() + 1 });
    m.set('b', { expiresAt: Date.now() + 60_000 });
    await sleep(5);
    m.set('c', { expiresAt: Date.now() + 60_000 });
    assert.equal(m.size, 2);
    assert.ok(m.get('b'));
    assert.ok(m.get('c'));
  });

  test('refuses only the new key when every entry is protected', () => {
    const m = createBoundedMap({ maxKeys: 2, isExpired, name: 'testStore' });
    m.set('a', { expiresAt: Date.now() + 60_000 });
    m.set('b', { expiresAt: Date.now() + 60_000 });
    assert.throws(
      () => m.set('c', { expiresAt: Date.now() + 60_000 }),
      err => {
        assert.ok(err instanceof StoreFullError);
        assert.ok(isStoreFull(err));
        assert.equal(err.code, 'STORE_FULL');
        assert.equal(err.details.maxKeys, 2);
        assert.match(err.message, /testStore/);
        return true;
      },
    );
    // existing keys are untouched and can still be replaced
    assert.ok(m.get('a'));
    m.set('a', { expiresAt: Date.now() + 60_000 });
    assert.equal(m.size, 2);
  });

  test('evicts the oldest unprotected entry, never a protected one', () => {
    const m = createBoundedMap({
      maxKeys: 2,
      isExpired,
      isProtected: entry => entry.blocking === true,
    });
    m.set('banned', { expiresAt: Date.now() + 60_000, blocking: true });
    m.set('idle', { expiresAt: Date.now() + 60_000, blocking: false });
    m.set('fresh', { expiresAt: Date.now() + 60_000, blocking: false });
    assert.ok(m.get('banned'));
    assert.equal(m.get('idle'), undefined);
    assert.ok(m.get('fresh'));
  });

  test('refuses the new key when only protected entries remain', () => {
    const m = createBoundedMap({ maxKeys: 1, isExpired, isProtected: () => true });
    m.set('a', { expiresAt: Date.now() + 60_000 });
    assert.throws(() => m.set('b', { expiresAt: Date.now() + 60_000 }), isStoreFull);
  });

  test('validates options', () => {
    assert.throws(() => createBoundedMap({ maxKeys: 0, isExpired }), /maxKeys/);
    assert.throws(() => createBoundedMap({ maxKeys: 1.5, isExpired }), /maxKeys/);
    assert.throws(() => createBoundedMap({ maxKeys: 1 }), /isExpired/);
    assert.throws(() => createBoundedMap({ isExpired, isProtected: 1 }), /isProtected/);
  });

  test('isStoreFull ignores unrelated errors', () => {
    assert.equal(isStoreFull(new Error('x')), false);
    assert.equal(isStoreFull(null), false);
  });

  test('onRemove sees every delete, expiry, sweep and eviction', () => {
    const removed = [];
    const m = createBoundedMap({
      maxKeys: 2,
      isExpired,
      isProtected: entry => entry.blocking === true,
      onRemove: key => removed.push(key),
    });
    m.set('deleted', { expiresAt: Date.now() + 60_000 });
    m.delete('deleted');
    m.delete('absent');
    m.set('read', { expiresAt: Date.now() - 1 });
    m.get('read');
    m.set('swept', { expiresAt: Date.now() - 1 });
    m.sweep();
    m.set('evicted', { expiresAt: Date.now() + 60_000 });
    m.set('b', { expiresAt: Date.now() + 60_000 });
    m.set('c', { expiresAt: Date.now() + 60_000 });
    assert.deepEqual(removed, ['deleted', 'read', 'swept', 'evicted']);
    assert.deepEqual(
      [...m].map(([key]) => key),
      ['b', 'c'],
    );
  });
});
