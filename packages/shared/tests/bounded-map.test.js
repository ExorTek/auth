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

  test('with a score, evicts the lowest-scored of the oldest unprotected entries', () => {
    const m = createBoundedMap({ maxKeys: 3, isExpired, isProtected: () => false, score: entry => entry.n });
    m.set('busy', { expiresAt: Date.now() + 60_000, n: 3 });
    m.set('quiet', { expiresAt: Date.now() + 60_000, n: 1 });
    m.set('mid', { expiresAt: Date.now() + 60_000, n: 2 });
    m.set('new', { expiresAt: Date.now() + 60_000, n: 1 });
    assert.ok(m.get('busy'), 'the oldest entry survives when a lower-scored one exists');
    assert.equal(m.get('quiet'), undefined);
    assert.ok(m.get('mid'));
  });

  test('with a score, ties go to the oldest entry and protected entries are skipped', () => {
    const m = createBoundedMap({
      maxKeys: 3,
      isExpired,
      isProtected: entry => entry.locked === true,
      score: entry => entry.n,
    });
    m.set('locked', { expiresAt: Date.now() + 60_000, n: 0, locked: true });
    m.set('a', { expiresAt: Date.now() + 60_000, n: 1 });
    m.set('b', { expiresAt: Date.now() + 60_000, n: 1 });
    m.set('c', { expiresAt: Date.now() + 60_000, n: 1 });
    assert.ok(m.get('locked'));
    assert.equal(m.get('a'), undefined);
    assert.ok(m.get('b'));
  });

  test('with a score, only the oldest 32 unprotected entries are candidates', () => {
    const m = createBoundedMap({ maxKeys: 40, isExpired, isProtected: () => false, score: entry => entry.n });
    for (let i = 0; i < 39; i++) {
      m.set(`k${i}`, { expiresAt: Date.now() + 60_000, n: i < 32 ? 5 : 0 });
    }
    m.set('k39', { expiresAt: Date.now() + 60_000, n: 0 });
    m.set('new', { expiresAt: Date.now() + 60_000, n: 0 });
    assert.equal(m.get('k0'), undefined, 'the scan stops after 32 candidates');
    assert.ok(m.get('k32'));
  });

  test('validates the score option', () => {
    assert.throws(() => createBoundedMap({ isExpired, score: 1 }), /score/);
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

  describe('a store full of protected entries', () => {
    const fill = (maxKeys, isProtected) => {
      const m = createBoundedMap({ maxKeys, isExpired, isProtected });
      for (let i = 0; i < maxKeys; i += 1) {
        m.set(`k${i}`, { expiresAt: Date.now() + 60_000, blocking: true });
      }
      return m;
    };

    test('refuses further keys without scanning every entry each time', () => {
      const maxKeys = 1000;
      let calls = 0;
      const m = fill(maxKeys, entry => {
        calls += 1;
        return entry.blocking === true;
      });
      for (let i = 0; i < 1000; i += 1) {
        assert.throws(() => m.set(`new${i}`, { expiresAt: Date.now() + 60_000 }), isStoreFull);
      }
      // One scan finds nothing to evict; a scan per refused key would be 1,000,000
      // calls. A second scan may follow the once-a-second expiry sweep on slow CI.
      assert.ok(calls <= 3 * maxKeys, `isProtected ran ${calls} times`);
    });

    test('accepts a new key again right after a delete', () => {
      const m = fill(3, entry => entry.blocking === true);
      assert.throws(() => m.set('x', { expiresAt: Date.now() + 60_000 }), isStoreFull);
      m.delete('k1');
      m.set('x', { expiresAt: Date.now() + 60_000 });
      assert.ok(m.get('x'));
    });

    test('evicts again once an entry is overwritten as unprotected', () => {
      const m = fill(3, entry => entry.blocking === true);
      assert.throws(() => m.set('x', { expiresAt: Date.now() + 60_000 }), isStoreFull);
      m.set('k1', { expiresAt: Date.now() + 60_000, blocking: false });
      m.set('x', { expiresAt: Date.now() + 60_000, blocking: true });
      assert.equal(m.get('k1'), undefined);
      assert.ok(m.get('x'));
    });

    test('evicts again after a sweep, when protection may have lapsed with time', () => {
      let protect = true;
      const m = fill(3, () => protect);
      assert.throws(() => m.set('x', { expiresAt: Date.now() + 60_000 }), isStoreFull);
      protect = false;
      m.sweep();
      m.set('x', { expiresAt: Date.now() + 60_000 });
      assert.equal(m.get('k0'), undefined);
      assert.ok(m.get('x'));
    });
  });

  test('sweep is incremental, eventually removes all expired entries, and get never returns an expired entry', () => {
    const total = 600;
    let checks = 0;
    const m = createBoundedMap({
      maxKeys: total,
      isExpired: (entry, now) => {
        checks += 1;
        return entry.expiresAt <= now;
      },
    });
    const expiredAt = Date.now() - 1;
    for (let i = 0; i < total; i += 1) {
      m.set(`k${i}`, { expiresAt: expiredAt });
    }

    // One sweep examines only a bounded batch, leaving later entries for subsequent sweeps.
    m.sweep();
    assert.ok(checks > 0 && checks < total, `expected bounded sweep, examined ${checks} of ${total}`);
    assert.ok(m.size > 0 && m.size < total, `expected partial reclamation, size is ${m.size}`);

    // An un-swept expired entry at the tail is still never returned by get().
    assert.equal(m.get(`k${total - 1}`), undefined);

    // Repeated sweeps resume from the cursor and drain every remaining expired entry.
    for (let i = 0; i < 10 && m.size > 0; i += 1) {
      m.sweep();
    }
    assert.equal(m.size, 0);
  });
});
