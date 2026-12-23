import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { seal, unseal, clearSealKeyCache, cipher } from '../../src/cipher/index.js';
import { deriveKey, sealKeyCacheKeys } from '../../src/internal/seal-key.js';

const SECRETS = ['a'.repeat(32), 'b'.repeat(32)];
const CONTEXTS = ['c1', 'c2', 'c3', 'c4', 'c5'];

describe('seal key cache', () => {
  beforeEach(() => clearSealKeyCache());

  it('10 (secret, context) pairs used round-robin derive each key once', () => {
    const first = new Map();
    for (let round = 0; round < 100; round++) {
      for (const s of SECRETS) {
        for (const c of CONTEXTS) {
          const key = deriveKey(s, c);
          const id = `${s}|${c}`;
          if (!first.has(id)) {
            first.set(id, key);
          }
          // Same Buffer back: a hit, not a fresh derivation.
          assert.equal(key, first.get(id));
        }
      }
    }
    assert.equal(sealKeyCacheKeys().length, 10);
  });

  it('a hit refreshes the entry (LRU, not FIFO)', () => {
    const hot = deriveKey(SECRETS[0], 'hot');
    for (let i = 0; i < 63; i++) {
      deriveKey(SECRETS[1], `fill-${i}`);
    }
    // Touch the oldest entry, then overflow by one.
    assert.equal(deriveKey(SECRETS[0], 'hot'), hot);
    deriveKey(SECRETS[1], 'overflow');
    assert.equal(sealKeyCacheKeys().length, 64);
    assert.equal(deriveKey(SECRETS[0], 'hot'), hot);
  });

  it('holds at most 64 entries', () => {
    for (let i = 0; i < 100; i++) {
      deriveKey(SECRETS[0], `ctx-${i}`);
    }
    assert.equal(sealKeyCacheKeys().length, 64);
  });

  it('no cache key contains the secret string', () => {
    const secret = 'a-very-recognisable-secret-value-0123456789';
    deriveKey(secret, undefined);
    deriveKey(secret, 'ctx');
    for (const k of sealKeyCacheKeys()) {
      assert.ok(!k.includes(secret), k);
    }
  });

  it('a string secret and its UTF-8 bytes share one entry and one key', () => {
    const s = 'é'.repeat(16);
    assert.equal(deriveKey(s, undefined), deriveKey(Buffer.from(s, 'utf8'), undefined));
    assert.equal(sealKeyCacheKeys().length, 1);
  });

  it('clearSealKeyCache empties the cache; tokens still round-trip after it', () => {
    const token = seal({ a: 1 }, SECRETS[0], { context: 'c1', ttl: '1h' });
    assert.ok(sealKeyCacheKeys().length > 0);
    clearSealKeyCache();
    assert.equal(sealKeyCacheKeys().length, 0);
    assert.deepEqual(unseal(token, SECRETS[0], { context: 'c1' }).payload, { a: 1 });
    assert.equal(cipher.clearSealKeyCache, clearSealKeyCache);
  });
});
