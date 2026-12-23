import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { createChallenge, verifyChallenge } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

const SECRET = randomBytes(32);

test('consume: true spends a token minted without singleUse', async () => {
  const store = memoryStore();
  let calls = 0;
  const counting = {
    incr: (key, ttl) => {
      calls += 1;
      return store.incr(key, ttl);
    },
  };
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m' });
  const first = await verifyChallenge(token, { secret: SECRET, consume: true, store: counting });
  assert.equal(first.valid, true);
  const second = await verifyChallenge(token, { secret: SECRET, consume: true, store: counting });
  assert.deepEqual(second, { valid: false, reason: 'replay' });
  assert.equal(calls, 2);
  // Without consume a token minted without singleUse stays stateless.
  assert.equal((await verifyChallenge(token, { secret: SECRET })).valid, true);
});

test('consume: a count other than 1 is never accepted', async () => {
  const token = await createChallenge({ secret: SECRET, expiresIn: '5m' });
  for (const count of [2, 9]) {
    const store = { incr: async () => ({ count }) };
    assert.deepEqual(await verifyChallenge(token, { secret: SECRET, consume: true, store }), {
      valid: false,
      reason: 'replay',
    });
  }
});

test('consume: a store reply that is not { count: positive integer } is store_unavailable', async () => {
  for (const singleUse of [true, false]) {
    for (const reply of [{ count: 0 }, { count: -3 }, { count: 1.5 }, { count: '1' }, 1, [1, 30], undefined, {}]) {
      const store = { incr: async () => reply };
      const token = await createChallenge({ secret: SECRET, expiresIn: '5m', singleUse, store });
      assert.deepEqual(
        await verifyChallenge(token, { secret: SECRET, consume: true, store }),
        { valid: false, reason: 'store_unavailable' },
        `singleUse ${singleUse}, reply ${JSON.stringify(reply)}`,
      );
    }
  }
});
