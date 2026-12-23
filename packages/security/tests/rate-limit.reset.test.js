import { test } from 'node:test';
import assert from 'node:assert/strict';

import { rateLimit } from '../src/index.js';

const algorithms = {
  fixed: store => rateLimit.fixed({ requests: 5, window: '15m', store }),
  sliding: store => rateLimit.sliding({ requests: 5, window: '15m', store }),
  tokenBucket: store => rateLimit.tokenBucket({ capacity: 5, refillRate: 0.001, store }),
  leakyBucket: store => rateLimit.leakyBucket({ capacity: 5, leakRate: 0.001, store }),
};

for (const [name, make] of Object.entries(algorithms)) {
  test(`${name}: reset after five failures gives the key its full budget back`, async () => {
    const store = rateLimit.stores.memory();
    const limiter = make(store);
    for (let i = 0; i < 5; i++) {
      assert.equal((await limiter.check({ key: 'acct:a' })).allowed, true);
    }
    assert.equal((await limiter.check({ key: 'acct:a' })).allowed, false);
    await limiter.reset({ key: 'acct:a' });
    const next = await limiter.check({ key: 'acct:a' });
    assert.equal(next.allowed, true);
    assert.equal(next.remaining, 4);
    store._stop();
  });
}

test('presets.login: a correct password resets the account key', async () => {
  const store = rateLimit.stores.memory();
  const login = rateLimit.presets.login({ store });
  for (let round = 0; round < 3; round++) {
    for (let i = 0; i < 4; i++) {
      assert.equal((await login.check({ key: 'acct:a' })).allowed, true, `round ${round}`);
    }
    await login.reset({ key: 'acct:a' });
  }
  store._stop();
});

for (const name of ['fixed', 'sliding']) {
  test(`${name}: refund gives back one hit`, async () => {
    const store = rateLimit.stores.memory();
    const limiter = algorithms[name](store);
    await limiter.check({ key: 'k' });
    await limiter.check({ key: 'k' });
    await limiter.refund({ key: 'k' });
    assert.equal((await limiter.check({ key: 'k' })).remaining, 3);
    store._stop();
  });

  test(`${name}: refund works on a store without decr`, async () => {
    const memory = rateLimit.stores.memory();
    const { decr, ...rest } = memory;
    assert.equal(typeof decr, 'function');
    const store = rateLimit.stores.custom(rest);
    const limiter = algorithms[name](store);
    await limiter.check({ key: 'k' });
    await limiter.check({ key: 'k' });
    await limiter.refund({ key: 'k' });
    assert.equal((await limiter.check({ key: 'k' })).remaining, 3);
    memory._stop();
  });
}

test('multi and withBan reset every layer, the violations and the ban', async () => {
  const store = rateLimit.stores.memory();
  const layered = rateLimit.withBan(
    rateLimit.multi({
      name: 'login',
      limiters: [algorithms.fixed(store), rateLimit.sliding({ requests: 3, window: '15m', store })],
    }),
    { store, threshold: 1, banDuration: '1h' },
  );
  for (let i = 0; i < 3; i++) {
    await layered.check({ key: 'k' });
  }
  assert.equal((await layered.check({ key: 'k' })).allowed, false);
  assert.equal((await layered.check({ key: 'k' })).retryAfter > 60, true, 'banned');
  await layered.reset({ key: 'k' });
  const next = await layered.check({ key: 'k' });
  assert.equal(next.allowed, true);
  assert.equal(next.remaining, 2);
  store._stop();
});
