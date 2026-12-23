import { after, test } from 'node:test';
import assert from 'node:assert/strict';

import { rateLimit, slowDown } from '../src/index.js';

// slowDown sleeps on an unref'd timer, so it never holds a process open. On
// Node 22 the test runner then sees an empty event loop while a test still
// awaits that sleep and cancels the file; this keeps the loop alive.
const keepAlive = setInterval(() => {}, 1000);
after(() => clearInterval(keepAlive));

// Fill the store with junk keys, as a client that can mint keys would.
async function flood(limiter, n, tag) {
  for (let i = 0; i < n; i++) {
    try {
      await limiter.check({ key: `${tag}${i}` });
    } catch (err) {
      if (err.code !== 'STORE_FULL') throw err;
    }
  }
}

for (const algo of ['fixed', 'sliding']) {
  test(`${algo}: a counter at its limit survives a flood of new keys`, async () => {
    const store = rateLimit.stores.memory({ maxKeys: 100 });
    const login = rateLimit[algo]({ requests: 5, window: '15m', store });
    let allowed = 0;
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < 5; i++) {
        if ((await login.check({ key: 'victim' })).allowed) allowed++;
      }
      await flood(login, 500, `r${round}-`);
    }
    assert.equal(allowed, 5);
    store._stop();
  });
}

test('withBan: the violation counter survives a flood, so the ban still comes', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 100 });
  const base = rateLimit.fixed({ requests: 1, window: '1h', store, name: 'b' });
  const limiter = rateLimit.withBan(base, { store, threshold: 3, banDuration: '1h' });
  const junk = rateLimit.fixed({ requests: 1000, window: '1h', store, name: 'junk' });
  await limiter.check({ key: 'attacker' });
  for (let round = 0; round < 3; round++) {
    await limiter.check({ key: 'attacker' }); // a violation
    await flood(junk, 500, `j${round}-`);
  }
  const verdict = await limiter.check({ key: 'attacker' });
  assert.equal(verdict.allowed, false);
  assert.ok(verdict.retryAfter > 3000, 'banned for the hour');
  store._stop();
});

test('slowDown: the delay counter survives a flood', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 100 });
  const slow = slowDown({ store, window: '1h', delayAfter: 1, delayMs: 1 });
  await slow.check({ key: 'client' });
  assert.equal((await slow.check({ key: 'client' })).delayMs, 1);
  for (let i = 0; i < 500; i++) {
    try {
      await slow.check({ key: `junk${i}` });
    } catch (err) {
      if (err.code !== 'STORE_FULL') throw err;
    }
  }
  assert.equal((await slow.check({ key: 'client' })).delayMs, 2);
  store._stop();
});

test('multi sequential: a denial by the first layer is not counted by the next', async () => {
  const store = rateLimit.stores.memory();
  const byIp = rateLimit.fixed({ requests: 2, window: '1h', store, name: 'ip' });
  const byAccount = rateLimit.fixed({ requests: 5, window: '1h', store, name: 'acct' });
  const keyed = (limiter, key) => ({ check: () => limiter.check({ key }) });
  const layered = account =>
    rateLimit.multi({ limiters: [keyed(byIp, '1.2.3.4'), keyed(byAccount, account)], sequential: true });
  for (let i = 0; i < 6; i++) {
    await layered('victim').check({ key: 'x' });
  }
  // Two attempts passed the IP layer; the four it refused never reached the account.
  assert.equal((await byAccount.check({ key: 'victim' })).remaining, 2);
  assert.throws(() => rateLimit.multi({ limiters: [byIp], sequential: 'yes' }), /sequential/);
  store._stop();
});
