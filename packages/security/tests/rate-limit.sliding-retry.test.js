import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rateLimit } from '../src/index.js';

const WINDOW = 60_000;

/**
 * Runs `fn` with `Date.now()` pinned to a controllable clock.
 *
 * @param {(clock: { set: (ms: number) => void }) => Promise<void>} fn
 */
async function withClock(fn) {
  const realNow = Date.now;
  let now = 0;
  Date.now = () => now;
  try {
    await fn({ set: ms => (now = ms) });
  } finally {
    Date.now = realNow;
  }
}

/**
 * Hits the limiter at `at` until it denies, then probes once per second for
 * the first allowed request. A denied probe is rolled back, so probing does
 * not change the state it measures.
 */
async function measure(limiter, clock, deniedAt) {
  clock.set(deniedAt);
  const denied = await limiter.check({ key: 'k' });
  assert.equal(denied.allowed, false, 'setup must end in a denial');
  for (let t = deniedAt + 1000; t < deniedAt + 3 * WINDOW; t += 1000) {
    clock.set(t);
    const probe = await limiter.check({ key: 'k' });
    if (probe.allowed) {
      return { denied, firstAllowedSec: (t - deniedAt) / 1000 };
    }
  }
  throw new Error('never allowed again');
}

/** Absolute start of window `n`, plus an offset in seconds. */
const at = (n, sec) => 1_000 * WINDOW + n * WINDOW + sec * 1000;

test('sliding retryAfter: current window full', async () => {
  await withClock(async clock => {
    const limiter = rateLimit.sliding({ requests: 10, window: '1m', store: rateLimit.stores.memory() });
    clock.set(at(0, 5));
    for (let i = 0; i < 10; i++) assert.equal((await limiter.check({ key: 'k' })).allowed, true);
    const { denied, firstAllowedSec } = await measure(limiter, clock, at(0, 5));
    assert.ok(
      denied.retryAfter >= firstAllowedSec && denied.retryAfter <= firstAllowedSec + 1,
      `${denied.retryAfter} vs ${firstAllowedSec}`,
    );
    assert.ok(
      denied.retryAfter >= firstAllowedSec && denied.retryAfter <= firstAllowedSec + 1,
      `${denied.retryAfter} vs ${firstAllowedSec}`,
    );
    assert.ok(Math.abs(denied.reset.getTime() - (at(0, 5) + denied.retryAfter * 1000)) <= 1000);
  });
});

test('sliding retryAfter: previous window full, current empty', async () => {
  await withClock(async clock => {
    const limiter = rateLimit.sliding({ requests: 10, window: '1m', store: rateLimit.stores.memory() });
    clock.set(at(0, 50));
    for (let i = 0; i < 10; i++) await limiter.check({ key: 'k' });
    const { denied, firstAllowedSec } = await measure(limiter, clock, at(1, 3));
    assert.ok(
      denied.retryAfter >= firstAllowedSec && denied.retryAfter <= firstAllowedSec + 1,
      `${denied.retryAfter} vs ${firstAllowedSec}`,
    );
  });
});

test('sliding retryAfter: both windows partly used', async () => {
  await withClock(async clock => {
    const limiter = rateLimit.sliding({ requests: 10, window: '1m', store: rateLimit.stores.memory() });
    clock.set(at(0, 30));
    for (let i = 0; i < 6; i++) await limiter.check({ key: 'k' });
    clock.set(at(1, 10));
    let last;
    do last = await limiter.check({ key: 'k' });
    while (last.allowed);
    const { denied, firstAllowedSec } = await measure(limiter, clock, at(1, 18));
    assert.ok(
      denied.retryAfter >= firstAllowedSec && denied.retryAfter <= firstAllowedSec + 1,
      `${denied.retryAfter} vs ${firstAllowedSec}`,
    );
  });
});

test('sliding retryAfter: a client that waits as told is admitted', async () => {
  await withClock(async clock => {
    const limiter = rateLimit.sliding({ requests: 5, window: '15m', store: rateLimit.stores.memory() });
    let t = at(0, 1);
    clock.set(t);
    for (let i = 0; i < 5; i++) await limiter.check({ key: 'k' });
    const denied = await limiter.check({ key: 'k' });
    assert.equal(denied.allowed, false);
    clock.set(t + denied.retryAfter * 1000);
    assert.equal((await limiter.check({ key: 'k' })).allowed, true);
  });
});
