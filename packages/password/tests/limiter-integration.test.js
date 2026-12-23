import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createLimiter, password, PasswordError, ErrorCode } from '../src/index.js';
import { defaultLimiter } from '../src/internal/run-limited.js';

const WEAK = { allowWeakParams: true };

// A limiter that records how many backend calls ran at once.
function countingLimiter(concurrency, maxQueue) {
  const inner = createLimiter({ concurrency, maxQueue });
  const stats = { calls: 0, inFlight: 0, peak: 0 };
  const limiter = task =>
    inner(async () => {
      stats.calls++;
      stats.inFlight++;
      stats.peak = Math.max(stats.peak, stats.inFlight);
      try {
        return await task();
      } finally {
        stats.inFlight--;
      }
    });
  return { limiter, stats };
}

test('verify runs the backend through options.limiter', async () => {
  const stored = await password.pbkdf2.hash('pw', { iterations: 1000, ...WEAK });
  const { limiter, stats } = countingLimiter(2);
  const results = await Promise.all(Array.from({ length: 16 }, () => password.verify('pw', stored, { limiter })));
  assert.ok(results.every(Boolean));
  assert.equal(stats.calls, 16);
  assert.ok(stats.peak <= 2, `peak ${stats.peak}`);
});

test('constantTimeVerify, createHistory and every hash() take a limiter', async () => {
  const { limiter, stats } = countingLimiter(1);
  const stored = await password.scrypt.hash('pw', { N: 1 << 14, limiter });
  await password.pbkdf2.hash('pw', { limiter });
  assert.equal(stats.calls, 2);
  assert.equal(await password.constantTimeVerify('pw', stored, { limiter }), true);
  assert.equal(await password.constantTimeVerify('pw', undefined, { limiter, decoy: stored }), false);
  assert.equal(stats.calls, 4);
  assert.equal(await password.createHistory({ limiter }).isReused('pw', [stored]), true);
  assert.equal(stats.calls, 5);
});

test('a full limiter queue rejects with QUEUE_FULL instead of returning false', async () => {
  const stored = await password.pbkdf2.hash('pw', { iterations: 1000, ...WEAK });
  const { limiter } = countingLimiter(1, 1);
  const settled = await Promise.allSettled([1, 2, 3].map(() => password.verify('pw', stored, { limiter })));
  const rejected = settled.filter(s => s.status === 'rejected');
  assert.equal(rejected.length, 1);
  assert.ok(rejected[0].reason instanceof PasswordError);
  assert.equal(rejected[0].reason.code, ErrorCode.QUEUE_FULL);
});

test('the default limiter caps concurrent KDF calls below the threadpool size', async () => {
  const stored = await password.pbkdf2.hash('pw', { iterations: 1000, ...WEAK });
  const limit = defaultLimiter('kdf');
  const pool = Number.parseInt(process.env.UV_THREADPOOL_SIZE ?? '', 10) || 4;
  const runs = Array.from({ length: 8 }, () => password.verify('pw', stored));
  assert.equal(limit.active, Math.max(1, pool - 1));
  assert.equal(limit.pending, 8 - limit.active);
  assert.ok((await Promise.all(runs)).every(Boolean));
  assert.equal(limit.active, 0);
});

test('limiter: false bypasses the default limiter', async () => {
  const stored = await password.pbkdf2.hash('pw', { iterations: 1000, ...WEAK });
  const limit = defaultLimiter('kdf');
  const runs = Array.from({ length: 8 }, () => password.verify('pw', stored, { limiter: false }));
  assert.equal(limit.active, 0);
  assert.ok((await Promise.all(runs)).every(Boolean));
});

test('a limiter that is not a function or false is rejected', async () => {
  for (const limiter of ['x', 1, true, null, {}]) {
    await assert.rejects(
      password.verify('pw', '$scrypt$x', { limiter }),
      err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(
      password.scrypt.hash('pw', { limiter }),
      err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
  assert.throws(
    () => password.createHistory({ limiter: 'x' }),
    err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});
