import { test } from 'node:test';
import assert from 'node:assert/strict';

import { cors, rateLimit, slowDown, SecurityError } from '../src/index.js';
import { rateLimitMiddleware } from '../src/middleware/express.js';

const invalid = err => err instanceof SecurityError && err.code === 'INVALID_ARGUMENT';

test('cors: header and method lists must hold HTTP tokens', () => {
  for (const options of [
    { methods: ['GET', 'POST\r\nX-Evil: 1'] },
    { exposedHeaders: ['X-Ok', 'X Bad'] },
    { allowedHeaders: ['Content-Type', 'X-\u00e9'] },
    { methods: 42 },
  ]) {
    assert.throws(() => cors(options), invalid, JSON.stringify(options));
  }
  cors({ methods: 'GET, POST', exposedHeaders: ['X-Request-Id'], allowedHeaders: true });
});

test('rate limit middleware: header names and callbacks are checked at start-up', () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  for (const options of [
    { headers: { remaining: 'X-Remaining:' } },
    { headers: { retryAfter: 'Retry After' } },
    { keyGenerator: 'ip' },
    { onDenied: 'block' },
  ]) {
    assert.throws(() => rateLimitMiddleware({ limiter, ...options }), invalid, JSON.stringify(options));
  }
  rateLimitMiddleware({ limiter, headers: { remaining: 'X-Left', reset: false } });
  store._stop();
});

test('slowDown: maxDelayMs and growth are checked', () => {
  const store = rateLimit.stores.memory();
  const base = { store, window: '1m', delayAfter: 1, delayMs: 10 };
  assert.throws(() => slowDown({ ...base, maxDelayMs: '5s' }), invalid);
  assert.throws(() => slowDown({ ...base, maxDelayMs: -1 }), invalid);
  assert.throws(() => slowDown({ ...base, growth: 'quadratic' }), invalid);
  slowDown({ ...base, maxDelayMs: 0, growth: 'exponential' });
  store._stop();
});
