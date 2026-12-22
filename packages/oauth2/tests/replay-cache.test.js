import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createReplayCache } from '../src/server/security/replay-cache.js';

test('an id stays remembered for at least one retention window, then is forgotten', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 0 });
  const cache = createReplayCache(1000);
  assert.equal(cache.seen('a'), false);
  t.mock.timers.setTime(999);
  assert.equal(cache.seen('a'), true);
  t.mock.timers.setTime(1500); // rotated once: still in the older bucket
  assert.equal(cache.seen('a'), true);
  t.mock.timers.setTime(2500);
  assert.equal(cache.seen('a'), false);
});

test('after a long idle both buckets are dropped', t => {
  t.mock.timers.enable({ apis: ['Date'], now: 0 });
  const cache = createReplayCache(1000);
  cache.seen('a');
  t.mock.timers.setTime(2000);
  assert.equal(cache.seen('a'), false);
  assert.equal(cache.size(), 1);
});
