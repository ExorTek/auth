import { test } from 'node:test';
import assert from 'node:assert/strict';

import { resolveOrCall, randomBuffer } from '../src/resolve.js';

test('resolveOrCall: passes value through unchanged', async () => {
  assert.equal(await resolveOrCall(42), 42);
  assert.equal(await resolveOrCall('x'), 'x');
});

test('resolveOrCall: invokes fn with args, awaits result', async () => {
  assert.equal(await resolveOrCall((a, b) => a + b, 2, 3), 5);
  assert.equal(await resolveOrCall(async () => 'y'), 'y');
});

test('polymorphic re-exports randomBuffer from crypto/random', () => {
  const b = randomBuffer(8);
  assert.equal(b.length, 8);
});
