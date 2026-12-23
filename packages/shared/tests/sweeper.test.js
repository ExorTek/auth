import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createSweeper } from '../src/sweeper.js';

test('a throwing sweep does not raise an uncaught exception, and the next tick runs', async t => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  let calls = 0;
  const sweeper = createSweeper(() => {
    calls += 1;
    throw new Error('sweep failed');
  }, 1000);
  const uncaught = [];
  const onUncaught = err => uncaught.push(err);
  process.on('uncaughtException', onUncaught);
  try {
    sweeper.start();
    t.mock.timers.tick(1000);
    t.mock.timers.tick(1000);
    assert.equal(calls, 2);
    assert.deepEqual(uncaught, []);
  } finally {
    sweeper.stop();
    process.off('uncaughtException', onUncaught);
  }
});

test('an interval that is not an integer of at least 1000 ms is refused at start', () => {
  for (const intervalMs of [0, 1, 999, 1000.5, NaN, Infinity, -1000, '60000', undefined]) {
    const sweeper = createSweeper(() => {}, /** @type {any} */ (intervalMs));
    assert.throws(() => sweeper.start(), TypeError, `intervalMs ${String(intervalMs)}`);
  }
});

test('a sweeper that is never started needs no interval', () => {
  const sweeper = createSweeper(() => {}, 0);
  sweeper.stop();
});

test('start is idempotent, stop allows a restart', t => {
  t.mock.timers.enable({ apis: ['setInterval'] });
  let calls = 0;
  const sweeper = createSweeper(() => {
    calls += 1;
  }, 1000);
  sweeper.start();
  sweeper.start();
  t.mock.timers.tick(1000);
  assert.equal(calls, 1, 'a second start does not add a second timer');
  sweeper.stop();
  t.mock.timers.tick(5000);
  assert.equal(calls, 1, 'stopped');
  sweeper.start();
  t.mock.timers.tick(1000);
  assert.equal(calls, 2, 'restarted');
  sweeper.stop();
});

test('the timer does not keep the process alive', t => {
  const real = globalThis.setInterval;
  let unrefed = false;
  t.mock.method(globalThis, 'setInterval', (fn, ms) => {
    const timer = real(fn, ms);
    const unref = timer.unref.bind(timer);
    timer.unref = () => {
      unrefed = true;
      return unref();
    };
    return timer;
  });
  const sweeper = createSweeper(() => {}, 1000);
  sweeper.start();
  sweeper.stop();
  assert.equal(unrefed, true);
});
