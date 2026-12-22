// `close()`: the server stops the sweep timers it started, and nothing else.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, getAuthorizationCode } from './helpers/server.js';

/** Record every interval started and cleared from here to the end of the test. */
function trackIntervals(t) {
  const live = new Set();
  let started = 0;
  const realSet = globalThis.setInterval;
  const realClear = globalThis.clearInterval;
  t.mock.method(globalThis, 'setInterval', (...args) => {
    const timer = realSet(...args);
    live.add(timer);
    started += 1;
    return timer;
  });
  t.mock.method(globalThis, 'clearInterval', timer => {
    live.delete(timer);
    realClear(timer);
  });
  return { live, started: () => started };
}

/** A store satisfying every slot, counting any attempt to shut it down. */
function callerStore() {
  const shutdowns = [];
  const noop = () => undefined;
  const store = Object.fromEntries(
    [
      'save',
      'consume',
      'get',
      'rotate',
      'revokeFamily',
      'getByDeviceCode',
      'getByUserCode',
      'update',
      'incr',
      'peek',
      'revoke',
      'isRevoked',
    ].map(name => [name, noop]),
  );
  for (const name of ['close', 'stop', '_stop', 'destroy', 'quit', 'disconnect']) {
    store[name] = () => shutdowns.push(name);
  }
  return { store, shutdowns };
}

test('close() stops every sweep timer the server started', async t => {
  const timers = trackIntervals(t);
  const { server } = buildServer();
  assert.ok(timers.started() > 0);
  assert.equal(timers.live.size, timers.started());

  await server.close();
  assert.equal(timers.live.size, 0);
});

test('close() can be called twice', async t => {
  const timers = trackIntervals(t);
  const { server } = buildServer();
  await server.close();
  await server.close();
  assert.equal(timers.live.size, 0);
});

test('close() leaves another server running', async t => {
  const timers = trackIntervals(t);
  const { server: first } = buildServer();
  const perServer = timers.live.size;
  const { server: second } = buildServer();

  await first.close();
  assert.equal(timers.live.size, perServer);
  await second.close();
});

test('close() does not touch caller-provided stores', async t => {
  const timers = trackIntervals(t);
  const { store, shutdowns } = callerStore();
  const { server } = buildServer({
    stores: {
      authCode: store,
      refresh: store,
      par: store,
      device: store,
      attempts: store,
      revocation: store,
      replay: store,
    },
  });
  assert.equal(timers.started(), 0);

  await server.close();
  assert.deepEqual(shutdowns, []);
});

test('close() stops the defaults that sit beside a caller-provided store', async t => {
  const timers = trackIntervals(t);
  const { store, shutdowns } = callerStore();
  const { server } = buildServer({ stores: { par: store } });
  assert.ok(timers.live.size > 0);

  await server.close();
  assert.equal(timers.live.size, 0);
  assert.deepEqual(shutdowns, []);
});

test('the server still answers after close()', async () => {
  const { server } = buildServer();
  await server.close();
  const { code } = await getAuthorizationCode(server);
  assert.ok(code);
});
