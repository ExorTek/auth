import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';
import Fastify from 'fastify';

import { SecurityError, ErrorCode } from '../src/index.js';
import { rateLimitMiddleware } from '../src/middleware/express.js';
import { rateLimitPlugin } from '../src/middleware/fastify.js';

// A limiter whose store is down: the driver's message names the host.
const brokenLimiter = () => ({
  check: async () => {
    throw new SecurityError(ErrorCode.STORE_ERROR, 'redisStore.incr: connect ECONNREFUSED 10.0.0.7:6379');
  },
});

async function viaExpress(options) {
  const app = express();
  app.set('trust proxy', true);
  app.use(rateLimitMiddleware({ limiter: brokenLimiter(), ...options }));
  app.get('/', (_req, res) => res.json({ ok: true }));
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/`);
    return { status: res.status, retryAfter: res.headers.get('retry-after'), body: await res.text() };
  } finally {
    server.close();
  }
}

async function viaFastify(options) {
  const app = Fastify();
  await app.register(rateLimitPlugin, { limiter: brokenLimiter(), ...options });
  app.get('/', async () => ({ ok: true }));
  const res = await app.inject({ url: '/' });
  await app.close();
  return { status: res.statusCode, retryAfter: res.headers['retry-after'], body: res.body };
}

for (const [name, run] of [
  ['express', viaExpress],
  ['fastify', viaFastify],
]) {
  test(`${name}: a store outage answers 503 without the driver's message`, async () => {
    const errors = [];
    const res = await run({ onError: err => errors.push(err) });
    assert.equal(res.status, 503);
    assert.equal(res.retryAfter, '5');
    assert.deepEqual(JSON.parse(res.body), { error: 'RateLimitUnavailable' });
    assert.doesNotMatch(res.body, /10\.0\.0\.7|ECONNREFUSED/);
    assert.equal(errors.length, 1);
    assert.equal(errors[0].code, ErrorCode.STORE_ERROR);
  });

  test(`${name}: onStoreError 'allow' lets the request through during an outage`, async () => {
    const res = await run({ onStoreError: 'allow' });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body), { ok: true });
  });

  test(`${name}: an onStoreError function decides, and a throw from it denies`, async () => {
    assert.equal((await run({ onStoreError: () => 'allow' })).status, 200);
    assert.equal((await run({ onStoreError: async () => 'deny' })).status, 503);
    const throwing = () => {
      throw new Error('boom');
    };
    assert.equal((await run({ onStoreError: throwing, onError: throwing })).status, 503);
  });
}

test('onStoreError and onError are checked at start-up', () => {
  const limiter = brokenLimiter();
  assert.throws(() => rateLimitMiddleware({ limiter, onStoreError: 'open' }), /onStoreError/);
  assert.throws(() => rateLimitMiddleware({ limiter, onError: 'log' }), /onError/);
});

for (const [name, run] of [
  ['express', viaExpress],
  ['fastify', viaFastify],
]) {
  test(`${name}: skip lets a request through without asking the limiter`, async () => {
    // The broken limiter would answer 503 if it were asked.
    assert.equal((await run({ skip: () => true })).status, 200);
    assert.equal((await run({ skip: async () => true })).status, 200);
    assert.equal((await run({ skip: () => false })).status, 503);
  });
}

test('skip must be a function', () => {
  assert.throws(() => rateLimitMiddleware({ limiter: brokenLimiter(), skip: true }), /skip/);
});
