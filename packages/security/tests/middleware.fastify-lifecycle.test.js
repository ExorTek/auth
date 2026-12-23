import { afterEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as tick } from 'node:timers/promises';
import Fastify from 'fastify';
import { rateLimit } from '../src/index.js';
import { securityPlugin, corsPlugin, csrfPlugin, rateLimitPlugin } from '../src/middleware/fastify.js';

/*
 * A hook that answers must stop the request: the route handler may not run
 * even when the response is still travelling through slow `onSend` hooks
 * (a session save, compression, an audit write). With no such hook the
 * response ends at once and hides the defect.
 */

const SECRET = 'x'.repeat(32);

/** @type {Array<() => Promise<unknown>>} */
const cleanups = [];
afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()();
  }
});

/** An `onSend` hook that awaits a full event-loop turn, as real I/O does. */
const ioOnSend = (/** @type {any} */ app) =>
  app.addHook('onSend', async (/** @type {any} */ _req, /** @type {any} */ _reply, /** @type {unknown} */ payload) => {
    await tick();
    return payload;
  });

/** Six trivial async `onSend` hooks: each defers the end by a microtask. */
const trivialOnSend = (/** @type {any} */ app) => {
  for (let i = 0; i < 6; i++) {
    app.addHook(
      'onSend',
      async (/** @type {any} */ _req, /** @type {any} */ _reply, /** @type {unknown} */ payload) => payload,
    );
  }
};

/**
 * @param {(app: any) => unknown} register
 * @param {(app: any) => unknown} onSend
 */
async function build(register, onSend) {
  const app = Fastify({ logger: false });
  cleanups.push(() => app.close());
  await register(app);
  onSend(app);
  const runs = { count: 0 };
  app.get('/act', async () => {
    runs.count++;
    return { ok: true };
  });
  app.post('/act', async () => {
    runs.count++;
    return { ok: true };
  });
  await app.ready();
  return { app, runs };
}

const limiter = () => rateLimit.fixed({ requests: 1, window: '1m', store: rateLimit.stores.memory() });

/** @type {Array<{ name: string, register: (app: any) => unknown, request: object, status: number, warmup?: number }>} */
const denials = [
  {
    name: 'csrfPlugin refuses a POST without a token',
    register: app => app.register(csrfPlugin, { secret: SECRET }),
    request: { method: 'POST', url: '/act', payload: {} },
    status: 403,
  },
  {
    name: 'rateLimitPlugin refuses a GET over the limit',
    register: app => app.register(rateLimitPlugin, { limiter: limiter() }),
    request: { method: 'GET', url: '/act' },
    status: 429,
    warmup: 1,
  },
  {
    name: 'corsPlugin refuses a foreign Origin',
    register: app => app.register(corsPlugin, { origin: 'https://app.example.com' }),
    request: { method: 'GET', url: '/act', headers: { origin: 'https://evil.example.com' } },
    status: 403,
  },
  {
    name: 'securityPlugin refuses a POST without a CSRF token',
    register: app => app.register(securityPlugin, { csrf: { secret: SECRET } }),
    request: { method: 'POST', url: '/act', payload: {} },
    status: 403,
  },
  {
    name: 'securityPlugin refuses a GET over the rate limit',
    register: app => app.register(securityPlugin, { csrf: false, rateLimit: { limiter: limiter() } }),
    request: { method: 'GET', url: '/act' },
    status: 429,
    warmup: 1,
  },
  {
    name: 'securityPlugin refuses a foreign Origin',
    register: app => app.register(securityPlugin, { csrf: false, cors: { origin: 'https://app.example.com' } }),
    request: { method: 'GET', url: '/act', headers: { origin: 'https://evil.example.com' } },
    status: 403,
  },
];

for (const [label, onSend] of /** @type {const} */ ([
  ['an onSend hook that awaits I/O', ioOnSend],
  ['six trivial async onSend hooks', trivialOnSend],
])) {
  describe(`fastify: a denial stops the request with ${label}`, () => {
    for (const d of denials) {
      test(d.name, async () => {
        const { app, runs } = await build(d.register, onSend);
        for (let i = 0; i < (d.warmup ?? 0); i++) {
          assert.equal((await app.inject(d.request)).statusCode, 200);
        }
        const before = runs.count;
        const res = await app.inject(d.request);
        await tick();
        assert.equal(res.statusCode, d.status);
        assert.equal(runs.count, before, 'the route handler must not run');
      });
    }
  });
}

/*
 * A custom `onDenied` that answers itself must not get a second, default
 * answer from the adapter. `reply.sent` is still false while slow `onSend`
 * hooks hold the first response, so the two sends raced and the loser threw
 * outside any promise chain, which took the process down.
 */
describe('fastify: a custom onDenied that responds is the only response', () => {
  for (const [name, register] of /** @type {const} */ ([
    ['rateLimitPlugin', (/** @type {any} */ app, /** @type {any} */ rl) => app.register(rateLimitPlugin, rl)],
    [
      'securityPlugin',
      (/** @type {any} */ app, /** @type {any} */ rl) => app.register(securityPlugin, { csrf: false, rateLimit: rl }),
    ],
  ])) {
    test(name, async () => {
      /** @type {unknown[]} */
      const uncaught = [];
      const trap = (/** @type {unknown} */ err) => uncaught.push(err);
      process.on('uncaughtException', trap);
      cleanups.push(async () => {
        process.off('uncaughtException', trap);
      });

      let sends = 0;
      const { app, runs } = await build(
        app =>
          register(app, {
            limiter: limiter(),
            onDenied: (/** @type {any} */ _req, /** @type {any} */ reply) => {
              reply.code(429).send({ error: 'slow down' });
            },
          }),
        app => {
          app.addHook(
            'onSend',
            async (/** @type {any} */ _req, /** @type {any} */ _reply, /** @type {unknown} */ payload) => {
              sends++;
              await tick();
              return payload;
            },
          );
        },
      );
      // A real socket: the crash needs the response to reach the network.
      await app.listen({ port: 0, host: '127.0.0.1' });
      const url = `http://127.0.0.1:${app.server.address().port}/act`;
      assert.equal((await fetch(url)).status, 200);
      sends = 0;
      const res = await fetch(url);
      const body = await res.json();
      await new Promise(resolve => setTimeout(resolve, 20));
      assert.deepEqual(uncaught, []);
      assert.equal(res.status, 429);
      assert.deepEqual(body, { error: 'slow down' });
      assert.equal(sends, 1, 'one response only');
      assert.equal(runs.count, 1, 'the route handler ran for the first request only');
    });
  }
});
