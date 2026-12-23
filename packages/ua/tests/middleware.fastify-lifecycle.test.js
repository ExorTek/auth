import { afterEach, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as tick } from 'node:timers/promises';
import Fastify from 'fastify';
import { uaPlugin } from '../src/middleware/fastify.js';
import { botGuardPlugin } from '../src/middleware/bot-guard-fastify.js';

/*
 * A bot denial must stop the request: the route handler may not run even
 * when the 403 is still travelling through slow `onSend` hooks.
 */

const GOOGLEBOT = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';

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
  await app.ready();
  return { app, runs };
}

/** @type {Array<{ name: string, register: (app: any) => unknown }>} */
const plugins = [
  { name: 'uaPlugin with onBot returning true', register: app => app.register(uaPlugin, { onBot: () => true }) },
  { name: 'botGuardPlugin denying the category', register: app => app.register(botGuardPlugin, { deny: ['search'] }) },
];

for (const [label, onSend] of /** @type {const} */ ([
  ['an onSend hook that awaits I/O', ioOnSend],
  ['six trivial async onSend hooks', trivialOnSend],
])) {
  describe(`fastify: a bot denial stops the request with ${label}`, () => {
    for (const p of plugins) {
      test(p.name, async () => {
        const { app, runs } = await build(p.register, onSend);
        const res = await app.inject({ method: 'GET', url: '/act', headers: { 'user-agent': GOOGLEBOT } });
        await tick();
        assert.equal(res.statusCode, 403);
        assert.equal(JSON.parse(res.body).error, 'bot_denied');
        assert.equal(runs.count, 0, 'the route handler must not run');
      });
    }
  });
}
