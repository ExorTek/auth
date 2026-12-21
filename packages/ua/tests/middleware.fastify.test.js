import { test } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import { uaPlugin } from '../src/middleware/fastify.js';

test('fastify: the ua plugin merges its Vary into one an earlier hook set', async () => {
  const app = Fastify({ logger: false });
  app.addHook('onRequest', async (_req, reply) => {
    reply.header('Vary', 'Origin');
  });
  await app.register(uaPlugin);
  app.get('/ping', async () => ({ ok: true }));
  await app.ready();
  const res = await app.inject({ method: 'GET', url: '/ping', headers: { 'user-agent': 'Mozilla/5.0 Chrome/120' } });
  assert.match(res.headers.vary, /Origin/);
  assert.match(res.headers.vary, /Sec-CH-UA/i);
  assert.ok(res.headers['accept-ch']);
  await app.close();
});
