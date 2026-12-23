import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createApiKey } from '../../src/index.js';
import { memoryStore } from '../../src/stores/memory.js';
import { apiKeyPlugin } from '../../src/middleware/fastify.js';

async function setup() {
  const store = memoryStore();
  const { key } = await createApiKey({ prefix: 'sk_test', userId: 'u1', scopes: ['read'], store });
  const hooks = {};
  const app = {
    decorateRequest: name => (hooks.decorated = name),
    addHook: (name, fn) => (hooks[name] = fn),
  };
  await apiKeyPlugin(app, { store, requiredScopes: ['read'] });
  const reply = {
    headers(h) {
      reply.sent = { ...reply.sent, headers: h };
      return reply;
    },
    code(statusCode) {
      reply.sent = { ...reply.sent, statusCode };
      return reply;
    },
    send(body) {
      reply.sent = { ...reply.sent, body };
      return reply;
    },
  };
  return { key, hooks, reply, store };
}

test('fastify plugin attaches the verify result for a valid key', async () => {
  const { key, hooks, reply } = await setup();
  const req = { headers: { authorization: `Bearer ${key}` }, query: {} };

  assert.equal(await hooks.preHandler(req, reply), undefined);
  assert.equal(hooks.decorated, 'apiKey');
  assert.equal(req.apiKey.userId, 'u1');
  assert.equal(reply.sent, undefined);
});

test('fastify plugin answers 401 and stops the request for a bad key', async () => {
  const { hooks, reply } = await setup();
  const req = { headers: { authorization: 'Bearer sk_test_bogus_key' }, query: {} };

  assert.equal(await hooks.preHandler(req, reply), reply);
  assert.equal(reply.sent.statusCode, 401);
  assert.deepEqual(reply.sent.body, { error: 'invalid_api_key' });
  assert.equal(reply.sent.headers['www-authenticate'], 'Bearer error="invalid_token"');
  assert.equal(req.apiKey, undefined);
});

test('fastify plugin answers a store outage with 503 service_unavailable and no challenge', async () => {
  const { key, hooks, reply, store } = await setup();
  store.getById = async () => {
    throw new Error('connection refused');
  };
  const req = { headers: { authorization: `Bearer ${key}` }, query: {} };

  assert.equal(await hooks.preHandler(req, reply), reply);
  assert.equal(reply.sent.statusCode, 503);
  assert.deepEqual(reply.sent.body, { error: 'service_unavailable', reason: 'store_unavailable' });
  assert.equal(reply.sent.headers?.['www-authenticate'], undefined);
  assert.equal(req.apiKey, undefined);
});

test('apiKeyPlugin declares the Fastify range it supports', () => {
  assert.equal(apiKeyPlugin[Symbol.for('plugin-meta')].fastify, '^4.28.0 || ^5.0.0');
});
