import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createApiKey } from '../../src/index.js';
import { memoryStore } from '../../src/stores/memory.js';
import { apiKeyMiddleware } from '../../src/middleware/express.js';

function fakeRes() {
  const res = {
    headers: {},
    set(h) {
      Object.assign(res.headers, h);
      return res;
    },
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(body) {
      res.body = body;
      return res;
    },
  };
  return res;
}

test('express adapter sends the WWW-Authenticate challenge with the 401', async () => {
  const mw = apiKeyMiddleware({ store: memoryStore() });
  const res = fakeRes();
  let nextCalled = false;
  await mw({ headers: { authorization: 'Bearer sk_live_bogus_key' }, query: {} }, res, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, false);
  assert.equal(res.statusCode, 401);
  assert.deepEqual(res.body, { error: 'invalid_api_key' });
  assert.equal(res.headers['www-authenticate'], 'Bearer error="invalid_token"');
});

test('express adapter answers a store outage with 503 service_unavailable and no challenge', async () => {
  const store = memoryStore();
  const { key } = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store });
  store.getById = async () => {
    throw new Error('connection refused');
  };
  const mw = apiKeyMiddleware({ store });
  const res = fakeRes();
  let nextCalled = false;
  await mw({ headers: { authorization: `Bearer ${key}` }, query: {} }, res, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, false);
  assert.equal(res.statusCode, 503);
  assert.deepEqual(res.body, { error: 'service_unavailable', reason: 'store_unavailable' });
  assert.equal(res.headers['www-authenticate'], undefined);
});
