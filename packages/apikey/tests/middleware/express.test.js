import { test } from 'node:test';
import assert from 'node:assert/strict';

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
