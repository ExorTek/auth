import assert from 'node:assert/strict';
import { test } from 'node:test';

import { normalizeRequest, readClientCredentials } from '../src/server/request.js';

test('a repeated query name keeps the last value, except resource (RFC 8707)', () => {
  const { query } = normalizeRequest({ url: '/authorize?a=1&a=2&resource=x&resource=y' });
  assert.equal(query.a, '2');
  assert.deepEqual(query.resource, ['x', 'y']);
});

test('a URL without a query yields an empty query', () => {
  assert.deepEqual(normalizeRequest({ url: '/authorize' }).query, {});
});

test('headers are lower-cased and Basic credentials are decoded', () => {
  const req = normalizeRequest({
    method: 'post',
    headers: { Authorization: `Basic ${Buffer.from('id:se%3Acret').toString('base64')}` },
  });
  assert.equal(req.method, 'POST');
  assert.deepEqual(readClientCredentials(req), { clientId: 'id', clientSecret: 'se:cret', via: 'client_secret_basic' });
});
