import assert from 'node:assert/strict';
import { test } from 'node:test';

import { normalizeRequest } from '../src/internal/http-io.js';

test('a repeated query name: the URL keeps the last value, a parsed array the first', () => {
  assert.equal(normalizeRequest({ url: '/userinfo?a=1&a=2' }).query.a, '2');
  assert.equal(normalizeRequest({ query: { a: ['1', '2'] } }).query.a, '1');
});

test('a URL without a query, or no URL, yields an empty query', () => {
  assert.deepEqual(normalizeRequest({ url: '/userinfo' }).query, {});
  assert.deepEqual(normalizeRequest({}).query, {});
});

test('headers are read case-insensitively and a form is read on POST only', () => {
  const req = normalizeRequest({
    method: 'post',
    url: '/end_session?state=query',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'state=form',
  });
  assert.equal(req.method, 'POST');
  assert.equal(req.header('CONTENT-TYPE'), 'application/x-www-form-urlencoded');
  assert.equal(req.param('state'), 'form');
});
