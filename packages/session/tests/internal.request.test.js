import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { readHeader, readCookie } from '../src/internal/request.js';

describe('session internal readHeader', () => {
  test('reads a Fetch-style Headers object', () => {
    const req = { headers: new Headers({ 'user-agent': 'ua/1' }) };
    assert.equal(readHeader(req, 'user-agent'), 'ua/1');
  });

  test('reads a plain headers object', () => {
    assert.equal(readHeader({ headers: { 'user-agent': 'ua/1' } }, 'user-agent'), 'ua/1');
  });

  test('falls back to the capitalised Cookie key only for cookies', () => {
    assert.equal(readHeader({ headers: { Cookie: 'a=1' } }, 'cookie'), 'a=1');
    assert.equal(readHeader({ headers: { 'User-Agent': 'ua/1' } }, 'user-agent'), undefined);
  });

  test('returns undefined without a request or headers', () => {
    assert.equal(readHeader(undefined, 'cookie'), undefined);
    assert.equal(readHeader({}, 'cookie'), undefined);
  });
});

describe('session internal readCookie', () => {
  test('returns the named cookie from either header style', () => {
    assert.equal(readCookie({ headers: { cookie: 'a=1; b=2' } }, 'b'), '2');
    assert.equal(readCookie({ headers: new Headers({ cookie: 'a=1' }) }, 'a'), '1');
  });

  test('returns undefined when the header or cookie is absent', () => {
    assert.equal(readCookie({ headers: {} }, 'a'), undefined);
    assert.equal(readCookie({ headers: { cookie: 'a=1' } }, 'missing'), undefined);
    assert.equal(readCookie(null, 'a'), undefined);
  });
});
