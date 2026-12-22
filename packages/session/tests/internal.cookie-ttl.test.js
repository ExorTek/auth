import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { splitCookieConfig } from '../src/internal/request.js';
import { sealTtlSeconds } from '../src/internal/duration.js';

describe('session internal splitCookieConfig', () => {
  test('separates the name from the serialiser options', () => {
    const cookie = { name: 'sid', path: '/app' };
    assert.deepEqual(splitCookieConfig(cookie, '__Host-sid'), { name: 'sid', options: { path: '/app' } });
    assert.deepEqual(cookie, { name: 'sid', path: '/app' });
  });

  test('uses the default name when none is configured', () => {
    assert.deepEqual(splitCookieConfig(undefined, '__Host-td'), { name: '__Host-td', options: {} });
    assert.deepEqual(splitCookieConfig({ secure: true }, '__Host-td'), {
      name: '__Host-td',
      options: { secure: true },
    });
  });
});

describe('session internal sealTtlSeconds', () => {
  test('rounds milliseconds up to whole seconds, at least 1', () => {
    assert.equal(sealTtlSeconds(1), 1);
    assert.equal(sealTtlSeconds(1000), 1);
    assert.equal(sealTtlSeconds(1001), 2);
    assert.equal(sealTtlSeconds(0), 1);
  });
});
