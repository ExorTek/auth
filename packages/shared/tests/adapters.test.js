import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { toRawRequest as fromExpress } from '../src/express-adapter.js';
import { definePlugin, toRawRequest as fromFastify } from '../src/fastify-adapter.js';
import { readHeader } from '../src/http.js';

const native = {
  method: 'POST',
  url: '/token',
  originalUrl: '/oauth/token',
  headers: { 'x-a': '1' },
  ip: '127.0.0.1',
  query: { a: '1' },
  body: { b: '2' },
  socket: {},
};

describe('toRawRequest', () => {
  const shared = { method: 'POST', headers: native.headers, ip: native.ip, query: native.query, body: native.body };

  test('express keeps the mount prefix through originalUrl', () => {
    assert.deepEqual(fromExpress(native), { ...shared, url: '/oauth/token' });
  });

  test('express falls back to url', () => {
    assert.equal(fromExpress({ ...native, originalUrl: undefined }).url, '/token');
  });

  test('fastify reports the routed url', () => {
    assert.deepEqual(fromFastify(native), { ...shared, url: '/token' });
  });
});

describe('readHeader', () => {
  test('matches the name case-insensitively', () => {
    assert.equal(readHeader({ origin: 'https://a' }, 'Origin'), 'https://a');
  });

  test('takes the first of a repeated header', () => {
    assert.equal(readHeader({ 'x-a': ['1', '2'] }, 'x-a'), '1');
  });

  test('is undefined when absent', () => {
    assert.equal(readHeader({}, 'x-a'), undefined);
  });
});

describe('definePlugin', () => {
  const meta = plugin => plugin[Symbol.for('plugin-meta')];

  test('declares the name and the default fastify range', () => {
    const plugin = definePlugin(async () => {}, 'p');
    assert.deepEqual(meta(plugin), { name: 'p', fastify: '^4.28.0 || ^5.0.0' });
    assert.equal(plugin[Symbol.for('skip-override')], true);
  });

  test('null leaves the range out', () => {
    assert.deepEqual(meta(definePlugin(async () => {}, 'p', { fastify: null })), { name: 'p' });
  });

  test('passes other metadata through', () => {
    const plugin = definePlugin(async () => {}, 'p', { fastify: '>=5', dependencies: ['q'] });
    assert.deepEqual(meta(plugin), { name: 'p', fastify: '>=5', dependencies: ['q'] });
  });
});
