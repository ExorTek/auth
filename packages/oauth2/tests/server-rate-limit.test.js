/**
 * security.rateLimit: a host-supplied gate in front of every AS endpoint
 * except discovery metadata.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, post, get, body } from './helpers/server.js';
import { expressHandler } from '../src/server/middleware/express.js';
import { ErrorCode, OAuth2Error } from '../src/internal/errors.js';

const ENDPOINTS = ['authorize', 'token', 'revoke', 'introspect', 'par', 'deviceAuthorization', 'register'];

function limited(rateLimit, extra = {}) {
  return buildServer({ security: { rateLimit }, registration: { open: true }, ...extra }).server;
}

function request(endpoint) {
  return endpoint === 'authorize' ? get('/authorize', { client_id: 'app' }) : post({ client_id: 'app' });
}

test('rateLimit: a denial answers 429 temporarily_unavailable on every endpoint', async () => {
  const server = limited(() => false);
  for (const endpoint of ENDPOINTS) {
    const res = await server[endpoint](request(endpoint));
    assert.equal(res.status, 429, endpoint);
    assert.equal(body(res).error, 'temporarily_unavailable', endpoint);
    assert.equal(res.headers['retry-after'], undefined, endpoint);
  }
});

test('rateLimit: { allowed: false, retryAfter } sets Retry-After', async () => {
  const server = limited(async () => ({ allowed: false, retryAfter: 30 }));
  const res = await server.token(request('token'));
  assert.equal(res.status, 429);
  assert.equal(res.headers['retry-after'], '30');
});

test('rateLimit: an allow lets the request through; hook sees endpoint name and ip', async () => {
  const calls = [];
  const server = limited((req, endpoint) => {
    calls.push({ endpoint, ip: req.ip });
    return true;
  });
  const res = await server.token({ ...post({ grant_type: 'nope', client_id: 'app' }), ip: '203.0.113.9' });
  assert.notEqual(res.status, 429);
  assert.deepEqual(calls, [{ endpoint: 'token', ip: '203.0.113.9' }]);
  const allowed = limited(() => ({ allowed: true }));
  assert.notEqual((await allowed.token(request('token'))).status, 429);
});

test('rateLimit: metadata is never gated', async () => {
  let called = 0;
  const server = limited(() => {
    called += 1;
    return false;
  });
  const res = await server.metadata({ method: 'GET', url: '/.well-known/oauth-authorization-server' });
  assert.equal(res.status, 200);
  assert.equal(called, 0);
});

test('rateLimit: a throwing hook is not swallowed', async () => {
  const server = limited(() => {
    throw new Error('limiter down');
  });
  await assert.rejects(() => server.token(request('token')), /limiter down/);
});

test('rateLimit: must be a function', () => {
  assert.throws(
    () => buildServer({ security: { rateLimit: 'yes' } }),
    err => err instanceof OAuth2Error && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('rateLimit: the express adapter passes req.ip', async () => {
  let seen;
  const server = limited(req => {
    seen = req.ip;
    return false;
  });
  const res = {
    status() {
      return this;
    },
    setHeader() {},
    send() {},
  };
  await expressHandler(server.token)({ method: 'POST', url: '/token', headers: {}, ip: '198.51.100.7' }, res);
  assert.equal(seen, '198.51.100.7');
});

test('a rateLimit verdict that is neither a boolean nor { allowed } is a configuration error', async () => {
  for (const verdict of [undefined, null, 'no', 0, {}, { allowed: 'false' }]) {
    const { server } = buildServer({ security: { rateLimit: () => verdict } });
    await assert.rejects(
      server.token(post({ grant_type: 'client_credentials', client_id: 'app', client_secret: 's3cret-value-strong' })),
      err => err.code === 'INVALID_ARGUMENT',
      `verdict ${JSON.stringify(verdict)}`,
    );
  }
});
