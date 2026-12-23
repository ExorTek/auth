// `onError`: the operator's view of why a request failed. It observes the
// error and can never change the response.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ErrorCode } from '../src/internal/errors.js';
import { ServerError } from '../src/server/errors.js';
import { createAuthCodeStore, createRevocationStore } from '../src/server/stores.js';
import { buildServer, post, get, body } from './helpers/server.js';

const CREDS = { client_id: 'app', client_secret: 's3cret-value-strong' };

function recording(overrides = {}) {
  const calls = [];
  const { server } = buildServer({ onError: (err, info) => calls.push({ err, info }), ...overrides });
  return { server, calls };
}

test('onError must be a function', () => {
  for (const onError of [true, 'log', {}, null]) {
    assert.throws(() => buildServer({ onError }), { code: ErrorCode.INVALID_ARGUMENT }, String(onError));
  }
});

test('onError is called once per failed request with the error and the endpoint only', async () => {
  const { server, calls } = recording();
  const requests = [
    ['token', post({})],
    ['authorize', get('/authorize', {})],
    ['authorize', get('/authorize', { client_id: 'app', redirect_uri: 'https://app.example.com/cb' })],
    ['revoke', post({})],
    ['introspect', post({})],
    ['par', post({})],
    ['deviceAuthorization', post({})],
    ['register', post({})],
  ];
  for (const [endpoint, request] of requests) {
    calls.length = 0;
    await server[endpoint](request);
    assert.equal(calls.length, 1, endpoint);
    assert.ok(calls[0].err instanceof ServerError, endpoint);
    assert.deepEqual(calls[0].info, { endpoint });
  }
});

test('onError is not called for successful requests', async () => {
  const { server, calls } = recording();
  const res = await server.token(post({ ...CREDS, grant_type: 'client_credentials' }));
  assert.equal(res.status, 200);
  server.metadata();
  assert.deepEqual(calls, []);
});

test('onError receives unexpected errors, which still propagate to the caller', async () => {
  const boom = new Error('driver: connection refused');
  const authCode = createAuthCodeStore();
  authCode.redeem = async () => {
    throw boom;
  };
  const { server, calls } = recording({ stores: { authCode, revocation: createRevocationStore() } });
  await assert.rejects(
    server.token(post({ ...CREDS, grant_type: 'authorization_code', code: 'c', redirect_uri: 'https://x.example' })),
    err => err === boom,
  );
  assert.equal(calls.length, 1);
  assert.equal(calls[0].err, boom);
  assert.deepEqual(calls[0].info, { endpoint: 'token' });
});

test('onError receives rate-limit denials', async () => {
  const { server, calls } = recording({ security: { rateLimit: () => false } });
  const res = await server.token(post({}));
  assert.equal(res.status, 429);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].err.code, 'temporarily_unavailable');
});

test('a throwing, rejecting or returning onError never changes the response', async () => {
  const expected = await buildServer().server.token(post({}));
  const hooks = [
    () => {
      throw new Error('hook');
    },
    () => Promise.reject(new Error('hook')),
    () => ({ status: 200 }),
    () => new Promise(() => {}),
  ];
  for (const onError of hooks) {
    const { server } = buildServer({ onError });
    const res = await server.token(post({}));
    assert.deepEqual(res, expected);
    assert.equal(body(res).error, 'invalid_request');
  }
});
