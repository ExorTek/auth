/**
 * Server set-ups the docs used to show wrongly: a `jarm` object without the
 * key that signs it, and endpoints mounted without a body parser. The first
 * must fail at construction, the second must say what is missing.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';

import { buildServer, body, post } from './helpers/server.js';

test('jarm without signingKey throws at construction instead of being ignored', () => {
  assert.throws(() => buildServer({ jarm: { alg: 'ES256' } }), { code: 'INVALID_ARGUMENT', message: /signingKey/ });
  assert.throws(() => buildServer({ jarm: true }), { code: 'INVALID_ARGUMENT' });
});

test('jarm with signingKey advertises the jwt response mode', async () => {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { server } = buildServer({ jarm: { signingKey: privateKey, alg: 'ES256' } });
  assert.ok(server.metadataDocument().response_modes_supported.includes('jwt'));
});

test('token request with no parsed body names the missing body parser', async () => {
  const { server } = buildServer();
  const res = await server.token({ method: 'POST', headers: {} });
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
  assert.match(body(res).error_description, /missing grant_type \(the request has no parsed body/);
});

test('token request with an empty parsed body keeps the plain message', async () => {
  const { server } = buildServer();
  const res = await server.token(post({}));
  assert.equal(body(res).error_description, 'missing grant_type');
});

test('registration with no parsed body names the missing body parser', async () => {
  const { server } = buildServer({ registration: { open: true }, scopes: ['read'] });
  const res = await server.register({ method: 'POST', headers: { 'content-type': 'application/json' } });
  assert.equal(body(res).error, 'invalid_client_metadata');
  assert.match(body(res).error_description, /client metadata is required \(the request has no parsed body/);
});
