/**
 * defineClient checks the type of every list and flag it reads, so a record
 * in another shape (a space-separated scope string as in RFC 7591, a flag
 * stored as 1 or "true") is refused instead of running with wider rights.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { defineClient } from '../src/server/clients.js';
import { buildServer, get } from './helpers/server.js';

const BASE = { clientId: 'c', redirectUris: ['https://c.example/cb'], tokenEndpointAuthMethod: 'none' };

const BAD = [
  ['scope', 'read'],
  ['scope', ['read', '']],
  ['scope', [1]],
  ['grantTypes', 'authorization_code client_credentials'],
  ['responseTypes', 'code'],
  ['responseTypes', ['token']],
  ['requirePushedAuthorizationRequests', 1],
  ['requirePushedAuthorizationRequests', 'true'],
  ['dpopBoundAccessTokens', 'true'],
  ['jwks', { keys: 'x' }],
  ['jwks', { keys: [1] }],
  ['jwksUri', 42],
  ['expiresAt', 'soon'],
  ['expiresAt', 0],
  ['expiresAt', -1],
  ['expiresAt', Number.NaN],
  ['expiresAt', Number.POSITIVE_INFINITY],
  ['introspection', 'all'],
  ['introspection', ''],
  ['introspection', true],
  ['introspection', null],
  ['introspection', 1],
];

for (const [field, value] of BAD) {
  test(`defineClient refuses ${field} = ${JSON.stringify(value)}`, () => {
    assert.throws(
      () => defineClient({ ...BASE, [field]: value }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  });
}

test('defineClient accepts the documented shapes', () => {
  const client = defineClient({
    ...BASE,
    scope: ['read'],
    grantTypes: ['authorization_code'],
    responseTypes: ['code'],
    requirePushedAuthorizationRequests: false,
    dpopBoundAccessTokens: true,
    introspection: 'audience',
  });
  assert.deepEqual(client.scope, ['read']);
  assert.equal(client.introspection, 'audience');
  assert.equal(defineClient(BASE).introspection, 'own');
  assert.equal(defineClient({ ...BASE, introspection: 'own' }).introspection, 'own');
  assert.equal(defineClient({ ...BASE, introspection: 'any' }).introspection, 'any');
});

test('a custom registry record with a string scope is invalid_client, not a wider ceiling', async () => {
  const { server } = buildServer({
    clients: { getClient: async id => ({ ...BASE, clientId: id, scope: 'read' }) },
  });
  const res = await server.authorize(
    get('/authorize', {
      client_id: 'c',
      redirect_uri: 'https://c.example/cb',
      response_type: 'code',
      code_challenge: 'a'.repeat(43),
      code_challenge_method: 'S256',
      scope: 'read write',
    }),
  );
  assert.equal(res.headers.location, undefined);
  assert.equal(JSON.parse(res.body).error, 'invalid_client');
});
