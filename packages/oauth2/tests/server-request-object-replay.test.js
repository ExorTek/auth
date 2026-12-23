/**
 * Request object `jti` and `sub` handling (RFC 9101 §10.8).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { assertionClient, body, buildServer, form, post, ISSUER } from './helpers/server.js';

const JWT_BEARER = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';

async function setup(security, ids = ['one', 'two']) {
  const clients = {};
  for (const id of ids) {
    clients[id] = await assertionClient(id);
  }
  const { server } = buildServer({
    clients: Object.entries(clients).map(([clientId, client]) => ({
      clientId,
      tokenEndpointAuthMethod: 'private_key_jwt',
      jwks: { keys: [client.jwk] },
      redirectUris: ['https://app/cb'],
      grantTypes: ['client_credentials', 'authorization_code'],
      scope: ['api'],
    })),
    grants: ['client_credentials', 'authorization_code'],
    scopes: ['api'],
    ...(security ? { security } : {}),
  });
  return { server, clients };
}

function requestObject(clients, id, claims = {}) {
  return jwtSign(
    {
      client_id: id,
      redirect_uri: 'https://app/cb',
      response_type: 'code',
      code_challenge: 'a'.repeat(43),
      code_challenge_method: 'S256',
      aud: ISSUER,
      exp: Math.floor(Date.now() / 1000) + 60,
      ...claims,
    },
    clients[id].kp.privateKey,
    { alg: 'ES256', header: { kid: 'k1', typ: 'oauth-authz-req+jwt' } },
  );
}

const authorize = (server, id, jwt) =>
  server.authorize({ method: 'GET', url: `/authorize?${form({ client_id: id, request: jwt })}` });

const push = async (server, clients, id, assertionJti, request) =>
  server.par(
    post({
      client_id: id,
      client_assertion_type: JWT_BEARER,
      client_assertion: await clients[id].assertion(assertionJti),
      request,
    }),
  );

const issuedCode = res => new URL(res.headers.location).searchParams.get('code');

function assertRefused(res, pattern) {
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
  assert.match(body(res).error_description, pattern);
}

test('two clients may use the same request object jti', async () => {
  const { server, clients } = await setup();
  for (const id of ['one', 'two']) {
    const res = await authorize(server, id, await requestObject(clients, id, { jti: 'same' }));
    assert.ok(issuedCode(res), id);
  }
});

test('a request object jti is single-use for its client', async () => {
  const { server, clients } = await setup();
  const jwt = await requestObject(clients, 'one', { jti: 'once' });
  assert.ok(issuedCode(await authorize(server, 'one', jwt)));
  assertRefused(await authorize(server, 'one', jwt), /replay/);
});

test('a client id containing ":" cannot spend another client\'s jti', async () => {
  const { server, clients } = await setup(undefined, ['a', 'a:b']);
  assert.ok(issuedCode(await authorize(server, 'a', await requestObject(clients, 'a', { jti: 'b:c' }))));
  assert.ok(issuedCode(await authorize(server, 'a:b', await requestObject(clients, 'a:b', { jti: 'c' }))));
  const credentials = async (id, jti) =>
    server.token(
      post({
        grant_type: 'client_credentials',
        client_assertion_type: JWT_BEARER,
        client_assertion: await clients[id].assertion(jti),
      }),
    );
  assert.equal((await credentials('a', 'b:d')).status, 200);
  assert.equal((await credentials('a:b', 'd')).status, 200);
});

test('a jti spent by a client assertion cannot be spent by a request object', async () => {
  const { server, clients } = await setup();
  const token = await server.token(
    post({
      grant_type: 'client_credentials',
      client_assertion_type: JWT_BEARER,
      client_assertion: await clients.one.assertion('shared'),
    }),
  );
  assert.equal(token.status, 200);
  assertRefused(await authorize(server, 'one', await requestObject(clients, 'one', { jti: 'shared' })), /replay/);
});

test('a request object whose sub is the client_id is refused', async () => {
  const { server, clients } = await setup();
  const jwt = await requestObject(clients, 'one', { sub: 'one', jti: 's1' });
  assertRefused(await authorize(server, 'one', jwt), /sub/);
  assertRefused(await push(server, clients, 'one', 'a1', jwt), /sub/);
});

test('a pushed request object must carry jti', async () => {
  const { server, clients } = await setup();
  assertRefused(await push(server, clients, 'one', 'a1', await requestObject(clients, 'one')), /jti/);
  const res = await push(server, clients, 'one', 'a2', await requestObject(clients, 'one', { jti: 'p1' }));
  assert.equal(res.status, 201);
});

test('a direct request object must carry jti, so it cannot be replayed until exp', async () => {
  const { server, clients } = await setup();
  assertRefused(await authorize(server, 'one', await requestObject(clients, 'one')), /jti/);
  const jwt = await requestObject(clients, 'one', { jti: 'd1' });
  assert.ok(issuedCode(await authorize(server, 'one', jwt)));
  assertRefused(await authorize(server, 'one', jwt), /replay/);
});

test('under FAPI a direct request object must carry jti', async () => {
  const { server, clients } = await setup({ fapi: true });
  assertRefused(await authorize(server, 'one', await requestObject(clients, 'one')), /jti/);
});
