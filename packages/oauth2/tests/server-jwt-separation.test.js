/**
 * Request objects (RFC 9101) and client assertions (RFC 7523) are signed with
 * the same client key for the same audience, so they must not be
 * interchangeable.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { buildServer, assertionClient, post, body, form, ISSUER } from './helpers/server.js';

const JWT_BEARER = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const JAR_TYP = 'oauth-authz-req+jwt';
const now = () => Math.floor(Date.now() / 1000);

async function setup(extra = {}) {
  const client = await assertionClient('pk');
  const { server } = buildServer({
    clients: [
      {
        clientId: 'pk',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: { keys: [client.jwk] },
        redirectUris: ['https://app/cb'],
        grantTypes: ['client_credentials', 'authorization_code'],
        scope: ['api'],
      },
    ],
    grants: ['client_credentials', 'authorization_code'],
    scopes: ['api'],
    ...extra,
  });
  return { server, client };
}

function requestObject(client, { claims = {}, typ = JAR_TYP } = {}) {
  return jwtSign(
    {
      client_id: 'pk',
      redirect_uri: 'https://app/cb',
      response_type: 'code',
      code_challenge: 'a'.repeat(43),
      code_challenge_method: 'S256',
      aud: ISSUER,
      exp: now() + 60,
      jti: `ro-${Math.random()}`,
      ...claims,
    },
    client.kp.privateKey,
    { alg: 'ES256', header: { kid: 'k1', ...(typ === null ? {} : { typ }) } },
  );
}

const authorize = (server, jwt) =>
  server.authorize({ method: 'GET', url: `/authorize?${form({ client_id: 'pk', request: jwt })}` });

const clientCredentials = (server, assertion) =>
  server.token(
    post({ grant_type: 'client_credentials', client_assertion_type: JWT_BEARER, client_assertion: assertion }),
  );

const issuedCode = res => new URL(res.headers.location).searchParams.get('code');

function assertRefusedRequestObject(res) {
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
  assert.match(body(res).error_description, /typ/);
}

function assertRefusedAssertion(res) {
  assert.equal(res.status, 401);
  assert.equal(body(res).error, 'invalid_client');
}

for (const [label, typ] of [
  ['no typ', null],
  ['typ JWT', 'JWT'],
  ['another typ', 'at+jwt'],
]) {
  test(`a request object with ${label} is refused`, async () => {
    const { server, client } = await setup();
    assertRefusedRequestObject(await authorize(server, await requestObject(client, { typ })));
  });
}

for (const typ of [JAR_TYP, 'OAuth-Authz-Req+JWT', `application/${JAR_TYP}`]) {
  test(`a request object with typ ${typ} is accepted`, async () => {
    const { server, client } = await setup();
    assert.ok(issuedCode(await authorize(server, await requestObject(client, { typ }))));
  });
}

test('an untyped request object is refused at PAR too', async () => {
  const { server, client } = await setup();
  const res = await server.par(
    post({
      client_id: 'pk',
      client_assertion_type: JWT_BEARER,
      client_assertion: await client.assertion('par-1'),
      request: await requestObject(client, { typ: null }),
    }),
  );
  assertRefusedRequestObject(res);
});

for (const typ of [null, 'JWT']) {
  test(`security.allowUntypedRequestObject accepts typ ${typ}`, async () => {
    const { server, client } = await setup({ security: { allowUntypedRequestObject: true } });
    assert.ok(issuedCode(await authorize(server, await requestObject(client, { typ }))));
  });
}

test('security.allowUntypedRequestObject still refuses a JWT typed for something else', async () => {
  const { server, client } = await setup({ security: { allowUntypedRequestObject: true } });
  assertRefusedRequestObject(await authorize(server, await requestObject(client, { typ: 'dpop+jwt' })));
});

test('security.allowUntypedRequestObject must be a boolean', async () => {
  await assert.rejects(setup({ security: { allowUntypedRequestObject: 'yes' } }), { code: 'INVALID_ARGUMENT' });
});

// Even when it carries sub = iss = client_id and a jti, as some libraries emit.
const AS_ASSERTION = { iss: 'pk', sub: 'pk', jti: 'ro-1' };

for (const typ of [JAR_TYP, `application/${JAR_TYP.toUpperCase()}`, null]) {
  test(`a request object (typ ${typ}) cannot authenticate the client`, async () => {
    const { server, client } = await setup();
    assertRefusedAssertion(await clientCredentials(server, await requestObject(client, { claims: AS_ASSERTION, typ })));
  });
}

test('a JWT typed as a request object is refused as an assertion without any request claims', async () => {
  const { server, client } = await setup();
  const jwt = await jwtSign({ ...AS_ASSERTION, aud: ISSUER, exp: now() + 60 }, client.kp.privateKey, {
    alg: 'ES256',
    header: { kid: 'k1', typ: JAR_TYP },
  });
  assertRefusedAssertion(await clientCredentials(server, jwt));
});

for (const claim of ['response_type', 'redirect_uri', 'code_challenge']) {
  test(`an assertion carrying ${claim} is refused`, async () => {
    const { server, client } = await setup();
    const jwt = await jwtSign({ ...AS_ASSERTION, aud: ISSUER, exp: now() + 60, [claim]: 'x' }, client.kp.privateKey, {
      alg: 'ES256',
      header: { kid: 'k1' },
    });
    assertRefusedAssertion(await clientCredentials(server, jwt));
  });
}

test('a plain client assertion with typ JWT still authenticates', async () => {
  const { server, client } = await setup();
  const jwt = await jwtSign({ ...AS_ASSERTION, client_id: 'pk', aud: ISSUER, exp: now() + 60 }, client.kp.privateKey, {
    alg: 'ES256',
    header: { kid: 'k1', typ: 'JWT' },
  });
  assert.equal((await clientCredentials(server, jwt)).status, 200);
});
