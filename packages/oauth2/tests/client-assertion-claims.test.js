/**
 * Client assertion (RFC 7523) and request object (RFC 9101) claims: the
 * issuer must be the only audience, `iat` must not lie in the future, and an
 * assertion must not be combined with another client identifier.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { buildServer, assertionClient, post, body, form, ISSUER } from './helpers/server.js';

const JWT_BEARER = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const now = () => Math.floor(Date.now() / 1000);

async function setup() {
  const pk = await assertionClient('pk');
  const { server } = buildServer({
    clients: [
      {
        clientId: 'pk',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: { keys: [pk.jwk] },
        redirectUris: ['https://app/cb'],
        grantTypes: ['authorization_code', 'client_credentials'],
      },
      {
        clientId: 'other',
        clientSecret: 'other-secret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_basic',
        redirectUris: ['https://other/cb'],
        grantTypes: ['client_credentials'],
      },
    ],
    grants: ['authorization_code', 'client_credentials'],
  });
  const assertion = claims =>
    jwtSign(
      { iss: 'pk', sub: 'pk', aud: ISSUER, jti: `${Math.random()}`, exp: now() + 60, ...claims },
      pk.kp.privateKey,
      {
        alg: 'ES256',
        header: { kid: 'k1' },
      },
    );
  const token = (clientAssertion, extra = {}, headers = {}) =>
    server.token(
      post(
        {
          grant_type: 'client_credentials',
          client_assertion_type: JWT_BEARER,
          client_assertion: clientAssertion,
          ...extra,
        },
        headers,
      ),
    );
  const requestObject = claims =>
    jwtSign(
      {
        client_id: 'pk',
        iss: 'pk',
        redirect_uri: 'https://app/cb',
        response_type: 'code',
        code_challenge: 'a'.repeat(43),
        code_challenge_method: 'S256',
        aud: ISSUER,
        exp: now() + 60,
        jti: `${Math.random()}`,
        ...claims,
      },
      pk.kp.privateKey,
      { alg: 'ES256', header: { kid: 'k1', typ: 'oauth-authz-req+jwt' } },
    );
  const authorize = async jwt =>
    server.authorize({ method: 'GET', url: `/authorize?${form({ client_id: 'pk', request: await jwt })}` });
  return { server, assertion, token, requestObject, authorize };
}

const codeOf = res => (res.headers.location ? new URL(res.headers.location).searchParams.get('code') : null);

test('an assertion or request object naming another audience next to the issuer is refused', async () => {
  const { assertion, token, requestObject, authorize } = await setup();
  for (const aud of [ISSUER, [ISSUER]]) {
    assert.equal((await token(await assertion({ aud }))).status, 200, JSON.stringify(aud));
    assert.ok(codeOf(await authorize(requestObject({ aud }))), JSON.stringify(aud));
  }
  const multi = [ISSUER, 'https://evil-as.example'];
  const refused = await token(await assertion({ aud: multi }));
  assert.equal(refused.status, 401);
  assert.equal(body(refused).error, 'invalid_client');
  const res = await authorize(requestObject({ aud: multi }));
  assert.equal(codeOf(res), null);
  assert.equal(body(res).error, 'invalid_request');
});

test('an assertion issued in the future is refused', async () => {
  const { assertion, token } = await setup();
  const res = await token(await assertion({ iat: now() + 3600 }));
  assert.equal(res.status, 401);
  assert.equal((await token(await assertion({ iat: now() }))).status, 200);
});

test('an assertion combined with another client_id or a Basic header is refused', async () => {
  const { assertion, token } = await setup();
  const asBody = await token(await assertion(), { client_id: 'other' });
  assert.equal(asBody.status, 401);
  assert.equal(body(asBody).error, 'invalid_client');
  const basic = `Basic ${Buffer.from('other:other-secret-value-strong').toString('base64')}`;
  const asHeader = await token(await assertion(), {}, { authorization: basic });
  assert.notEqual(asHeader.status, 200);
  assert.equal((await token(await assertion(), { client_id: 'pk' })).status, 200);
});
