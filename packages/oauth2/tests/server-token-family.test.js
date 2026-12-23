/**
 * Every access token a grant hands out belongs to the token family of that
 * grant, so revoking the refresh token (or detecting its reuse) deactivates
 * the access tokens too: the device grant's first access token, and access
 * tokens obtained by exchanging one of the family's tokens (RFC 8693).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, getAuthorizationCode, post, body } from './helpers/server.js';

const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const APP = { client_id: 'app', client_secret: 's3cret-value-strong' };

const introspect = async (server, token, hint = 'access_token') =>
  body(await server.introspect(post({ ...APP, token, token_type_hint: hint })));

test('device grant: revoking the refresh token deactivates the first access token', async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'tv',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: [DEVICE, 'refresh_token'],
        scope: ['read'],
      },
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['authorization_code', 'refresh_token'],
      },
    ],
    grants: [DEVICE, 'refresh_token', 'authorization_code'],
    device: { interval: 0 },
    introspection: { allowCrossClient: true },
  });
  const da = body(await server.deviceAuthorization(post({ client_id: 'tv', scope: 'read' })));
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
  const tokens = body(await server.token(post({ grant_type: DEVICE, device_code: da.device_code, client_id: 'tv' })));
  assert.equal((await introspect(server, tokens.access_token)).active, true);

  assert.equal((await server.revoke(post({ client_id: 'tv', token: tokens.refresh_token }))).status, 200);
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

test('token exchange: the exchanged token goes inactive with the family it came from', async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['authorization_code', 'refresh_token', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['authorization_code', 'refresh_token', EXCHANGE],
  });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'read' });
  const tokens = body(
    await server.token(
      post({
        ...APP,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.codeVerifier,
      }),
    ),
  );
  const exchange = subjectToken =>
    server.token(
      post({ ...APP, grant_type: EXCHANGE, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TYPE }),
    );
  const exchanged = body(await exchange(tokens.access_token));
  assert.equal((await introspect(server, exchanged.access_token)).active, true);

  assert.equal((await server.revoke(post({ ...APP, token: tokens.refresh_token }))).status, 200);
  assert.equal((await introspect(server, exchanged.access_token)).active, false);
  const again = await exchange(exchanged.access_token);
  assert.equal(again.status, 400);
  assert.equal(body(again).error, 'invalid_grant');
});

test('token exchange refuses a requested_token_type it cannot issue and an actor_token', async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
  });
  const subject = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const exchange = extra =>
    server.token(
      post({
        ...APP,
        grant_type: EXCHANGE,
        subject_token: subject.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        ...extra,
      }),
    );
  for (const extra of [
    { requested_token_type: 'urn:ietf:params:oauth:token-type:refresh_token' },
    { actor_token: subject.access_token, actor_token_type: ACCESS_TOKEN_TYPE },
  ]) {
    const res = await exchange(extra);
    assert.equal(res.status, 400, JSON.stringify(extra));
    assert.equal(body(res).error, 'invalid_request');
  }
  assert.equal((await exchange({ requested_token_type: ACCESS_TOKEN_TYPE })).status, 200);
});
