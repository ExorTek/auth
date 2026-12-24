/**
 * Per-client introspection policy (`own` | `audience` | `any`) and the
 * deprecated server-wide `introspection.allowCrossClient` override.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { defineClient } from '../src/server/clients.js';
import { createPkcePair } from '../src/internal/pkce.js';
import { buildServer, getAuthorizationCode, post, body } from './helpers/server.js';

const API = 'https://api.example.com';
const BILLING = 'https://billing.example.com';
const ADMIN = 'https://admin.example.com';

const SECRET = 's3cret-value-strong';

const APP_CLIENT = {
  clientId: 'app',
  clientSecret: SECRET,
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://app.example.com/cb'],
  grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
  scope: ['read'],
};

const makeClient = (clientId, extra = {}) => ({
  clientId,
  clientSecret: SECRET,
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://rs.example.com/cb'],
  grantTypes: ['authorization_code', 'refresh_token', 'client_credentials'],
  scope: ['read'],
  ...extra,
});

function creds(clientId) {
  return { client_id: clientId, client_secret: SECRET };
}

async function issueCodeTokens(server, clientId, resources = []) {
  const redirectUri = clientId === 'app' ? 'https://app.example.com/cb' : 'https://rs.example.com/cb';
  if (resources.length > 1) {
    const { codeChallenge, codeVerifier } = createPkcePair();
    const authRes = await server.authorize({
      method: 'GET',
      query: {
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        scope: 'read',
        resource: resources,
      },
    });
    const code = new URL(authRes.headers.location).searchParams.get('code');
    return body(
      await server.token(
        post({
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
          ...creds(clientId),
        }),
      ),
    );
  }
  const extra = resources.length === 1 ? { resource: resources[0] } : {};
  const { code, pkce } = await getAuthorizationCode(server, { clientId, redirectUri, scope: 'read', extra });
  return body(
    await server.token(
      post({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.codeVerifier,
        ...creds(clientId),
      }),
    ),
  );
}

async function issueClientCredsToken(server, clientId, resource) {
  return body(
    await server.token(
      post({
        grant_type: 'client_credentials',
        scope: 'read',
        ...(resource ? { resource } : {}),
        ...creds(clientId),
      }),
    ),
  );
}

async function introspect(server, clientId, token) {
  return server.introspect(post({ token, ...creds(clientId) }));
}

function assertInactive(res) {
  assert.equal(res.status, 200);
  assert.deepEqual(body(res), { active: false });
}

test('introspection default / "own": own tokens active, foreign access (even matching aud) and refresh tokens inactive', async () => {
  const { server } = buildServer({
    resources: [API, BILLING],
    clients: [
      APP_CLIENT,
      // Resource server with default introspection ('own')
      makeClient(API),
      // Resource server with explicit introspection: 'own'
      makeClient(BILLING, { introspection: 'own' }),
    ],
  });

  const appApi = await issueCodeTokens(server, 'app', [API]);
  const appMulti = await issueCodeTokens(server, 'app', [API, BILLING]);
  const apiOwn = await issueCodeTokens(server, API);
  const billingOwn = await issueCodeTokens(server, BILLING);

  for (const [id, ownTok] of [
    [API, apiOwn],
    [BILLING, billingOwn],
  ]) {
    // Own access and refresh tokens are active.
    assert.equal(body(await introspect(server, id, ownTok.access_token)).active, true);
    assert.equal(body(await introspect(server, id, ownTok.refresh_token)).active, true);

    // Foreign access tokens (single or array aud matching clientId, or non-matching) are inactive.
    assertInactive(await introspect(server, id, appApi.access_token));
    assertInactive(await introspect(server, id, appMulti.access_token));

    // Foreign refresh tokens are inactive.
    assertInactive(await introspect(server, id, appApi.refresh_token));
  }

  // Unauthorized response matches an unknown token byte-for-byte.
  const unknown = await introspect(server, API, 'not-a-real-token');
  const unauthorized = await introspect(server, API, appApi.access_token);
  assert.equal(unauthorized.status, unknown.status);
  assert.equal(unauthorized.body, unknown.body);
});

test('introspection "audience": own tokens + foreign access tokens matching string or array aud; never foreign refresh tokens', async () => {
  const { server } = buildServer({
    resources: [API, BILLING, ADMIN],
    clients: [APP_CLIENT, makeClient(API, { introspection: 'audience', resources: [BILLING] })],
  });

  const appNoResource = await issueCodeTokens(server, 'app');
  const appForApi = await issueCodeTokens(server, 'app', [API]);
  const appForApiAndBilling = await issueCodeTokens(server, 'app', [API, BILLING]);
  const appForBillingOnly = await issueCodeTokens(server, 'app', [BILLING]);
  const appForBillingAndAdmin = await issueCodeTokens(server, 'app', [BILLING, ADMIN]);

  const ownDefault = await issueCodeTokens(server, API);
  const ownForOtherResource = await issueClientCredsToken(server, API, BILLING);

  // Own access tokens (whether or not aud is API) and own refresh token are active.
  assert.equal(body(await introspect(server, API, ownDefault.access_token)).active, true);
  assert.equal(body(await introspect(server, API, ownForOtherResource.access_token)).active, true);
  assert.equal(body(await introspect(server, API, ownDefault.refresh_token)).active, true);

  // Foreign access token with matching string aud → active.
  const singleRes = body(await introspect(server, API, appForApi.access_token));
  assert.equal(singleRes.active, true);
  assert.equal(singleRes.client_id, 'app');
  assert.equal(singleRes.aud, API);

  // Foreign access token with matching array aud → active.
  const multiRes = body(await introspect(server, API, appForApiAndBilling.access_token));
  assert.equal(multiRes.active, true);
  assert.equal(multiRes.client_id, 'app');
  assert.deepEqual(multiRes.aud, [API, BILLING]);

  // Foreign access tokens without API in aud → inactive (including when aud is in client.resources).
  assertInactive(await introspect(server, API, appNoResource.access_token));
  assertInactive(await introspect(server, API, appForBillingOnly.access_token));
  assertInactive(await introspect(server, API, appForBillingAndAdmin.access_token));

  // Foreign refresh tokens are refused even when the grant was bound to API.
  assertInactive(await introspect(server, API, appForApi.refresh_token));
  assertInactive(await introspect(server, API, appForApiAndBilling.refresh_token));

  // Revoking a foreign access token still deactivates it for the audience RS.
  await server.revoke(post({ token: appForApi.access_token, ...creds('app') }));
  assertInactive(await introspect(server, API, appForApi.access_token));
});

test('introspection "any": any access token active; foreign refresh tokens still refused', async () => {
  const { server } = buildServer({
    resources: [API, BILLING],
    clients: [APP_CLIENT, makeClient(API, { introspection: 'any' })],
  });

  const appNoResource = await issueCodeTokens(server, 'app');
  const appForApi = await issueCodeTokens(server, 'app', [API]);
  const appForBilling = await issueCodeTokens(server, 'app', [BILLING]);
  const ownTokens = await issueCodeTokens(server, API);

  // Own access and refresh tokens are active.
  assert.equal(body(await introspect(server, API, ownTokens.access_token)).active, true);
  assert.equal(body(await introspect(server, API, ownTokens.refresh_token)).active, true);

  // Foreign access tokens with or without matching aud are active.
  assert.equal(body(await introspect(server, API, appNoResource.access_token)).active, true);
  assert.equal(body(await introspect(server, API, appForApi.access_token)).active, true);
  assert.equal(body(await introspect(server, API, appForBilling.access_token)).active, true);

  // Foreign refresh tokens are still refused.
  assertInactive(await introspect(server, API, appNoResource.refresh_token));
  assertInactive(await introspect(server, API, appForApi.refresh_token));
});

test('deprecated global introspection.allowCrossClient overrides per-client policy, refresh tokens included', async () => {
  const { server } = buildServer({
    resources: [API, BILLING],
    clients: [APP_CLIENT, makeClient(API, { introspection: 'own' })],
    introspection: { allowCrossClient: true },
  });

  const appForBilling = await issueCodeTokens(server, 'app', [BILLING]);

  // Foreign access token without matching aud and foreign refresh token are both active.
  assert.equal(body(await introspect(server, API, appForBilling.access_token)).active, true);
  assert.equal(body(await introspect(server, API, appForBilling.refresh_token)).active, true);
});

test('defineClient throws INVALID_ARGUMENT on an invalid introspection policy', () => {
  for (const bad of ['all', 'OWN', '', null, true, 42, ['audience']]) {
    assert.throws(
      () => defineClient({ ...makeClient('rs'), introspection: bad }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  }
});
