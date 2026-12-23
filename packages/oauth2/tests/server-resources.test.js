/**
 * Resource Indicators (RFC 8707): the server and per-client allowlists, and
 * the grant as the ceiling of what a token or refresh request may ask for.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { verify as jwtVerify } from '@exortek/jwt';

import { createPkcePair } from '../src/internal/pkce.js';
import { buildServer, getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';

const API = 'https://api.example.com';
const BILLING = 'https://billing.example.com';
const ADMIN = 'https://admin.example.com';
const EVIL = 'https://evil.example.com';
const CREDS = { client_id: 'app', client_secret: 's3cret-value-strong' };
const CB = 'https://app.example.com/cb';
const PKCE = { code_challenge: 'a'.repeat(43), code_challenge_method: 'S256' };

const client = (extra = {}) => ({
  clientId: 'app',
  clientSecret: 's3cret-value-strong',
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: [CB],
  grantTypes: [
    'authorization_code',
    'refresh_token',
    'client_credentials',
    'urn:ietf:params:oauth:grant-type:device_code',
    'urn:ietf:params:oauth:grant-type:token-exchange',
  ],
  scope: ['read'],
  ...extra,
});

function build({ clientExtra, ...overrides } = {}) {
  return buildServer({
    clients: [client(clientExtra)],
    grants: [
      'authorization_code',
      'refresh_token',
      'client_credentials',
      'urn:ietf:params:oauth:grant-type:device_code',
      'urn:ietf:params:oauth:grant-type:token-exchange',
    ],
    resources: [API, BILLING, ADMIN],
    ...overrides,
  });
}

/** A form POST that may repeat `resource`. */
function postResources(fields, resources) {
  const params = new URLSearchParams(fields);
  for (const value of resources) {
    params.append('resource', value);
  }
  return { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: String(params) };
}

async function authorize(server, resources = []) {
  const extra = resources.length === 1 ? { resource: resources[0] } : {};
  if (resources.length > 1) {
    // A JSON-style descriptor: frameworks hand repeated parameters over as an array.
    const { codeChallenge, codeVerifier } = createPkcePair();
    const res = await server.authorize({
      method: 'GET',
      query: {
        client_id: 'app',
        redirect_uri: CB,
        response_type: 'code',
        code_challenge: codeChallenge,
        code_challenge_method: 'S256',
        resource: resources,
      },
    });
    const location = res.headers.location;
    return { res, code: location && new URL(location).searchParams.get('code'), pkce: { codeVerifier } };
  }
  return getAuthorizationCode(server, { extra });
}

const codeForm = ({ code, pkce }) => ({
  grant_type: 'authorization_code',
  code,
  redirect_uri: CB,
  code_verifier: pkce.codeVerifier,
  ...CREDS,
});

const errorOf = res => new URL(res.headers.location).searchParams.get('error');

async function audienceOf(token, asKp) {
  return (await jwtVerify(token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER })).payload.aud;
}

function assertInvalidTarget(res) {
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_target');
}

// ALLOWLISTS

test('authorize: a listed resource is bound to the token audience', async () => {
  const { server, asKp } = build();
  const grant = await authorize(server, [API]);
  const token = body(await server.token(post(codeForm(grant))));
  assert.equal(await audienceOf(token.access_token, asKp), API);
});

test('authorize: an unlisted resource is invalid_target', async () => {
  const { server } = build();
  const { res, code } = await authorize(server, [EVIL]);
  assert.ok(!code);
  assert.equal(errorOf(res), 'invalid_target');
});

test('authorize: one unlisted resource among several is invalid_target', async () => {
  const { server } = build();
  const { res, code } = await authorize(server, [API, EVIL]);
  assert.ok(!code);
  assert.equal(errorOf(res), 'invalid_target');
});

test('authorize: a repeated resource parameter is read in full from a query string', async () => {
  const { server } = build();
  const params = new URLSearchParams({
    client_id: 'app',
    redirect_uri: CB,
    response_type: 'code',
    code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
    code_challenge_method: 'S256',
  });
  params.append('resource', EVIL);
  params.append('resource', API);
  const res = await server.authorize({ method: 'GET', url: `/authorize?${params}` });
  assert.equal(errorOf(res), 'invalid_target');
});

test('with no server resources, every resource request is invalid_target', async () => {
  // A client list alone does not enable resource indicators.
  const { server } = build({ resources: undefined, clientExtra: { resources: [API] } });

  const { res } = await authorize(server, [API]);
  assert.equal(errorOf(res), 'invalid_target');

  for (const request of [
    post({ grant_type: 'client_credentials', resource: API, ...CREDS }),
    post({ ...CREDS, resource: API }),
  ]) {
    const handler = request.body.includes('grant_type') ? server.token : server.deviceAuthorization;
    assertInvalidTarget(await handler(request));
  }
  assertInvalidTarget(
    await server.par(post({ ...CREDS, redirect_uri: CB, response_type: 'code', ...PKCE, resource: API })),
  );
});

test('with no server resources, requests without resource still work', async () => {
  const { server, asKp } = build({ resources: undefined });
  const grant = await authorize(server);
  const token = body(await server.token(post(codeForm(grant))));
  assert.equal(await audienceOf(token.access_token, asKp), 'app');
  const refreshed = await server.token(
    post({ grant_type: 'refresh_token', refresh_token: token.refresh_token, ...CREDS }),
  );
  assert.equal(refreshed.status, 200);
  assert.equal((await server.token(post({ grant_type: 'client_credentials', ...CREDS }))).status, 200);
});

test('a client resources list narrows the server list', async () => {
  const { server } = build({ clientExtra: { resources: [API] } });
  assert.ok((await authorize(server, [API])).code);
  assert.equal(errorOf((await authorize(server, [BILLING])).res), 'invalid_target');
  assertInvalidTarget(await server.token(post({ grant_type: 'client_credentials', resource: BILLING, ...CREDS })));
  assert.equal((await server.token(post({ grant_type: 'client_credentials', resource: API, ...CREDS }))).status, 200);
});

test('a client resources list cannot add to the server list', async () => {
  const { server } = build({ clientExtra: { resources: [EVIL] } });
  assert.equal(errorOf((await authorize(server, [EVIL])).res), 'invalid_target');
});

test('an empty client resources list permits none', async () => {
  const { server } = build({ clientExtra: { resources: [] } });
  assert.equal(errorOf((await authorize(server, [API])).res), 'invalid_target');
});

test('par: an unlisted resource is refused at push time', async () => {
  const { server } = build();
  assertInvalidTarget(
    await server.par(post({ ...CREDS, redirect_uri: CB, response_type: 'code', ...PKCE, resource: EVIL })),
  );
});

test('device authorization: the allowlist applies', async () => {
  const { server } = build();
  assertInvalidTarget(await server.deviceAuthorization(post({ ...CREDS, resource: EVIL })));
  assert.equal((await server.deviceAuthorization(post({ ...CREDS, resource: API }))).status, 200);
});

test('token exchange: the resource must pass the allowlists and tokenExchange.audiences', async () => {
  const exchange = async (server, resource) => {
    const subject = body(await server.token(post({ grant_type: 'client_credentials', ...CREDS }))).access_token;
    return server.token(
      post({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: subject,
        subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        resource,
        ...CREDS,
      }),
    );
  };
  const listed = build({ tokenExchange: { audiences: [API, EVIL] } }).server;
  assert.equal((await exchange(listed, API)).status, 200);
  assertInvalidTarget(await exchange(listed, EVIL));
  assertInvalidTarget(await exchange(listed, BILLING));
  const unconfigured = build({ resources: undefined, tokenExchange: { audiences: [API] } }).server;
  assertInvalidTarget(await exchange(unconfigured, API));
});

// GRANT CEILING

for (const resource of [API, ADMIN]) {
  test(`token: a grant without a resource refuses one (${resource})`, async () => {
    const { server } = build();
    const grant = await authorize(server);
    assertInvalidTarget(await server.token(post({ ...codeForm(grant), resource })));
  });
}

test('token: a resource outside the grant is refused', async () => {
  const { server } = build();
  const grant = await authorize(server, [API]);
  assertInvalidTarget(await server.token(post({ ...codeForm(grant), resource: BILLING })));
});

test('token and refresh: a subset of the grant is allowed, widening is not', async () => {
  const { server, asKp } = build();
  const grant = await authorize(server, [API, BILLING]);
  const token = body(await server.token(postResources(codeForm(grant), [BILLING])));
  assert.equal(await audienceOf(token.access_token, asKp), BILLING);

  const refresh = (refreshToken, resources) =>
    server.token(postResources({ grant_type: 'refresh_token', refresh_token: refreshToken, ...CREDS }, resources));

  assertInvalidTarget(await refresh(token.refresh_token, [ADMIN]));
  assertInvalidTarget(await refresh(token.refresh_token, [API, ADMIN]));

  // Narrowing one access token does not narrow the grant, and a refused request
  // did not spend the refresh token.
  const all = body(await refresh(token.refresh_token, []));
  assert.deepEqual(await audienceOf(all.access_token, asKp), [API, BILLING]);
  const one = body(await refresh(all.refresh_token, [API]));
  assert.equal(await audienceOf(one.access_token, asKp), API);
  const both = body(await refresh(one.refresh_token, [API, BILLING]));
  assert.deepEqual(await audienceOf(both.access_token, asKp), [API, BILLING]);
});

test('refresh: a resource removed from the allowlist is no longer issued', async () => {
  const { server } = build();
  const grant = await authorize(server, [API]);
  const token = body(await server.token(post(codeForm(grant))));
  // Stands in for a restart with a shorter list over the same refresh store.
  server._config.resources = [BILLING];
  assertInvalidTarget(
    await server.token(post({ grant_type: 'refresh_token', refresh_token: token.refresh_token, ...CREDS })),
  );
});

test('device: the token request may not widen the bound resource, and a refusal keeps the code', async () => {
  const { server, asKp } = build({ device: { interval: 0 } });
  const da = body(await server.deviceAuthorization(post({ ...CREDS, resource: API })));
  await server.device.approve(da.user_code, { subject: 'u' }, { key: 'test' });
  const poll = extra =>
    server.token(
      post({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        device_code: da.device_code,
        ...CREDS,
        ...extra,
      }),
    );
  assertInvalidTarget(await poll({ resource: BILLING }));
  const ok = await poll({});
  assert.equal(ok.status, 200);
  assert.equal(await audienceOf(body(ok).access_token, asKp), API);
});

// CONFIGURATION

test('resources must be arrays of absolute, fragment-free URIs', () => {
  for (const resources of ['https://api.example.com', [''], ['not a uri'], ['https://api.example.com#x']]) {
    assert.throws(() => build({ resources }), { code: 'INVALID_ARGUMENT' });
    assert.throws(() => build({ clientExtra: { resources } }), { code: 'INVALID_ARGUMENT' });
  }
});

test('metadata advertises nothing for resource indicators', () => {
  const { server } = build();
  assert.ok(!Object.keys(server.metadataDocument()).some(key => key.includes('resource')));
});
