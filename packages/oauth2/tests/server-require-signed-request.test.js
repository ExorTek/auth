// `require_signed_request_object` (RFC 9101 §10.5): server-wide and per-client
// enforcement, the PAR path, metadata and configuration checks.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { createParStore } from '../src/server/stores.js';
import { assertionClient, body, buildServer, form, get, post, ISSUER } from './helpers/server.js';

const SECRET = 's3cret-value-strong';
const REDIRECT = 'https://app.example.com/cb';
const CHALLENGE = 'a'.repeat(43);

const signer = await assertionClient('app');

/** @param {Record<string, unknown>} [extra]  client descriptor overrides */
function clientConfig(extra = {}) {
  return {
    clientId: 'app',
    clientSecret: SECRET,
    tokenEndpointAuthMethod: 'client_secret_post',
    redirectUris: [REDIRECT],
    jwks: { keys: [signer.jwk] },
    ...extra,
  };
}

function server({ required, client, ...overrides } = {}) {
  return buildServer({
    clients: [clientConfig(client === undefined ? {} : { requireSignedRequestObject: client })],
    ...(required === undefined ? {} : { security: { requireSignedRequestObject: required } }),
    ...overrides,
  }).server;
}

const PARAMS = {
  redirect_uri: REDIRECT,
  response_type: 'code',
  state: 'st-1',
  code_challenge: CHALLENGE,
  code_challenge_method: 'S256',
};

let jti = 0;
function requestObject(extra = {}) {
  return jwtSign(
    { ...PARAMS, client_id: 'app', aud: ISSUER, exp: Math.floor(Date.now() / 1000) + 60, jti: `r${jti++}`, ...extra },
    signer.kp.privateKey,
    { alg: 'ES256', header: { kid: 'k1', typ: 'oauth-authz-req+jwt' } },
  );
}

const plainAuthorize = as => as.authorize(get('/authorize', { client_id: 'app', ...PARAMS }));
const jarAuthorize = async as => as.authorize(get('/authorize', { client_id: 'app', request: await requestObject() }));
const push = (as, params) => as.par(post({ client_id: 'app', client_secret: SECRET, ...params }));
const redeem = (as, requestUri) =>
  as.authorize({ method: 'GET', url: `/authorize?${form({ client_id: 'app', request_uri: requestUri })}` });

const redirected = res => new URL(res.headers.location).searchParams;

function assertRejected(res) {
  assert.equal(res.status, 302);
  const q = redirected(res);
  assert.equal(q.get('error'), 'invalid_request');
  assert.match(q.get('error_description'), /signed request object/);
  assert.equal(q.get('state'), 'st-1');
  assert.equal(q.get('code'), null);
}

test('unsigned requests are accepted by default', async () => {
  const as = server();
  assert.ok(redirected(await plainAuthorize(as)).get('code'));
  const pushed = body(await push(as, PARAMS));
  assert.ok(redirected(await redeem(as, pushed.request_uri)).get('code'));
});

test('server-wide requirement rejects a plain authorization request', async () => {
  assertRejected(await plainAuthorize(server({ required: true })));
});

test('server-wide requirement rejects a plain POST authorization request', async () => {
  assertRejected(await server({ required: true }).authorize(post({ client_id: 'app', ...PARAMS })));
});

test('server-wide requirement never redirects to an unregistered redirect_uri', async () => {
  const res = await server({ required: true }).authorize(
    get('/authorize', { client_id: 'app', ...PARAMS, redirect_uri: 'https://evil.example.com/cb' }),
  );
  assert.equal(res.status, 400);
  assert.equal(res.headers.location, undefined);
});

test('server-wide requirement rejects an unsigned pushed request', async () => {
  const res = await push(server({ required: true }), PARAMS);
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
  assert.match(body(res).error_description, /signed request object/);
});

test('server-wide requirement accepts a signed request object', async () => {
  assert.ok(redirected(await jarAuthorize(server({ required: true }))).get('code'));
});

test('a request object pushed to PAR satisfies the requirement', async () => {
  const as = server({ required: true });
  const res = await push(as, { request: await requestObject() });
  assert.equal(res.status, 201);
  assert.ok(redirected(await redeem(as, body(res).request_uri)).get('code'));
});

test('a per-client requirement applies when the server does not require it', async () => {
  const as = server({ client: true });
  assertRejected(await plainAuthorize(as));
  assert.equal(body(await push(as, PARAMS)).error, 'invalid_request');
  assert.ok(redirected(await jarAuthorize(as)).get('code'));
});

test('a client cannot relax a server-wide requirement', async () => {
  const as = server({ required: true, client: false });
  assertRejected(await plainAuthorize(as));
  assert.equal(body(await push(as, PARAMS)).error, 'invalid_request');
});

// Two nodes sharing a PAR store stand in for a requirement switched on while
// unsigned pushed requests are still alive.
for (const [label, makeStore] of [
  ['with peek', () => createParStore()],
  [
    'without peek',
    () => {
      const { save, consume } = createParStore();
      return { save, consume };
    },
  ],
]) {
  test(`an unsigned pushed request cannot bypass the requirement (store ${label})`, async () => {
    const par = makeStore();
    const lax = server({ stores: { par } });
    const strict = server({ required: true, stores: { par } });
    // The caller tries to pre-set the server's own "was signed" marker.
    const pushed = body(await push(lax, { ...PARAMS, signed_request_object: 'true' }));
    assertRejected(await redeem(strict, pushed.request_uri));
  });
}

test('a request object claim cannot forge the signed marker of a pushed request', async () => {
  const saved = [];
  const store = createParStore();
  const par = { ...store, save: (uri, params, ttl) => (saved.push(params), store.save(uri, params, ttl)) };
  const as = server({ stores: { par } });
  await push(as, { ...PARAMS, signed_request_object: 'true' });
  await push(as, { request: await requestObject({ signed_request_object: 'forged' }) });
  assert.equal(saved[0].signed_request_object, undefined);
  assert.equal(saved[1].signed_request_object, true);
});

test('metadata advertises require_signed_request_object only when required server-wide', () => {
  assert.equal(server({ required: true }).metadataDocument().require_signed_request_object, true);
  assert.equal('require_signed_request_object' in server().metadataDocument(), false);
  assert.equal('require_signed_request_object' in server({ required: false }).metadataDocument(), false);
  assert.equal('require_signed_request_object' in server({ client: true }).metadataDocument(), false);
});

test('configuration rejects a non-boolean requireSignedRequestObject', () => {
  for (const value of ['true', 1, null, {}]) {
    assert.throws(() => server({ required: value }), { code: 'INVALID_ARGUMENT' });
    assert.throws(() => server({ client: value }), { code: 'INVALID_ARGUMENT' });
  }
});

test('configuration rejects the server option outside `security`', () => {
  assert.throws(() => server({ requireSignedRequestObject: true }), { code: 'INVALID_ARGUMENT' });
});

test('dynamic registration accepts require_signed_request_object', async () => {
  const as = buildServer({ registration: { open: true } }).server;
  const register = meta =>
    as.register({
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none', ...meta }),
    });

  const res = await register({ require_signed_request_object: true, jwks: { keys: [signer.jwk] } });
  assert.equal(res.status, 201);
  assert.equal(body(res).require_signed_request_object, true);
  const clientId = body(res).client_id;
  assertRejected(await as.authorize(get('/authorize', { client_id: clientId, ...PARAMS })));

  assert.equal(body(await register({})).require_signed_request_object, undefined);
  assert.equal(body(await register({ require_signed_request_object: 'yes' })).error, 'invalid_client_metadata');
});

test('registration defaults can require signed request objects', async () => {
  const as = buildServer({ registration: { open: true, defaults: { requireSignedRequestObject: true } } }).server;
  const res = await as.register({
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    // A registrant cannot turn the deployment default off.
    body: JSON.stringify({ redirect_uris: [REDIRECT], require_signed_request_object: false }),
  });
  assert.equal(body(res).require_signed_request_object, true);
});
