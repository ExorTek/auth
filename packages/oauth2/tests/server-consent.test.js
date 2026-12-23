/**
 * Consent: what the `authenticateUser` hook is told about the request, and
 * when a client may skip the consent step.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { verify as jwtVerify } from '@exortek/jwt';

import { createClientRegistry } from '../src/server/index.js';
import { buildServer, getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';

const API = 'https://api.example.com';
const CB = 'https://app.example.com/cb';

function build({ clientExtra, ...overrides } = {}) {
  const seen = [];
  const built = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: [CB],
        scope: ['read', 'openid'],
        ...clientExtra,
      },
    ],
    resources: [API],
    authorizationDetailsTypes: ['payment_initiation'],
    authenticateUser: (req, ctx) => {
      seen.push(ctx);
      return { subject: 'u', consent: true };
    },
    ...overrides,
  });
  return { ...built, seen };
}

test('the hook receives redirectUri, resource and parsed authorizationDetails', async () => {
  const { server, seen } = build();
  const details = [{ type: 'payment_initiation', amount: '10' }];
  await getAuthorizationCode(server, {
    extra: { resource: API, authorization_details: JSON.stringify(details) },
  });
  assert.equal(seen[0].redirectUri, CB);
  assert.deepEqual(seen[0].resource, [API]);
  assert.deepEqual(seen[0].authorizationDetails, details);
});

test('without them the hook sees an empty resource list and no authorizationDetails', async () => {
  const { server, seen } = build();
  await getAuthorizationCode(server);
  assert.deepEqual(seen[0].resource, []);
  assert.equal(seen[0].authorizationDetails, undefined);
});

test('a hook that mutates the resource list does not change the grant', async () => {
  const { server } = build({
    authenticateUser: (req, ctx) => {
      ctx.resource.push('https://evil.example.com');
      return { subject: 'u', consent: true };
    },
  });
  const { code, pkce } = await getAuthorizationCode(server, { extra: { resource: API } });
  const res = await server.token(
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: CB,
      code_verifier: pkce.codeVerifier,
      client_id: 'app',
      client_secret: 's3cret-value-strong',
      resource: 'https://evil.example.com',
    }),
  );
  assert.equal(body(res).error, 'invalid_target');
});

test('skipConsent is false unless the client sets it', async () => {
  const { server, seen } = build();
  await getAuthorizationCode(server);
  assert.equal(seen[0].skipConsent, false);
});

test('skipConsent: true reaches the hook, except with prompt=consent', async () => {
  const { server, seen } = build({ clientExtra: { skipConsent: true } });
  await getAuthorizationCode(server, { scope: 'openid' });
  await getAuthorizationCode(server, { scope: 'openid', extra: { prompt: 'consent' } });
  await getAuthorizationCode(server, { scope: 'read', extra: { prompt: 'login consent' } });
  assert.deepEqual(
    seen.map(ctx => ctx.skipConsent),
    [true, false, false],
  );
});

test('skipConsent must be a boolean', () => {
  assert.throws(() => build({ clientExtra: { skipConsent: 'false' } }), { code: 'INVALID_ARGUMENT' });
});

test('a dynamically registered client never skips consent', async () => {
  const { server, seen } = build({
    clients: createClientRegistry([]),
    registration: { open: true, defaults: { skipConsent: true } },
  });
  const res = await server.register({
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CB], skip_consent: true, skipConsent: true, resources: ['https://x.test'] }),
  });
  assert.equal(res.status, 201);
  const { client_id: clientId } = body(res);
  const stored = await server._config.registry.getClient(clientId);
  assert.equal(stored.skipConsent, false);
  assert.equal(stored.resources, undefined);
  await getAuthorizationCode(server, { clientId });
  assert.equal(seen[0].skipConsent, false);
});

test('registration.defaults.resources narrows dynamically registered clients', async () => {
  const { server } = build({
    clients: createClientRegistry([]),
    registration: { open: true, defaults: { resources: [] } },
  });
  const res = await server.register({
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CB] }),
  });
  const { code, res: redirected } = await getAuthorizationCode(server, {
    clientId: body(res).client_id,
    extra: { resource: API },
  });
  assert.ok(!code);
  assert.equal(new URL(redirected.headers.location).searchParams.get('error'), 'invalid_target');
});

// ENFORCEMENT

const errorOf = res => new URL(res.headers.location).searchParams.get('error');
const hook = result => ({ authenticateUser: () => result });

test('without consent: true a client that may not skip consent gets access_denied', async () => {
  for (const consent of [undefined, false, 'true', 1]) {
    const { server } = build(hook({ subject: 'u', consent }));
    const { res, code } = await getAuthorizationCode(server, { extra: { state: 'xyz' } });
    assert.ok(!code, `consent: ${JSON.stringify(consent)}`);
    assert.equal(res.status, 302);
    assert.ok(res.headers.location.startsWith(`${CB}?`));
    assert.equal(errorOf(res), 'access_denied');
    assert.equal(new URL(res.headers.location).searchParams.get('state'), 'xyz');
  }
});

test('consent: true issues a code', async () => {
  const { server } = build(hook({ subject: 'u', consent: true }));
  assert.ok((await getAuthorizationCode(server)).code);
});

test('skipConsent: true needs no consent, except under prompt=consent', async () => {
  const { server } = build({ clientExtra: { skipConsent: true }, ...hook({ subject: 'u' }) });
  assert.ok((await getAuthorizationCode(server)).code);
  for (const scope of ['read', 'openid']) {
    const { res, code } = await getAuthorizationCode(server, { scope, extra: { prompt: 'consent' } });
    assert.ok(!code);
    assert.equal(errorOf(res), 'access_denied');
  }
  const consented = build({ clientExtra: { skipConsent: true }, ...hook({ subject: 'u', consent: true }) });
  assert.ok((await getAuthorizationCode(consented.server, { extra: { prompt: 'consent' } })).code);
});

test('a self-registered client gets no code without consent', async () => {
  const { server } = build({
    clients: createClientRegistry([]),
    registration: { open: true, defaults: { skipConsent: true } },
    ...hook({ subject: 'u' }),
  });
  const res = await server.register({
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CB], skipConsent: true }),
  });
  const redirected = await getAuthorizationCode(server, { clientId: body(res).client_id });
  assert.ok(!redirected.code);
  assert.equal(errorOf(redirected.res), 'access_denied');
});

test('prompt=none with a signed-in user and no consent redirects consent_required', async () => {
  for (const clientExtra of [{}, { skipConsent: false }]) {
    const { server } = build({ clientExtra, ...hook({ subject: 'u' }) });
    const { res, code } = await getAuthorizationCode(server, {
      scope: 'openid',
      extra: { prompt: 'none', state: 'xyz' },
    });
    assert.ok(!code);
    assert.ok(res.headers.location.startsWith(`${CB}?`));
    assert.equal(errorOf(res), 'consent_required');
    assert.equal(new URL(res.headers.location).searchParams.get('state'), 'xyz');
  }
  const consented = build(hook({ subject: 'u', consent: true }));
  assert.ok((await getAuthorizationCode(consented.server, { scope: 'openid', extra: { prompt: 'none' } })).code);
});

test('the hook may grant a narrower scope and fewer authorization_details than requested', async () => {
  const { server, asKp } = buildServer({
    authorizationDetailsTypes: ['payment', 'account'],
    authenticateUser: () => ({
      subject: 'user-1',
      consent: true,
      scope: ['read'],
      authorizationDetails: [{ type: 'payment', amount: 5 }],
    }),
  });
  const requested = [
    { type: 'payment', amount: 5 },
    { type: 'account', id: 'a1' },
  ];
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, {
    scope: 'read write',
    extra: { authorization_details: JSON.stringify(requested) },
  });
  const tok = body(
    await server.token(
      post({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: 'app',
        client_secret: 's3cret-value-strong',
        code_verifier: pkce.codeVerifier,
      }),
    ),
  );
  assert.equal(tok.scope, 'read');
  const { payload } = await jwtVerify(tok.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER });
  assert.deepEqual(payload.authorization_details, [{ type: 'payment', amount: 5 }]);
});

test('a hook result that widens the grant is a host error', async () => {
  for (const extra of [
    { scope: ['read', 'write'] },
    { scope: 'read' },
    { authorizationDetails: [{ type: 'account', id: 'a1' }] },
    { authorizationDetails: 'x' },
  ]) {
    const { server } = buildServer({
      authorizationDetailsTypes: ['payment', 'account'],
      authenticateUser: () => ({ subject: 'user-1', consent: true, ...extra }),
    });
    const { res, code } = await getAuthorizationCode(server, {
      scope: 'read',
      extra: { authorization_details: JSON.stringify([{ type: 'payment', amount: 5 }]) },
    });
    assert.equal(code ?? null, null, JSON.stringify(extra));
    assert.equal(res.status, 500);
    assert.equal(body(res).error, 'server_error');
  }
});
