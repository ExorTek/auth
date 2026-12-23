/**
 * Authorization endpoint: OIDC request parameters (prompt, max_age, acr /
 * amr / sid) and loopback redirect URIs (RFC 8252 §7.3).
 */
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';

import { verify as jwtVerify } from '@exortek/jwt';

import { buildServer, getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';

const CREDS = { client_id: 'app', client_secret: 's3cret-value-strong' };
const NOW = () => Math.floor(Date.now() / 1000);

function oidcServer(authenticateUser, redirectUris = ['https://app.example.com/cb']) {
  const idKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const built = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris,
        grantTypes: ['authorization_code', 'refresh_token'],
        scope: ['read', 'openid'],
      },
    ],
    authenticateUser,
    jwksUri: `${ISSUER}/jwks`,
    oidc: { idToken: { signingKey: idKp.privateKey, alg: 'ES256' } },
  });
  return { ...built, idKp };
}

const errorOf = res => new URL(res.headers.location).searchParams.get('error');

async function exchange(server, { code, pkce, redirectUri }) {
  return body(
    await server.token(
      post({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.codeVerifier,
        ...CREDS,
      }),
    ),
  );
}

// PROMPT / MAX_AGE

test('prompt=none with no signed-in user redirects login_required', async () => {
  const { server } = oidcServer(() => null);
  const { res, code } = await getAuthorizationCode(server, { scope: 'openid', extra: { prompt: 'none' } });
  assert.ok(!code);
  assert.equal(errorOf(res), 'login_required');
});

test('without prompt=none a declined request stays access_denied', async () => {
  const { server } = oidcServer(() => null);
  const { res } = await getAuthorizationCode(server, { scope: 'openid' });
  assert.equal(errorOf(res), 'access_denied');
});

test('prompt=none combined with another prompt value is invalid_request', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true }));
  const { res } = await getAuthorizationCode(server, { scope: 'openid', extra: { prompt: 'none login' } });
  assert.equal(errorOf(res), 'invalid_request');
});

test('max_age rejects an authentication older than the limit', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true, authTime: NOW() - 600 }));
  const { res, code } = await getAuthorizationCode(server, { scope: 'openid', extra: { max_age: '60' } });
  assert.ok(!code);
  assert.equal(errorOf(res), 'login_required');
});

test('max_age requires the hook to report authTime', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true }));
  const { res } = await getAuthorizationCode(server, { scope: 'openid', extra: { max_age: '60' } });
  assert.equal(errorOf(res), 'login_required');
});

test('max_age within the limit issues a code', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true, authTime: NOW() - 10 }));
  const { code } = await getAuthorizationCode(server, { scope: 'openid', extra: { max_age: '60' } });
  assert.ok(code);
});

test('a malformed max_age is invalid_request', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true, authTime: NOW() }));
  for (const bad of ['-1', 'abc', '1.5']) {
    const { res } = await getAuthorizationCode(server, { scope: 'openid', extra: { max_age: bad } });
    assert.equal(errorOf(res), 'invalid_request', bad);
  }
});

test('the hook receives the OIDC request parameters', async () => {
  let seen;
  const { server } = oidcServer((_req, ctx) => {
    seen = ctx;
    return { subject: 'u', consent: true, authTime: NOW() };
  });
  await getAuthorizationCode(server, {
    scope: 'openid',
    extra: {
      prompt: 'login consent',
      max_age: '300',
      acr_values: 'urn:a urn:b',
      login_hint: 'a@b.c',
      id_token_hint: 'x',
    },
  });
  assert.deepEqual(seen.prompt, ['login', 'consent']);
  assert.equal(seen.maxAge, 300);
  assert.deepEqual(seen.acrValues, ['urn:a', 'urn:b']);
  assert.equal(seen.loginHint, 'a@b.c');
  assert.equal(seen.idTokenHint, 'x');
  assert.equal(seen.clientId, 'app');
});

test('the hook receives ui_locales, claims_locales, display and claims', async () => {
  let seen;
  const { server } = oidcServer((_req, ctx) => {
    seen = ctx;
    return { subject: 'u', consent: true, authTime: NOW() };
  });
  const claims = { id_token: { acr: { essential: true, values: ['urn:a'] } } };
  await getAuthorizationCode(server, {
    scope: 'openid',
    extra: {
      ui_locales: 'tr-TR en',
      claims_locales: 'tr en',
      display: 'popup',
      claims: JSON.stringify(claims),
    },
  });
  assert.deepEqual(seen.uiLocales, ['tr-TR', 'en']);
  assert.deepEqual(seen.claimsLocales, ['tr', 'en']);
  assert.equal(seen.display, 'popup');
  assert.deepEqual(seen.claims, claims);
});

test('the hook gets empty defaults when those parameters are absent', async () => {
  let seen;
  const { server } = oidcServer((_req, ctx) => {
    seen = ctx;
    return { subject: 'u', consent: true, authTime: NOW() };
  });
  await getAuthorizationCode(server, { scope: 'openid' });
  assert.deepEqual(seen.uiLocales, []);
  assert.deepEqual(seen.claimsLocales, []);
  assert.equal(seen.display, undefined);
  assert.equal(seen.claims, undefined);
});

test('a malformed display or claims is invalid_request', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true, authTime: NOW() }));
  for (const extra of [{ display: 'fullscreen' }, { claims: 'not json' }, { claims: '[1]' }, { claims: '"x"' }]) {
    const { res } = await getAuthorizationCode(server, { scope: 'openid', extra });
    assert.equal(errorOf(res), 'invalid_request', JSON.stringify(extra));
  }
});

test('non-openid requests ignore prompt and max_age enforcement', async () => {
  const { server } = oidcServer(() => ({ subject: 'u', consent: true, authTime: NOW() - 9999 }));
  const { code } = await getAuthorizationCode(server, { scope: 'read', extra: { max_age: '1' } });
  assert.ok(code);
});

test('acr, amr and sid from the hook land in the id_token', async () => {
  const { server, idKp } = oidcServer(() => ({
    subject: 'u',
    consent: true,
    authTime: NOW(),
    acr: 'urn:mfa',
    amr: ['pwd', 'otp'],
    sid: 'sess-1',
  }));
  const flow = await getAuthorizationCode(server, { scope: 'openid' });
  const tok = await exchange(server, flow);
  const { payload } = await jwtVerify(tok.id_token, idKp.publicKey, { alg: ['ES256'] });
  assert.equal(payload.acr, 'urn:mfa');
  assert.deepEqual(payload.amr, ['pwd', 'otp']);
  assert.equal(payload.sid, 'sess-1');
});

test('an OpenID Provider whose scopes list omits openid still accepts openid requests', async () => {
  const idKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { server } = buildServer({
    scopes: ['read'],
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
      },
    ],
    jwksUri: `${ISSUER}/jwks`,
    oidc: { idToken: { signingKey: idKp.privateKey, alg: 'ES256' } },
  });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'openid read' });
  assert.ok(code);
  const tokens = body(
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
  assert.ok(tokens.id_token);
});

test('an authTime in the future or in milliseconds is a host error, never a code', async () => {
  for (const [authTime, extra] of [
    [Date.now(), {}],
    [Date.now(), { max_age: '0' }],
    [NOW() + 3600, {}],
    [NOW() - 1.5, {}],
    ['123', {}],
  ]) {
    const { server } = oidcServer(() => ({ subject: 'user-1', consent: true, authTime }));
    const { res, code } = await getAuthorizationCode(server, { scope: 'openid', extra });
    assert.equal(code ?? null, null, `authTime ${authTime}`);
    assert.equal(res.status, 500);
    assert.equal(JSON.parse(res.body).error, 'server_error');
  }
});

test('a fresh-enough authTime passes max_age, an older one is login_required', async () => {
  const fresh = oidcServer(() => ({ subject: 'user-1', consent: true, authTime: NOW() - 2 })).server;
  assert.ok((await getAuthorizationCode(fresh, { scope: 'openid', extra: { max_age: '5' } })).code);
  const stale = oidcServer(() => ({ subject: 'user-1', consent: true, authTime: NOW() - 10 })).server;
  const { res } = await getAuthorizationCode(stale, { scope: 'openid', extra: { max_age: '5' } });
  assert.equal(errorOf(res), 'login_required');
});

test('prompt=none with a hook that asks for interaction answers interaction_required', async () => {
  const { server } = oidcServer(() => ({ response: { status: 302, headers: { location: `${ISSUER}/login` } } }));
  const { res } = await getAuthorizationCode(server, { scope: 'openid', extra: { prompt: 'none' } });
  assert.equal(res.status, 302);
  assert.ok(res.headers.location.startsWith('https://app.example.com/cb'));
  assert.equal(errorOf(res), 'interaction_required');

  const { res: login } = await getAuthorizationCode(server, { scope: 'openid' });
  assert.equal(login.headers.location, `${ISSUER}/login`);
});

test('oidc.idToken accepts a ready signer, such as the one an OpenID Provider add-on exposes', async () => {
  const { createIdTokenSigner } = await import('../src/server/index.js');
  const idKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const signer = createIdTokenSigner({ signingKey: idKp.privateKey, alg: 'ES256' });
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['authorization_code'],
        scope: ['read', 'openid'],
      },
    ],
    authenticateUser: () => ({ subject: 'user-1', consent: true }),
    jwksUri: `${ISSUER}/jwks`,
    oidc: { idToken: signer },
  });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'openid read' });
  const tokens = await exchange(server, { code, pkce, redirectUri });
  const { payload } = await jwtVerify(tokens.id_token, idKp.publicKey, {
    alg: ['ES256'],
    issuer: ISSUER,
    audience: 'app',
  });
  assert.equal(payload.sub, 'user-1');

  for (const idToken of [
    { alg: 'HS256', sign: signer.sign },
    { alg: 'ES256', sign: 'nope' },
  ]) {
    assert.throws(
      () => buildServer({ jwksUri: `${ISSUER}/jwks`, oidc: { idToken } }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  }
});
