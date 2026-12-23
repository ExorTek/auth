import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildUserInfo } from '../src/internal/userinfo.js';

const stored = { name: 'Ada', email: 'ada@example.com', email_verified: true, phone_number: '+1', role: 'admin' };

test('only the claims of the granted scopes are released', () => {
  assert.deepEqual(buildUserInfo('u1', stored, ['openid', 'email']), {
    sub: 'u1',
    email: 'ada@example.com',
    email_verified: true,
  });
});

test('the claims policy narrows what a scope releases and never adds to it', () => {
  assert.deepEqual(buildUserInfo('u1', stored, ['profile', 'email'], ['email', 'role', 'phone_number']), {
    sub: 'u1',
    email: 'ada@example.com',
  });
});

test('sub comes from the token, not from the stored claims', () => {
  assert.deepEqual(buildUserInfo('u1', { sub: 'other' }, ['openid']), { sub: 'u1' });
});

test('userinfo answers a request without a token with a plain Bearer challenge that a browser may read', async () => {
  const { createProvider } = await import('../src/index.js');
  const { makeSigner } = await import('@exortek/shared/test-helpers/oidc-stub');
  const signer = await makeSigner();
  const provider = createProvider({
    issuer: 'https://auth.example.com',
    signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
    jwks: [signer.publicJwk],
    endpoints: { authorization: '/authorize', token: '/token' },
    grantTypes: ['authorization_code', 'refresh_token'],
    authMethods: ['client_secret_basic'],
    userinfo: { resolve: () => null, cors: ['https://spa.example.com'] },
  });
  const handler = provider.userinfoHandler();
  const res = await handler({ method: 'GET', headers: { origin: 'https://spa.example.com' } });
  assert.equal(res.status, 401);
  assert.equal(res.headers['www-authenticate'], 'Bearer');
  assert.match(res.headers['access-control-expose-headers'], /WWW-Authenticate/i);

  const bad = await handler({
    method: 'GET',
    headers: { authorization: 'Bearer nope', origin: 'https://spa.example.com' },
  });
  assert.match(bad.headers['www-authenticate'], /error="invalid_token"/);
  assert.match(bad.headers['access-control-expose-headers'], /WWW-Authenticate/i);
});
