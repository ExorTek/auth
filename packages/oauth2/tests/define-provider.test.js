import assert from 'node:assert/strict';
import { test } from 'node:test';

import { defineProvider, mapStandardClaims } from '../src/index.js';

const endpoints = {
  authorizationEndpoint: 'https://op.example/authorize',
  tokenEndpoint: 'https://op.example/token',
};

test('an oidc provider without mapUser uses the standard claims', () => {
  const provider = defineProvider({ id: 'acme', kind: 'oidc', issuer: 'https://op.example', ...endpoints })({
    clientId: 'id',
  });
  assert.equal(provider.def.mapUser, mapStandardClaims);
});

test('a plain oauth2 provider still requires mapUser', () => {
  assert.throws(() => defineProvider({ id: 'acme', kind: 'oauth2', ...endpoints }), { code: 'INVALID_ARGUMENT' });
});

test('a definition may be a function of the app options', () => {
  const preset = defineProvider(({ host = 'op.example' }) => ({
    id: 'acme',
    kind: 'oauth2',
    authorizationEndpoint: `https://${host}/authorize`,
    tokenEndpoint: `https://${host}/token`,
    mapUser: raw => ({ sub: String(raw.id) }),
  }));
  const provider = preset({ clientId: 'id', host: 'tenant.example', id: 'acme-2' });
  assert.equal(provider.id, 'acme-2');
  assert.equal(provider.def.tokenEndpoint, 'https://tenant.example/token');
  assert.equal(preset({ clientId: 'id' }).def.tokenEndpoint, 'https://op.example/token');
});

test('a function definition is validated when the factory is called', () => {
  const preset = defineProvider(() => ({ id: 'acme', kind: 'oidc', ...endpoints }));
  assert.throws(() => preset({ clientId: 'id' }), { code: 'INVALID_ARGUMENT', message: /requires an issuer/ });
});
