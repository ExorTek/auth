/**
 * Authorization-server metadata is derived from the resolved configuration:
 * it advertises what the server does, nothing it cannot back.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';

import { buildServer, body, assertionClient, ISSUER } from './helpers/server.js';

const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';

const client = overrides => ({
  clientId: 'app',
  clientSecret: 's3cret-value-strong',
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://app.example.com/cb'],
  grantTypes: ['authorization_code'],
  scope: ['read'],
  ...overrides,
});

test('the device endpoint is advertised only when the device grant is enabled', () => {
  const off = body(buildServer({ grants: ['authorization_code'] }).server.metadata());
  assert.equal(off.device_authorization_endpoint, undefined);
  const on = body(buildServer({ grants: ['authorization_code', DEVICE] }).server.metadata());
  assert.equal(on.device_authorization_endpoint, `${ISSUER}/device_authorization`);
});

test('token_endpoint_auth_methods_supported lists only methods the registered clients use', () => {
  const { server } = buildServer({
    clients: [client(), client({ clientId: 'basic', tokenEndpointAuthMethod: 'client_secret_basic' })],
  });
  const doc = body(server.metadata());
  assert.deepEqual(doc.token_endpoint_auth_methods_supported.sort(), ['client_secret_basic', 'client_secret_post']);
  assert.deepEqual(doc.introspection_endpoint_auth_methods_supported.sort(), [
    'client_secret_basic',
    'client_secret_post',
  ]);
  assert.deepEqual(doc.revocation_endpoint_auth_methods_supported.sort(), [
    'client_secret_basic',
    'client_secret_post',
  ]);
});

test('dynamic registration advertises the methods a registrant may request', () => {
  const { server } = buildServer({
    registration: { initialAccessToken: 'iat-iat-iat-iat-iat-iat', allowedAuthMethods: ['none', 'private_key_jwt'] },
  });
  const methods = body(server.metadata()).token_endpoint_auth_methods_supported;
  assert.ok(methods.includes('none') && methods.includes('private_key_jwt'));
  assert.ok(!methods.includes('tls_client_auth'));
});

test('a custom client registry advertises every method', () => {
  const registry = { getClient: async () => undefined };
  const doc = body(buildServer({ clients: registry }).server.metadata());
  assert.ok(doc.token_endpoint_auth_methods_supported.includes('tls_client_auth'));
  assert.ok(doc.token_endpoint_auth_methods_supported.includes('private_key_jwt'));
});

test('metadata states what the server does with the request and claims parameters', () => {
  const doc = body(buildServer().server.metadata());
  assert.equal(doc.request_parameter_supported, true);
  assert.equal(doc.claims_parameter_supported, false);
});

test('authorization_details_types_supported follows the configured allowlist', () => {
  assert.equal(body(buildServer().server.metadata()).authorization_details_types_supported, undefined);
  const doc = body(buildServer({ authorizationDetailsTypes: ['payment_initiation'] }).server.metadata());
  assert.deepEqual(doc.authorization_details_types_supported, ['payment_initiation']);
});

test('metadataDocument() returns the same document as metadata()', () => {
  const { server } = buildServer();
  const first = server.metadataDocument();
  const second = server.metadataDocument();
  assert.notEqual(first, second);
  assert.deepEqual(first, second);
  assert.deepEqual(first, body(server.metadata()));
  // Each caller gets its own copy: changing one does not reach the next.
  first.issuer = 'https://mutated.example.com';
  first.grant_types_supported.push('implicit');
  assert.deepEqual(server.metadataDocument(), second);
  assert.deepEqual(server.metadataDocument(), body(server.metadata()));
});

test('an OpenID Provider without a jwksUri is refused at construction', () => {
  const idKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(
    () => buildServer({ oidc: { idToken: { signingKey: idKp.privateKey, alg: 'ES256' } } }),
    err => err.code === 'INVALID_ARGUMENT' && /jwksUri/.test(err.message),
  );
  const { server } = buildServer({
    jwksUri: `${ISSUER}/jwks`,
    oidc: { idToken: { signingKey: idKp.privateKey, alg: 'ES256' } },
  });
  assert.equal(body(server.metadata()).jwks_uri, `${ISSUER}/jwks`);
});

test('metadata advertises what the server enforces: client JWT algs, DPoP algs, request_uri, revocation by public clients', async () => {
  const pk = await assertionClient('pk');
  const { server } = buildServer({
    clients: [
      {
        clientId: 'pk',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwks: { keys: [pk.jwk] },
        redirectUris: ['https://a/cb'],
      },
      {
        clientId: 'hs',
        clientSecret: 'hs-secret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_jwt',
        redirectUris: ['https://b/cb'],
      },
      { clientId: 'spa', tokenEndpointAuthMethod: 'none', redirectUris: ['https://c/cb'] },
    ],
  });
  const doc = body(server.metadata());
  assert.ok(doc.token_endpoint_auth_signing_alg_values_supported.includes('ES384'));
  assert.ok(doc.token_endpoint_auth_signing_alg_values_supported.includes('HS256'));
  assert.ok(!doc.token_endpoint_auth_signing_alg_values_supported.includes('none'));
  assert.ok(doc.dpop_signing_alg_values_supported.includes('ES384'), 'every proof alg that is accepted');
  assert.equal(doc.request_uri_parameter_supported, false);
  assert.equal(doc.require_request_uri_registration, false);
  assert.ok(doc.revocation_endpoint_auth_methods_supported.includes('none'));
  assert.ok(!doc.introspection_endpoint_auth_methods_supported.includes('none'));

  const secretOnly = body(buildServer().server.metadata());
  assert.equal(secretOnly.token_endpoint_auth_signing_alg_values_supported, undefined);
  const restricted = body(buildServer({ security: { dpop: { algs: ['ES256'] } } }).server.metadata());
  assert.deepEqual(restricted.dpop_signing_alg_values_supported, ['ES256']);
});
