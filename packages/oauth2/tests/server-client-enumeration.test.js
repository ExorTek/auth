/**
 * Client enumeration: no response may tell an unauthenticated caller whether a
 * client id is registered, or how. Each case sends the same request twice —
 * once for a registered client, once for an unknown id — and requires
 * byte-identical status, headers and body.
 */
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { authenticateClient } from '../src/server/security/client-auth.js';
import { parseRequestObject } from '../src/server/security/jar-jarm.js';
import { normalizeRequest } from '../src/server/request.js';
import { assertionClient, buildServer, form, get, post, ISSUER } from './helpers/server.js';

const ASSERTION_TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
const SECRET = 's3cret-value-strong-and-long-enough';
const UNKNOWN = 'nope';
const ENDPOINTS = ['token', 'par', 'introspect', 'revoke', 'deviceAuthorization'];

const signer = await assertionClient('signer');
const stranger = generateKeyPairSync('ec', { namedCurve: 'P-256' });

const registered = (clientId, extra) => ({
  clientId,
  redirectUris: ['https://app.example.com/cb'],
  grantTypes: ['client_credentials'],
  scope: ['read'],
  ...extra,
});

const CLIENTS = [
  registered('public', { tokenEndpointAuthMethod: 'none', jwks: { keys: [signer.jwk] } }),
  registered('basic', { tokenEndpointAuthMethod: 'client_secret_basic', clientSecret: SECRET }),
  registered('post', { tokenEndpointAuthMethod: 'client_secret_post', clientSecret: SECRET }),
  registered('hmac', { tokenEndpointAuthMethod: 'client_secret_jwt', clientSecret: SECRET }),
  registered('pk', { tokenEndpointAuthMethod: 'private_key_jwt', jwks: { keys: [signer.jwk] } }),
  registered('pk-down', {
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwksUri: 'https://keys.invalid./jwks.json',
  }),
  registered('pki', { tokenEndpointAuthMethod: 'tls_client_auth', tlsClientAuthSubjectDn: 'CN=pki' }),
  registered('self', { tokenEndpointAuthMethod: 'self_signed_tls_client_auth', certificateThumbprint: 'x'.repeat(43) }),
];

const now = () => Math.floor(Date.now() / 1000);
const basic = (id, secret) => ({ authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}` });

function assertionFor(id, { alg = 'ES256', key = stranger.privateKey, kid = 'k1', claims = {} } = {}) {
  return jwtSign({ iss: id, sub: id, aud: ISSUER, jti: `j-${Math.random()}`, exp: now() + 60, ...claims }, key, {
    alg,
    header: { kid },
  });
}

const asserted = async (id, options) =>
  post({
    client_assertion_type: ASSERTION_TYPE,
    client_assertion: await assertionFor(id, options),
    token: 'x',
    grant_type: 'client_credentials',
  });

const credentials = (id, extra = {}, headers = {}) =>
  post({ token: 'x', grant_type: 'client_credentials', client_id: id, ...extra }, headers);

const hmacKey = Buffer.from(SECRET, 'utf8');

// [label, registered client id, request builder]
const CASES = [
  ['public client presenting a secret', 'public', id => credentials(id, { client_secret: 'whatever' })],
  ['basic client without a secret', 'basic', id => credentials(id)],
  ['basic client presenting post', 'basic', id => credentials(id, { client_secret: SECRET })],
  [
    'post client presenting basic',
    'post',
    id => post({ token: 'x', grant_type: 'client_credentials' }, basic(id, SECRET)),
  ],
  ['private_key_jwt client presenting a secret', 'pk', id => credentials(id, { client_secret: 'whatever' })],
  ['client_secret_jwt client presenting a secret', 'hmac', id => credentials(id, { client_secret: SECRET })],
  ['secret client presenting an assertion', 'post', id => asserted(id)],
  ['mTLS client presenting an assertion', 'pki', id => asserted(id)],
  ['mTLS client without a certificate', 'pki', id => credentials(id)],
  [
    'mTLS client with an unverified chain',
    'pki',
    id => ({ ...credentials(id), clientCertificate: { subject: { CN: 'pki' } } }),
  ],
  [
    'mTLS client with the wrong subject',
    'pki',
    id => ({
      ...credentials(id),
      clientCertificate: { subject: { CN: 'other' } },
      clientCertificateAuthorized: true,
    }),
  ],
  [
    'self-signed mTLS client with the wrong certificate',
    'self',
    id => ({ ...credentials(id), clientCertificate: { raw: Buffer.from('cert') } }),
  ],
  ['self-signed mTLS client with no DER', 'self', id => ({ ...credentials(id), clientCertificate: {} })],
  ['private_key_jwt with a bad signature', 'pk', id => asserted(id)],
  ['private_key_jwt with HS256', 'pk', id => asserted(id, { alg: 'HS256', key: hmacKey })],
  ['private_key_jwt with an unknown kid', 'pk', id => asserted(id, { kid: 'other' })],
  ['private_key_jwt with unreachable keys', 'pk-down', id => asserted(id)],
  ['client_secret_jwt with ES256', 'hmac', id => asserted(id)],
  [
    'client_secret_jwt with a bad signature',
    'hmac',
    id => asserted(id, { alg: 'HS256', key: Buffer.from('z'.repeat(40)) }),
  ],
];

for (const [label, knownId, build] of CASES) {
  test(`unknown client is indistinguishable: ${label}`, async () => {
    const { server } = buildServer({ clients: CLIENTS });
    for (const endpoint of ENDPOINTS) {
      const unknown = await server[endpoint](await build(UNKNOWN));
      const known = await server[endpoint](await build(knownId));
      assert.equal(unknown.status, 401, endpoint);
      assert.deepEqual(known, unknown, endpoint);
      assert.deepEqual(JSON.parse(known.body), {
        error: 'invalid_client',
        error_description: 'invalid client credentials',
      });
    }
  });
}

test('introspect: a public client id answers like an unknown one', async () => {
  const { server } = buildServer({ clients: CLIENTS });
  const unknown = await server.introspect(credentials(UNKNOWN));
  const known = await server.introspect(credentials('public'));
  assert.deepEqual(known, unknown);
});

test('a malformed custom-registry record answers like an unknown client', async () => {
  const { server } = buildServer({
    clients: {
      getClient: async id => (id === 'broken' ? { clientId: id, tokenEndpointAuthMethod: 'client_secret_post' } : null),
    },
  });
  for (const endpoint of ENDPOINTS) {
    const unknown = await server[endpoint](credentials(UNKNOWN, { client_secret: SECRET }));
    const known = await server[endpoint](credentials('broken', { client_secret: SECRET }));
    assert.deepEqual(known, unknown, endpoint);
  }
});

test('a caller that proves possession of the key still gets the specific reason', async () => {
  const { server } = buildServer({ clients: CLIENTS });
  const res = await server.token(await asserted('pk', { key: signer.kp.privateKey, claims: { exp: undefined } }));
  assert.equal(JSON.parse(res.body).error_description, 'client_assertion must set exp');
});

test('the precise reason stays on err.detail', async () => {
  const { server } = buildServer({ clients: CLIENTS });
  await assert.rejects(authenticateClient(normalizeRequest(credentials('basic')), server._config), err => {
    assert.equal(err.message, 'invalid client credentials');
    assert.equal(err.detail, 'client must authenticate with client_secret_basic');
    return true;
  });
});

// REQUEST OBJECTS (RFC 9101)

const JAR_CLIENTS = [
  ...CLIENTS,
  registered('no-keys', { tokenEndpointAuthMethod: 'none' }),
  registered('two-keys', {
    tokenEndpointAuthMethod: 'none',
    jwks: { keys: [signer.jwk, { ...signer.jwk, kid: 'k2' }] },
  }),
];

const requestObject = (id, { alg = 'ES256', key = stranger.privateKey, header = { kid: 'k1' } } = {}) =>
  jwtSign({ client_id: id, iss: id, aud: ISSUER, exp: now() + 60 }, key, {
    alg,
    header: { typ: 'oauth-authz-req+jwt', ...header },
  });

const JAR_CASES = [
  ['bad signature', 'public', {}],
  ['unknown kid', 'public', { header: { kid: 'other' } }],
  ['no kid with several keys', 'two-keys', { header: {} }],
  ['client without keys', 'no-keys', {}],
  ['unreachable jwks_uri', 'pk-down', {}],
  ['unaccepted alg', 'public', { alg: 'HS256', key: hmacKey }],
];

for (const [label, knownId, options] of JAR_CASES) {
  test(`request object: an unknown client is indistinguishable: ${label}`, async () => {
    const { server } = buildServer({ clients: JAR_CLIENTS });
    const call = async id =>
      server.authorize({
        method: 'GET',
        url: `/authorize?${form({ client_id: id, request: await requestObject(id, options) })}`,
      });
    const unknown = await call(UNKNOWN);
    const known = await call(knownId);
    assert.equal(unknown.status, 400);
    assert.equal(unknown.headers['www-authenticate'], undefined);
    assert.deepEqual(known, unknown);
    assert.equal(JSON.parse(unknown.body).error, 'invalid_request');
  });
}

test('request object: the precise reason stays on err.detail', async () => {
  const { server } = buildServer({ clients: JAR_CLIENTS });
  await assert.rejects(parseRequestObject(await requestObject(UNKNOWN), UNKNOWN, server._config), err => {
    assert.equal(err.message, 'request object signature is invalid');
    assert.equal(err.detail, 'unknown client "nope"');
    return true;
  });
});

test('authorize: a plain unknown client still answers invalid_request', async () => {
  const { server } = buildServer({ clients: CLIENTS });
  const res = await server.authorize(get('/authorize', { client_id: UNKNOWN }));
  assert.equal(res.status, 400);
});
