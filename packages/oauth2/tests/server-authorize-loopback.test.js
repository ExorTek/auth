/**
 * Authorization endpoint: loopback redirect URIs (RFC 8252 §7.3).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, getAuthorizationCode, post, body } from './helpers/server.js';

const CREDS = { client_id: 'app', client_secret: 's3cret-value-strong' };

function loopbackServer(redirectUris) {
  return buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris,
        grantTypes: ['authorization_code'],
        scope: ['read'],
      },
    ],
  });
}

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

test('an IPv4 loopback redirect URI matches on any port (RFC 8252 §7.3)', async () => {
  const { server } = loopbackServer(['http://127.0.0.1/cb']);
  const flow = await getAuthorizationCode(server, { redirectUri: 'http://127.0.0.1:53211/cb' });
  assert.ok(flow.code);
  // The presented URI is bound to the code and must repeat verbatim.
  const tok = await exchange(server, flow);
  assert.ok(tok.access_token);
});

test('an IPv6 loopback redirect URI matches on any port', async () => {
  const { server } = loopbackServer(['http://[::1]/cb']);
  const flow = await getAuthorizationCode(server, { redirectUri: 'http://[::1]:4000/cb' });
  assert.ok(flow.code);
});

test('loopback matching still pins path, scheme and host', async () => {
  const { server } = loopbackServer(['http://127.0.0.1/cb']);
  for (const uri of ['http://127.0.0.1:1/other', 'https://127.0.0.1:1/cb', 'http://127.0.0.2:1/cb']) {
    const { res } = await getAuthorizationCode(server, { redirectUri: uri });
    assert.equal(res.status, 400, uri);
  }
});

test('localhost and non-loopback hosts keep exact-port matching', async () => {
  const { server } = loopbackServer(['http://localhost/cb', 'https://app.example.com/cb']);
  for (const uri of ['http://localhost:3000/cb', 'https://app.example.com:8443/cb']) {
    const { res } = await getAuthorizationCode(server, { redirectUri: uri });
    assert.equal(res.status, 400, uri);
  }
});
