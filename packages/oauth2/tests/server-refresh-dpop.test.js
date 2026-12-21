/**
 * RFC 9449 §8: a refresh token is bound to the DPoP key only for public
 * clients. A confidential client already proves itself at the token endpoint,
 * so its refresh token carries no key binding and the new access token is
 * bound to whichever key signs the refresh request.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, getAuthorizationCode, dpopClient, post, body, ISSUER } from './helpers/server.js';

const HTU = `${ISSUER}/token`;
const SECRET = { client_id: 'app', client_secret: 's3cret-value-strong' };

const confidential = {
  clientId: 'app',
  clientSecret: 's3cret-value-strong',
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://app.example.com/cb'],
  grantTypes: ['authorization_code', 'refresh_token'],
  scope: ['read'],
};
const publicClient = {
  clientId: 'spa',
  tokenEndpointAuthMethod: 'none',
  redirectUris: ['https://app.example.com/cb'],
  grantTypes: ['authorization_code', 'refresh_token'],
  scope: ['read'],
};

async function bootstrap(client, creds) {
  const { server } = buildServer({ clients: [client] });
  const dpop = await dpopClient();
  const flow = await getAuthorizationCode(server, { clientId: client.clientId, scope: 'read' });
  const res = await server.token(
    post(
      {
        grant_type: 'authorization_code',
        code: flow.code,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.pkce.codeVerifier,
        ...creds,
      },
      { DPoP: await dpop.proof('POST', HTU) },
    ),
  );
  const tokens = body(res);
  assert.equal(tokens.token_type, 'DPoP');
  assert.ok(tokens.refresh_token);
  return { server, dpop, tokens };
}

const refresh = async (server, creds, rt, dpop) =>
  server.token(
    post({ grant_type: 'refresh_token', refresh_token: rt, ...creds }, { DPoP: await dpop.proof('POST', HTU) }),
  );

test('confidential client: refresh may move to a new DPoP key', async () => {
  const { server, tokens } = await bootstrap(confidential, SECRET);
  const other = await dpopClient();
  const res = await refresh(server, SECRET, tokens.refresh_token, other);
  assert.equal(res.status, 200);
  const next = body(res);
  assert.equal(next.token_type, 'DPoP');
  const claims = JSON.parse(Buffer.from(next.access_token.split('.')[1], 'base64url'));
  assert.equal(claims.cnf.jkt, other.jkt);
});

test('public client: refresh stays bound to the original DPoP key', async () => {
  const { server, dpop, tokens } = await bootstrap(publicClient, { client_id: 'spa' });
  const creds = { client_id: 'spa' };
  const other = await dpopClient();
  const bad = await refresh(server, creds, tokens.refresh_token, other);
  assert.equal(body(bad).error, 'invalid_grant');
  // Wrong key must not burn the token: the right key still works.
  const ok = await refresh(server, creds, tokens.refresh_token, dpop);
  assert.equal(ok.status, 200);
});

test('introspecting a refresh token reports its expiry', async () => {
  const { server } = buildServer({ clients: [confidential] });
  const flow = await getAuthorizationCode(server, { scope: 'read' });
  const tokens = body(
    await server.token(
      post({
        grant_type: 'authorization_code',
        code: flow.code,
        redirect_uri: flow.redirectUri,
        code_verifier: flow.pkce.codeVerifier,
        ...SECRET,
      }),
    ),
  );
  const info = body(await server.introspect(post({ token: tokens.refresh_token, ...SECRET })));
  assert.equal(info.active, true);
  assert.equal(info.token_type, 'refresh_token');
  const now = Math.floor(Date.now() / 1000);
  assert.ok(Number.isInteger(info.exp) && info.exp > now, 'exp is a future NumericDate in seconds');
});
