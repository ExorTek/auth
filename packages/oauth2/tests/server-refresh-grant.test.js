/**
 * refresh_token grant: what a rotation carries over.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { verify as jwtVerify } from '@exortek/jwt';

import { buildServer, getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';

const APP = { client_id: 'app', client_secret: 's3cret-value-strong' };

async function codeTokens(server, extra = {}) {
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { extra });
  return body(
    await server.token(
      post({
        ...APP,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        code_verifier: pkce.codeVerifier,
      }),
    ),
  );
}

const refresh = (server, token, auth = APP) =>
  server.token(post({ ...auth, grant_type: 'refresh_token', refresh_token: token }));

test('authorization_details stay in the access token across rotations (RFC 9396 §7)', async () => {
  const { server, asKp } = buildServer({ authorizationDetailsTypes: ['payment'] });
  const details = [{ type: 'payment', amount: 42 }];
  let tokens = await codeTokens(server, { authorization_details: JSON.stringify(details) });
  for (let i = 0; i < 2; i += 1) {
    tokens = body(await refresh(server, tokens.refresh_token));
    const { payload } = await jwtVerify(tokens.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER });
    assert.deepEqual(payload.authorization_details, details);
  }
});
