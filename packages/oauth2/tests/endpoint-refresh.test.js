/**
 * A discovered provider follows its discovery document: when the cached
 * document expires and the issuer has moved an endpoint, the next login
 * uses the new one, without a restart.
 */
import assert from 'node:assert/strict';
import { test, after } from 'node:test';

import { createOAuth, defineProvider, ErrorCode } from '../src/index.js';
import { _clearDiscoveryCache } from '../src/internal/discovery.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

const CLIENT_ID = 'client-abc';
const signer = await makeSigner();
const holder = {};
const discovery = {};
const tokenCalls = [];
const as = await startStubAS({
  publicJwks: [signer.publicJwk],
  extraDiscovery: discovery,
  token: body => {
    tokenCalls.push(body.get('code'));
    return { access_token: 'at', token_type: 'Bearer', id_token: holder.idToken };
  },
  userinfo: () => ({ sub: 'user-1' }),
});
after(() => as.close());

const oauth = createOAuth({
  baseUrl: 'https://app.test',
  callback: '/auth/{provider}/callback',
  providers: [defineProvider({ id: 'idp', kind: 'oidc', discover: true, issuer: as.issuer })({ clientId: CLIENT_ID })],
});

async function login() {
  const { session } = await oauth.authorize('idp');
  const flow = JSON.parse(Buffer.from(session, 'base64url').toString());
  holder.idToken = await signer.mint(
    { iss: as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: flow.nonce },
    { expiresIn: '5m' },
  );
  return oauth.callback('idp', { code: 'c', state: flow.state }, { session });
}

test('a moved endpoint is picked up once the discovery document expires', async () => {
  const { user } = await login();
  assert.equal(user.sub, 'user-1');

  // The issuer moves its key set; while the cached document lives the old
  // URI is still used.
  discovery.jwks_uri = `${as.base}/keys-moved`;
  assert.equal((await login()).user.sub, 'user-1');

  _clearDiscoveryCache(); // the 24 h discovery TTL has passed
  await assert.rejects(login(), { code: ErrorCode.NETWORK_ERROR });

  delete discovery.jwks_uri;
  _clearDiscoveryCache();
  assert.equal((await login()).user.sub, 'user-1');
});
