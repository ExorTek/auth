/**
 * refresh_token grant: what a rotation carries over, and the checks that run
 * before reuse detection may burn a family.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { verify as jwtVerify } from '@exortek/jwt';

import { buildServer, getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';
import { createRefreshStore, createRevocationStore } from '../src/server/stores.js';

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

test('an expired record returned by a custom store is refused', async () => {
  const inner = createRefreshStore({ sweepIntervalMs: 3_600_000 });
  const store = {
    ...inner,
    // A store that leaves expiry to the caller.
    async get(token) {
      const record = await inner.get(token);
      return record && { ...record, expiresAt: Date.now() - 1000 };
    },
  };
  const { server } = buildServer({ stores: { refresh: store, revocation: createRevocationStore() } });
  const tokens = await codeTokens(server);
  const res = await refresh(server, tokens.refresh_token);
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_grant');
});

test("another client presenting a rotated token does not burn the owner's family", async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['authorization_code', 'refresh_token'],
      },
      {
        clientId: 'spa',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://spa.example.com/cb'],
        grantTypes: ['authorization_code', 'refresh_token'],
      },
    ],
  });
  const first = await codeTokens(server);
  const second = body(await refresh(server, first.refresh_token));

  const foreign = await refresh(server, first.refresh_token, { client_id: 'spa' });
  assert.equal(foreign.status, 400);
  assert.equal(body(foreign).error, 'invalid_grant');

  const own = await refresh(server, second.refresh_token);
  assert.equal(own.status, 200);
});

test('the memory refresh store refuses a new token past maxKeys live records', async () => {
  const { createRefreshStore } = await import('../src/server/stores.js');
  const { STORE_FULL } = await import('@exortek/shared/bounded-map');
  const store = createRefreshStore({ maxKeys: 2 });
  const record = token => ({
    token,
    familyId: 'f',
    clientId: 'app',
    subject: 'u',
    scope: [],
    expiresAt: Date.now() + 60_000,
  });
  await store.save(record('t1'));
  await store.save(record('t2'));
  await assert.rejects(store.save(record('t3')), err => err.code === STORE_FULL);
  await assert.rejects(store.rotate('t1', record('t4')), err => err.code === STORE_FULL);
  // The refused rotation left the presented token unused, so a retry works.
  assert.notEqual((await store.get('t1')).used, true);

  // Expired records make room.
  const roomy = createRefreshStore({ maxKeys: 1 });
  await roomy.save({ ...record('old'), expiresAt: Date.now() - 1 });
  await roomy.save(record('new'));
  assert.ok(await roomy.get('new'));
});
