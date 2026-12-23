/**
 * Token lifecycle on the authorization server: access-token revocation
 * (RFC 7009 / RFC 6749 §4.1.2), the atomic authorization-code redemption
 * marker, and refresh / code / device secrets kept only as digests at rest.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { buildServer, getAuthorizationCode, assertionClient, get, form, post, body, ISSUER } from './helpers/server.js';

const CREDS = { client_id: 'app', client_secret: 's3cret-value-strong' };

async function redeemCode(server, { code, pkce, redirectUri }, verifier = pkce.codeVerifier) {
  return server.token(
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier,
      ...CREDS,
    }),
  );
}

const introspect = (server, token) => server.introspect(post({ token, ...CREDS })).then(body);

async function issue(server) {
  const flow = await getAuthorizationCode(server, { scope: 'read' });
  return { flow, tokens: body(await redeemCode(server, flow)) };
}

// ACCESS-TOKEN REVOCATION

test('revoking an access token makes it inactive at /introspect', async () => {
  const { server } = buildServer();
  const { tokens } = await issue(server);
  assert.equal((await introspect(server, tokens.access_token)).active, true);

  const res = await server.revoke(post({ token: tokens.access_token, token_type_hint: 'access_token', ...CREDS }));
  assert.equal(res.status, 200);
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

test('a client cannot revoke another client access token', async () => {
  const other = {
    clientId: 'other',
    clientSecret: 'other-secret-value-strong',
    tokenEndpointAuthMethod: 'client_secret_post',
    redirectUris: ['https://other.example.com/cb'],
  };
  const app = {
    clientId: 'app',
    clientSecret: 's3cret-value-strong',
    tokenEndpointAuthMethod: 'client_secret_post',
    redirectUris: ['https://app.example.com/cb'],
    grantTypes: ['authorization_code', 'refresh_token'],
    scope: ['read'],
  };
  const { server } = buildServer({ clients: [app, other] });
  const { tokens } = await issue(server);
  await server.revoke(
    post({ token: tokens.access_token, client_id: 'other', client_secret: 'other-secret-value-strong' }),
  );
  assert.equal((await introspect(server, tokens.access_token)).active, true);
});

test('code replay deactivates the access token the first redemption issued', async () => {
  const { server } = buildServer();
  const { flow, tokens } = await issue(server);
  assert.equal(body(await redeemCode(server, flow)).error, 'invalid_grant');
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

test('revoking the refresh token deactivates the access tokens of its family', async () => {
  const { server } = buildServer();
  const { tokens } = await issue(server);
  await server.revoke(post({ token: tokens.refresh_token, ...CREDS }));
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

test('refresh-token reuse deactivates the access tokens of the family', async () => {
  const { server } = buildServer();
  const { tokens } = await issue(server);
  const refresh = rt => server.token(post({ grant_type: 'refresh_token', refresh_token: rt, ...CREDS }));
  const next = body(await refresh(tokens.refresh_token));
  assert.equal((await introspect(server, next.access_token)).active, true);
  assert.equal(body(await refresh(tokens.refresh_token)).error, 'invalid_grant');
  assert.equal((await introspect(server, next.access_token)).active, false);
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

test('a custom stores.revocation is used, and must implement revoke / isRevoked', async () => {
  assert.throws(() => buildServer({ stores: { revocation: {} } }), /stores\.revocation/);
  const seen = new Map();
  const revocation = {
    revoke: (key, ttlMs) => {
      assert.ok(ttlMs > 0);
      seen.set(key, true);
    },
    isRevoked: key => seen.has(key),
  };
  const { server } = buildServer({ stores: { revocation } });
  const { tokens } = await issue(server);
  await server.revoke(post({ token: tokens.access_token, ...CREDS }));
  assert.equal(seen.size, 1);
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

// ATOMIC CODE REDEMPTION

test('a failed redemption (wrong verifier) burns the code and a replay still revokes', async () => {
  const { server } = buildServer();
  const flow = await getAuthorizationCode(server, { scope: 'read' });
  const bad = await redeemCode(server, flow, 'x'.repeat(43));
  assert.equal(body(bad).error, 'invalid_grant');
  const again = await redeemCode(server, flow);
  assert.equal(body(again).error, 'invalid_grant');
  assert.match(body(again).error_description, /already been used/);
});

test('a store with redeem() is used for single-use redemption', async () => {
  const { createAuthCodeStore } = await import('../src/server/stores.js');
  const inner = createAuthCodeStore();
  let redeems = 0;
  const authCode = {
    ...inner,
    consume() {
      throw new Error('consume must not be called when redeem exists');
    },
    redeem(code) {
      redeems += 1;
      return inner.redeem(code);
    },
  };
  const { server } = buildServer({ stores: { authCode, revocation: createRevocationStore() } });
  const { tokens } = await issue(server);
  assert.ok(tokens.access_token);
  assert.equal(redeems, 1);
});

test('concurrent redemption of one code mints exactly one token set', async () => {
  const { server } = buildServer();
  const flow = await getAuthorizationCode(server, { scope: 'read' });
  const results = await Promise.all([redeemCode(server, flow), redeemCode(server, flow), redeemCode(server, flow)]);
  assert.equal(results.filter(r => r.status === 200).length, 1);
});

// DIGESTS AT REST

import { createHash } from 'node:crypto';
import {
  createAuthCodeStore,
  createRefreshStore,
  createDeviceStore,
  createRevocationStore,
} from '../src/server/stores.js';

const digest = value => createHash('sha256').update(value).digest('base64url');

/** Wrap a store so every string argument / record field it sees is logged. */
function spy(store, log) {
  return new Proxy(store, {
    get(target, prop) {
      const fn = target[prop];
      if (typeof fn !== 'function') {
        return fn;
      }
      return (...args) => {
        log.push(JSON.stringify(args));
        return fn.apply(target, args);
      };
    },
  });
}

test('authorization code and refresh token reach the stores only as digests', async () => {
  const log = [];
  const { server } = buildServer({
    stores: {
      authCode: spy(createAuthCodeStore(), log),
      refresh: spy(createRefreshStore(), log),
      revocation: createRevocationStore(),
    },
  });
  const flow = await getAuthorizationCode(server, { scope: 'read' });
  const tokens = body(await redeemCode(server, flow));
  const refreshed = body(
    await server.token(post({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, ...CREDS })),
  );

  const seen = log.join('\n');
  for (const secret of [flow.code, tokens.refresh_token, refreshed.refresh_token]) {
    assert.ok(secret);
    assert.equal(seen.includes(secret), false, 'a raw secret reached a store');
  }
  assert.ok(seen.includes(digest(flow.code)));
  assert.ok(seen.includes(digest(tokens.refresh_token)));
  // The rotation still works end to end.
  assert.ok(refreshed.access_token);
});

test('device_code reaches the store only as a digest, and the flow still completes', async () => {
  const log = [];
  const { server } = buildServer({
    grants: ['urn:ietf:params:oauth:grant-type:device_code'],
    clients: [
      {
        clientId: 'tv',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://tv.example.com/cb'],
        grantTypes: ['urn:ietf:params:oauth:grant-type:device_code'],
        scope: ['read'],
      },
    ],
    stores: { device: spy(createDeviceStore(), log) },
  });
  const started = body(
    await server.deviceAuthorization(post({ client_id: 'tv', client_secret: 's3cret-value-strong', scope: 'read' })),
  );
  assert.equal(log.join('\n').includes(started.device_code), false);
  assert.ok(log.join('\n').includes(digest(started.device_code)));

  await server.device.approve(started.user_code, { subject: 'user-1' }, { key: 'test' });
  const grant = () =>
    server.token(
      post({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        device_code: started.device_code,
        client_id: 'tv',
        client_secret: 's3cret-value-strong',
      }),
    );
  const res = await grant();
  assert.equal(res.status, 200);
});

// INTERACTION BEFORE CONSUMPTION

const PKCE = {
  redirect_uri: 'https://app.example.com/cb',
  response_type: 'code',
  code_challenge: 'a'.repeat(43),
  code_challenge_method: 'S256',
};
const LOGIN = { status: 302, headers: { location: 'https://as.example.com/login' }, body: '' };

/** authenticateUser that asks for a login the first `n` times, then allows. */
function loginFirst(n) {
  let calls = 0;
  return () => (calls++ < n ? { response: LOGIN } : { subject: 'user-1', consent: true });
}

test('a PAR request_uri survives a login round-trip and is spent by the final decision', async () => {
  const { server } = buildServer({ authenticateUser: loginFirst(1) });
  const pushed = body(await server.par(post({ ...CREDS, ...PKCE })));
  const visit = () => server.authorize(get('/authorize', { client_id: 'app', request_uri: pushed.request_uri }));

  const first = await visit();
  assert.equal(first.headers.location, LOGIN.headers.location);
  const second = await visit();
  assert.ok(new URL(second.headers.location).searchParams.get('code'));
  // Spent now: a third use is refused.
  assert.equal(body(await visit()).error, 'invalid_request');
});

test('a denied PAR request also spends the request_uri', async () => {
  const { server } = buildServer({ authenticateUser: () => null });
  const pushed = body(await server.par(post({ ...CREDS, ...PKCE })));
  const visit = () => server.authorize(get('/authorize', { client_id: 'app', request_uri: pushed.request_uri }));
  assert.equal(new URL((await visit()).headers.location).searchParams.get('error'), 'access_denied');
  assert.equal(body(await visit()).error, 'invalid_request');
});

test('a request object jti survives a login round-trip and is spent by the final decision', async () => {
  const client = await assertionClient('jarapp');
  const { server } = buildServer({
    clients: [
      {
        clientId: 'jarapp',
        tokenEndpointAuthMethod: 'none',
        jwks: { keys: [client.jwk] },
        redirectUris: ['https://app/cb'],
      },
    ],
    authenticateUser: loginFirst(1),
  });
  const requestObject = await jwtSign(
    {
      client_id: 'jarapp',
      redirect_uri: 'https://app/cb',
      response_type: 'code',
      code_challenge: 'a'.repeat(43),
      code_challenge_method: 'S256',
      aud: ISSUER,
      jti: 'jar-1',
      exp: Math.floor(Date.now() / 1000) + 60,
    },
    client.kp.privateKey,
    { alg: 'ES256', header: { kid: 'k1', typ: 'oauth-authz-req+jwt' } },
  );
  const visit = () =>
    server.authorize({ method: 'GET', url: `/authorize?${form({ client_id: 'jarapp', request: requestObject })}` });

  assert.equal((await visit()).headers.location, LOGIN.headers.location);
  assert.ok(new URL((await visit()).headers.location).searchParams.get('code'));
  assert.match(body(await visit()).error_description, /replay/);
});
