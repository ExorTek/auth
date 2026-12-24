/**
 * Every access token a grant hands out belongs to the token family of that
 * grant, so revoking the refresh token (or detecting its reuse) deactivates
 * the access tokens too: the device grant's first access token, and access
 * tokens obtained by exchanging one of the family's tokens (RFC 8693).
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { verify as jwtVerify } from '@exortek/jwt';
import { generateKeyPair } from '@exortek/paseto';

import { pasetoIssuer } from '../src/server/index.js';
import { buildServer, getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';

const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const APP = { client_id: 'app', client_secret: 's3cret-value-strong' };
const RS = { client_id: 'rs', client_secret: 'rs-secret-value-strong' };

const introspect = async (server, token, hint = 'access_token', caller = APP) =>
  body(await server.introspect(post({ ...caller, token, token_type_hint: hint })));

test('device grant: revoking the refresh token deactivates the first access token', async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'tv',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: [DEVICE, 'refresh_token'],
        scope: ['read'],
      },
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['authorization_code', 'refresh_token'],
      },
    ],
    grants: [DEVICE, 'refresh_token', 'authorization_code'],
    device: { interval: 0 },
    introspection: { allowCrossClient: true },
  });
  const da = body(await server.deviceAuthorization(post({ client_id: 'tv', scope: 'read' })));
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
  const tokens = body(await server.token(post({ grant_type: DEVICE, device_code: da.device_code, client_id: 'tv' })));
  assert.equal((await introspect(server, tokens.access_token)).active, true);

  assert.equal((await server.revoke(post({ client_id: 'tv', token: tokens.refresh_token }))).status, 200);
  assert.equal((await introspect(server, tokens.access_token)).active, false);
});

test('token exchange: the exchanged token goes inactive with the family it came from', async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['authorization_code', 'refresh_token', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['authorization_code', 'refresh_token', EXCHANGE],
  });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'read' });
  const tokens = body(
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
  const exchange = subjectToken =>
    server.token(
      post({ ...APP, grant_type: EXCHANGE, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TYPE }),
    );
  const exchanged = body(await exchange(tokens.access_token));
  const chained = body(await exchange(exchanged.access_token));
  const exchangedClaims = JSON.parse(Buffer.from(exchanged.access_token.split('.')[1], 'base64url').toString());
  const chainedClaims = JSON.parse(Buffer.from(chained.access_token.split('.')[1], 'base64url').toString());
  assert.equal(typeof exchangedClaims.fid, 'string');
  assert.equal(exchangedClaims.pjti, undefined);
  assert.equal(chainedClaims.fid, exchangedClaims.fid);
  assert.equal(chainedClaims.pjti, undefined);
  assert.equal((await introspect(server, exchanged.access_token)).active, true);
  assert.equal((await introspect(server, chained.access_token)).active, true);

  assert.equal((await server.revoke(post({ ...APP, token: tokens.refresh_token }))).status, 200);
  assert.equal((await introspect(server, exchanged.access_token)).active, false);
  assert.equal((await introspect(server, chained.access_token)).active, false);
  const again = await exchange(exchanged.access_token);
  assert.equal(again.status, 400);
  assert.equal(body(again).error, 'invalid_grant');
});

test('token exchange (client_credentials): revoking the subject token deactivates the derived JWT token', async () => {
  const { server, asKp } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
      {
        clientId: 'rs',
        clientSecret: 'rs-secret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://rs.example.com/cb'],
        grantTypes: ['client_credentials'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
    tokenExchange: { audiences: ['https://rs.example.com'] },
    resources: ['https://rs.example.com'],
    introspection: { allowCrossClient: true },
  });

  const subject = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const subjectPayload = (await jwtVerify(subject.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER }))
    .payload;
  assert.equal(subjectPayload.fid, undefined);
  assert.equal(typeof subjectPayload.jti, 'string');

  const exchange = subjectToken =>
    server.token(
      post({
        ...APP,
        grant_type: EXCHANGE,
        subject_token: subjectToken,
        subject_token_type: ACCESS_TOKEN_TYPE,
        resource: 'https://rs.example.com',
      }),
    );

  const derived = body(await exchange(subject.access_token));
  const derivedPayload = (await jwtVerify(derived.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER }))
    .payload;
  assert.equal(derivedPayload.fid, undefined);
  assert.equal(derivedPayload.pjti, subjectPayload.jti);
  assert.equal((await introspect(server, derived.access_token)).active, true);
  assert.equal((await introspect(server, derived.access_token, 'access_token', RS)).active, true);

  assert.equal((await server.revoke(post({ ...APP, token: subject.access_token }))).status, 200);
  // Both client and resource-server introspection now report inactive, and further exchange is refused.
  assert.equal((await introspect(server, derived.access_token)).active, false);
  assert.equal((await introspect(server, derived.access_token, 'access_token', RS)).active, false);
  const again = await exchange(derived.access_token);
  assert.equal(again.status, 400);
  assert.equal(body(again).error, 'invalid_grant');
});

test('a custom revocation store without isAnyRevoked still deactivates a derived token', async () => {
  const denied = new Map();
  let calls = 0;
  const revocation = {
    revoke: (key, ttlMs) => void denied.set(key, Date.now() + ttlMs),
    isRevoked: key => (calls++, (denied.get(key) ?? 0) > Date.now()),
  };
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
    tokenExchange: { audiences: ['https://rs.example.com'] },
    resources: ['https://rs.example.com'],
    stores: { revocation },
  });

  const subject = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const derived = body(
    await server.token(
      post({
        ...APP,
        grant_type: EXCHANGE,
        subject_token: subject.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        resource: 'https://rs.example.com',
      }),
    ),
  );
  assert.equal((await introspect(server, derived.access_token)).active, true);
  assert.equal((await server.revoke(post({ ...APP, token: subject.access_token }))).status, 200);
  assert.equal((await introspect(server, derived.access_token)).active, false);
  assert.ok(calls > 0);
});

test('token exchange (chain without fid): carries nearest revocable ancestor (one level)', async () => {
  const { server, asKp } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
  });

  const root = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const exchange = subjectToken =>
    server.token(
      post({ ...APP, grant_type: EXCHANGE, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TYPE }),
    );
  const first = body(await exchange(root.access_token));
  const second = body(await exchange(first.access_token));

  const rootPayload = (await jwtVerify(root.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER })).payload;
  const firstPayload = (await jwtVerify(first.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER }))
    .payload;
  const secondPayload = (await jwtVerify(second.access_token, asKp.publicKey, { alg: ['ES256'], issuer: ISSUER }))
    .payload;

  assert.equal(firstPayload.pjti, rootPayload.jti);
  assert.equal(secondPayload.pjti, firstPayload.jti);
  assert.equal(typeof secondPayload.pjti, 'string');

  // Revoking the immediate parent (first) deactivates the derived child (second).
  assert.equal((await server.revoke(post({ ...APP, token: first.access_token }))).status, 200);
  assert.equal((await introspect(server, first.access_token)).active, false);
  assert.equal((await introspect(server, second.access_token)).active, false);
  assert.equal((await introspect(server, root.access_token)).active, true);
  assert.equal(body(await exchange(second.access_token)).error, 'invalid_grant');
});

test('token exchange (PASETO): revoking a familyless subject token deactivates the derived token', async () => {
  const { secretKey, publicKey } = generateKeyPair();
  const { server } = buildServer({
    tokens: pasetoIssuer({ secretKey, publicKey }),
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
  });

  const subject = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const exchange = subjectToken =>
    server.token(
      post({ ...APP, grant_type: EXCHANGE, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TYPE }),
    );
  const derived = body(await exchange(subject.access_token));
  assert.equal((await introspect(server, derived.access_token)).active, true);

  assert.equal((await server.revoke(post({ ...APP, token: subject.access_token }))).status, 200);
  assert.equal((await introspect(server, derived.access_token)).active, false);
  assert.equal(body(await exchange(derived.access_token)).error, 'invalid_grant');
});

test('token exchange (opaque issuer): revoking a familyless subject token deactivates the derived token', async () => {
  const records = new Map();
  let seq = 0;
  const opaqueIssuer = {
    async issue(grant, ctx) {
      const jti = `opaque-jti-${++seq}`;
      const token = `opaque-tok-${seq}`;
      const now = Math.floor(Date.now() / 1000);
      records.set(token, {
        ...(grant.extra ?? {}),
        iss: ctx.issuer,
        sub: grant.subject,
        client_id: grant.clientId,
        aud: grant.audience ?? grant.clientId,
        scope: Array.isArray(grant.scope) ? grant.scope.join(' ') : undefined,
        iat: now,
        exp: now + 600,
        jti,
      });
      return { accessToken: token, tokenType: 'Bearer', expiresIn: 600, jti };
    },
    async introspect(token) {
      const claims = records.get(token);
      return claims ? { active: true, claims } : { active: false };
    },
  };

  const { server } = buildServer({
    tokens: opaqueIssuer,
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
  });

  const subject = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const exchange = subjectToken =>
    server.token(
      post({ ...APP, grant_type: EXCHANGE, subject_token: subjectToken, subject_token_type: ACCESS_TOKEN_TYPE }),
    );
  const derived = body(await exchange(subject.access_token));
  assert.equal((await introspect(server, derived.access_token)).active, true);

  assert.equal((await server.revoke(post({ ...APP, token: subject.access_token }))).status, 200);
  assert.equal((await introspect(server, derived.access_token)).active, false);
  assert.equal(body(await exchange(derived.access_token)).error, 'invalid_grant');
});

test('token exchange refuses a requested_token_type it cannot issue and an actor_token', async () => {
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials', EXCHANGE],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials', EXCHANGE],
  });
  const subject = body(await server.token(post({ ...APP, grant_type: 'client_credentials', scope: 'read' })));
  const exchange = extra =>
    server.token(
      post({
        ...APP,
        grant_type: EXCHANGE,
        subject_token: subject.access_token,
        subject_token_type: ACCESS_TOKEN_TYPE,
        ...extra,
      }),
    );
  for (const extra of [
    { requested_token_type: 'urn:ietf:params:oauth:token-type:refresh_token' },
    { actor_token: subject.access_token, actor_token_type: ACCESS_TOKEN_TYPE },
  ]) {
    const res = await exchange(extra);
    assert.equal(res.status, 400, JSON.stringify(extra));
    assert.equal(body(res).error, 'invalid_request');
  }
  assert.equal((await exchange({ requested_token_type: ACCESS_TOKEN_TYPE })).status, 200);
});
