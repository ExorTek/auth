// OIDC Core §6.1: request object claims are JSON values, so `max_age` is a
// number there and a string in a form-encoded request.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { assertionClient, body, buildServer, get, post, ISSUER } from './helpers/server.js';

const SECRET = 's3cret-value-strong';
const signer = await assertionClient('app');
const PARAMS = {
  redirect_uri: 'https://app.example.com/cb',
  response_type: 'code',
  scope: 'openid',
  state: 'st-1',
  code_challenge: 'a'.repeat(43),
  code_challenge_method: 'S256',
};

function setup() {
  const seen = [];
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: SECRET,
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: [PARAMS.redirect_uri],
        jwks: { keys: [signer.jwk] },
      },
    ],
    authenticateUser: (_req, ctx) => {
      seen.push(ctx.maxAge);
      return { subject: 'user-1', consent: true, authTime: Math.floor(Date.now() / 1000) };
    },
  });
  return { server, seen };
}

let jti = 0;
const requestObject = extra =>
  jwtSign(
    {
      ...PARAMS,
      client_id: 'app',
      aud: ISSUER,
      exp: Math.floor(Date.now() / 1000) + 60,
      jti: `m${jti++}`,
      ...extra,
    },
    signer.kp.privateKey,
    { alg: 'ES256', header: { kid: 'k1', typ: 'oauth-authz-req+jwt' } },
  );

const direct = async (server, maxAge) =>
  server.authorize(get('/authorize', { client_id: 'app', request: await requestObject({ max_age: maxAge }) }));

async function pushed(server, maxAge) {
  const request = await requestObject({ max_age: maxAge });
  const res = body(await server.par(post({ client_id: 'app', client_secret: SECRET, request })));
  return server.authorize(get('/authorize', { client_id: 'app', request_uri: res.request_uri }));
}

const query = res => new URL(res.headers.location).searchParams;

for (const [name, send] of [
  ['request object', direct],
  ['pushed request object', pushed],
]) {
  test(`${name}: max_age as a JSON number or string reaches authenticateUser as a number`, async () => {
    for (const [value, expected] of [
      [300, 300],
      ['300', 300],
    ]) {
      const { server, seen } = setup();
      const q = query(await send(server, value));
      assert.equal(q.get('error_description'), null);
      assert.ok(q.get('code'));
      assert.deepEqual(seen, [expected]);
    }
  });

  test(`${name}: an invalid max_age is still refused`, async () => {
    for (const value of [-1, 1.5, 2 ** 53, 1e10, '12345678901', true, null, [300], { n: 1 }, '', '-1', '1.5', 'abc']) {
      const { server, seen } = setup();
      const q = query(await send(server, value));
      assert.equal(q.get('error'), 'invalid_request', JSON.stringify(value));
      assert.match(q.get('error_description'), /max_age/);
      assert.deepEqual(seen, []);
    }
  });
}
