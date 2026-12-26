/**
 * RFC 9068 §4 access-token `typ` handling in `jwtIssuer.introspect`:
 * `@exortek/jwt` normalises media types, so both `at+jwt` and
 * `application/at+jwt` (case-insensitively) are accepted, while generic
 * `jwt` / `JWT` and other types are refused.
 */
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';

import { sign as jwtSign } from '@exortek/jwt';

import { jwtIssuer } from '../src/server/index.js';
import { buildServer, post, body, ISSUER } from './helpers/server.js';

function makeIssuer() {
  const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return {
    kp,
    issuer: jwtIssuer({ signingKey: kp.privateKey, verificationKey: kp.publicKey, alg: 'ES256' }),
  };
}

function signAccessToken(privateKey, typ) {
  return jwtSign({ client_id: 'app', scope: 'read' }, privateKey, {
    alg: 'ES256',
    issuer: ISSUER,
    subject: 'user-1',
    audience: 'app',
    expiresIn: 60,
    jwtId: true,
    ...(typ === undefined ? {} : { typ }),
  });
}

for (const typ of ['at+jwt', 'application/at+jwt', 'AT+JWT', 'application/AT+JWT']) {
  test(`jwtIssuer.introspect accepts typ ${JSON.stringify(typ)}`, async () => {
    const { kp, issuer } = makeIssuer();
    const token = await signAccessToken(kp.privateKey, typ);
    const res = await issuer.introspect(token, { issuer: ISSUER });
    assert.equal(res.active, true);
    assert.equal(res.claims.sub, 'user-1');
    assert.equal(res.claims.client_id, 'app');
  });
}

for (const [label, typ] of [
  ['jwt', 'jwt'],
  ['JWT', 'JWT'],
  ['application/jwt', 'application/jwt'],
  ['missing typ', undefined],
  ['dpop+jwt', 'dpop+jwt'],
  ['oauth-authz-req+jwt', 'oauth-authz-req+jwt'],
]) {
  test(`jwtIssuer.introspect refuses ${label}`, async () => {
    const { kp, issuer } = makeIssuer();
    const token = await signAccessToken(kp.privateKey, typ);
    const res = await issuer.introspect(token, { issuer: ISSUER });
    assert.equal(res.active, false);
  });
}

test('server.introspect accepts application/at+jwt and refuses jwt', async () => {
  const { kp, issuer } = makeIssuer();
  const { server } = buildServer({ tokens: issuer });
  const creds = { client_id: 'app', client_secret: 's3cret-value-strong' };

  const appAtJwt = await signAccessToken(kp.privateKey, 'application/at+jwt');
  const activeRes = await server.introspect(post({ token: appAtJwt, ...creds }));
  assert.equal(activeRes.status, 200);
  assert.equal(body(activeRes).active, true);
  assert.equal(body(activeRes).sub, 'user-1');

  const plainJwt = await signAccessToken(kp.privateKey, 'jwt');
  const inactiveRes = await server.introspect(post({ token: plainJwt, ...creds }));
  assert.equal(inactiveRes.status, 200);
  assert.equal(body(inactiveRes).active, false);
});
