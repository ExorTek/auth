/**
 * Device authorization grant (RFC 8628): user_code lookup normalisation,
 * user_code collision retry, resource indicators, id_token issuance and
 * deletion of the record once it has been redeemed.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';

import { buildServer, post, body, ISSUER } from './helpers/server.js';
import { createDeviceStore } from '../src/server/stores.js';

const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const TV = {
  clientId: 'tv',
  tokenEndpointAuthMethod: 'none',
  redirectUris: ['https://x.example.com/cb'],
  grantTypes: [DEVICE, 'refresh_token'],
  scope: ['read', 'openid'],
};

function deviceServer(overrides = {}) {
  const { server } = buildServer({
    clients: [TV],
    grants: [DEVICE, 'refresh_token'],
    device: { interval: 0 },
    ...overrides,
  });
  const start = async (extra = {}) => body(await server.deviceAuthorization(post({ client_id: 'tv', ...extra })));
  const poll = deviceCode => server.token(post({ grant_type: DEVICE, device_code: deviceCode, client_id: 'tv' }));
  return { server, start, poll };
}

const payload = jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());

test('device: user_code lookup ignores case, hyphen and whitespace', async () => {
  const { server, start, poll } = deviceServer();
  const da = await start({ scope: 'read' });
  const sloppy = ` ${da.user_code.toLowerCase().replace('-', ' ')} `;
  assert.equal((await server.device.getByUserCode(sloppy))?.clientId, 'tv');
  assert.equal(await server.device.getByUserCode('nope'), undefined);
  await server.device.approve(sloppy, { subject: 'user-1' });
  assert.ok(body(await poll(da.device_code)).access_token);
});

test('device: a user_code collision with a live request is retried, never overwritten', async () => {
  const inner = createDeviceStore();
  let lookups = 0;
  const store = {
    ...inner,
    getByUserCode(code) {
      lookups += 1;
      // The first two candidates look taken.
      return lookups <= 2
        ? { deviceCode: 'x', userCode: code, clientId: 'other', status: 'pending' }
        : inner.getByUserCode(code);
    },
  };
  const { start } = deviceServer({ stores: { device: store } });
  const da = await start();
  assert.ok(da.device_code);
  assert.equal(lookups, 3);
});

test('device: resource is validated and bound to the access token audience', async () => {
  const { server, start, poll } = deviceServer();
  const bad = await server.deviceAuthorization(post({ client_id: 'tv', resource: 'not a uri' }));
  assert.equal(body(bad).error, 'invalid_target');

  const da = await start({ scope: 'read', resource: 'https://api.example.com/v1' });
  await server.device.approve(da.user_code, { subject: 'user-1' });
  const tok = body(await poll(da.device_code));
  assert.equal(payload(tok.access_token).aud, 'https://api.example.com/v1');
});

test('device: an openid-scoped grant returns an id_token on an OpenID Provider', async () => {
  const idKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { server, start, poll } = deviceServer({
    jwksUri: `${ISSUER}/jwks`,
    oidc: { idToken: { signingKey: idKp.privateKey, alg: 'ES256' } },
  });
  const da = await start({ scope: 'openid read' });
  await server.device.approve(da.user_code, { subject: 'user-1' });
  const tok = body(await poll(da.device_code));
  const claims = payload(tok.id_token);
  assert.equal(claims.sub, 'user-1');
  assert.equal(claims.aud, 'tv');
  assert.ok(claims.at_hash);
});

test('device: a redeemed device_code is deleted, so a replay is expired_token', async () => {
  const { server, start, poll } = deviceServer();
  const da = await start({ scope: 'read' });
  await server.device.approve(da.user_code, { subject: 'user-1' });
  assert.ok(body(await poll(da.device_code)).access_token);
  assert.equal(await server.device.getByUserCode(da.user_code), undefined);
  assert.equal(body(await poll(da.device_code)).error, 'expired_token');
});
