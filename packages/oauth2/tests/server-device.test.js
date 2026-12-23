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
import { ErrorCode, OAuth2Error } from '../src/internal/errors.js';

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
  assert.equal((await server.device.getByUserCode(sloppy, { key: 'test' }))?.clientId, 'tv');
  assert.equal(await server.device.getByUserCode('nope', { key: 'test' }), undefined);
  await server.device.approve(sloppy, { subject: 'user-1' }, { key: 'test' });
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
  const { server, start, poll } = deviceServer({ resources: ['https://api.example.com/v1'] });
  const bad = await server.deviceAuthorization(post({ client_id: 'tv', resource: 'not a uri' }));
  assert.equal(body(bad).error, 'invalid_target');

  const da = await start({ scope: 'read', resource: 'https://api.example.com/v1' });
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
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
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
  const tok = body(await poll(da.device_code));
  const claims = payload(tok.id_token);
  assert.equal(claims.sub, 'user-1');
  assert.equal(claims.aud, 'tv');
  assert.ok(claims.at_hash);
});

test('device: a redeemed device_code is deleted, so a replay is expired_token', async () => {
  const { server, start, poll } = deviceServer();
  const da = await start({ scope: 'read' });
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
  assert.ok(body(await poll(da.device_code)).access_token);
  assert.equal(await server.device.getByUserCode(da.user_code, { key: 'test' }), undefined);
  assert.equal(body(await poll(da.device_code)).error, 'expired_token');
});

test('device: failed user_code lookups are limited per caller key', async () => {
  const { server, start } = deviceServer({ device: { interval: 0, attemptLimit: { max: 3, window: '1h' } } });
  const da = await start({ scope: 'read' });
  for (let i = 0; i < 3; i += 1) {
    assert.equal(await server.device.getByUserCode('BCDF-GHJK', { key: 'ip-1' }), undefined);
  }
  // Locked: even the correct code is refused for this key.
  await assert.rejects(
    () => server.device.getByUserCode(da.user_code, { key: 'ip-1' }),
    err => err instanceof OAuth2Error && err.code === ErrorCode.RATE_LIMITED && err.status === 429,
  );
  await assert.rejects(
    () => server.device.approve(da.user_code, { subject: 'u' }, { key: 'ip-1' }),
    err => err.code === ErrorCode.RATE_LIMITED,
  );
  await assert.rejects(
    () => server.device.deny(da.user_code, { key: 'ip-1' }),
    err => err.code === ErrorCode.RATE_LIMITED,
  );
  // Another caller is unaffected.
  assert.equal((await server.device.getByUserCode(da.user_code, { key: 'ip-2' }))?.clientId, 'tv');
});

test('device: a successful lookup does not reset the failure count', async () => {
  const { server, start } = deviceServer({ device: { interval: 0, attemptLimit: { max: 2, window: '1h' } } });
  const da = await start();
  await server.device.getByUserCode('BCDF-GHJK', { key: 'k' });
  await server.device.getByUserCode(da.user_code, { key: 'k' });
  await server.device.getByUserCode('BCDF-GHJL', { key: 'k' });
  await assert.rejects(() => server.device.getByUserCode(da.user_code, { key: 'k' }), /rate|many|attempt/i);
});

test('device: a call without a key throws while the limiter is on; attemptLimit:false needs none', async () => {
  const a = deviceServer({ device: { interval: 0, attemptLimit: { max: 1, window: '1h' } } });
  for (const call of [
    () => a.server.device.getByUserCode('BCDF-GHJK'),
    () => a.server.device.approve('BCDF-GHJK', { subject: 'user-1' }),
    () => a.server.device.deny('BCDF-GHJK', {}),
  ]) {
    await assert.rejects(call, err => err.code === 'INVALID_ARGUMENT' && /key/.test(err.message));
  }
  const b = deviceServer({ device: { interval: 0, attemptLimit: false } });
  for (let i = 0; i < 20; i += 1) {
    assert.equal(await b.server.device.getByUserCode('BCDF-GHJK', { key: 'k' }), undefined);
  }
});

test('device: the failure window expires', async () => {
  const { server } = deviceServer({ device: { interval: 0, attemptLimit: { max: 1, window: 40 } } });
  await server.device.getByUserCode('BCDF-GHJK', { key: 'k' });
  await assert.rejects(
    () => server.device.getByUserCode('BCDF-GHJK', { key: 'k' }),
    err => err.code === ErrorCode.RATE_LIMITED,
  );
  await new Promise(r => setTimeout(r, 60));
  assert.equal(await server.device.getByUserCode('BCDF-GHJK', { key: 'k' }), undefined);
});

test('device: the device authorization endpoint answers only when the device grant is enabled', async () => {
  const { server } = buildServer({
    clients: [{ ...TV, grantTypes: [DEVICE] }],
    grants: ['authorization_code', 'refresh_token'],
  });
  const res = await server.deviceAuthorization(post({ client_id: 'tv' }));
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'unauthorized_client');

  const { serverRoutes } = await import('../src/server/middleware/routes.js');
  assert.equal(
    serverRoutes(server).some(route => route.handler === 'deviceAuthorization'),
    false,
  );
  assert.equal(
    serverRoutes(deviceServer().server).some(route => route.handler === 'deviceAuthorization'),
    true,
  );
});

test('device: approve and deny work when taken off the approval object', async () => {
  const { server, start, poll } = deviceServer();
  const { approve, deny } = server.device;
  const first = await start({ scope: 'read' });
  await approve(first.user_code, { subject: 'user-1' }, { key: 'ip-1' });
  assert.ok(body(await poll(first.device_code)).access_token);
  const second = await start({ scope: 'read' });
  await deny(second.user_code, { key: 'ip-1' });
  assert.equal(body(await poll(second.device_code)).error, 'access_denied');
});
