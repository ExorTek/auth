import { test } from 'node:test';
import assert from 'node:assert/strict';
import { seal } from '@exortek/crypto';

import { createTrustedDeviceCookie } from '../src/trusted-device.js';

const SECRET = 'thirty-two-byte-secret-for-trusted-device';
const reqFor = setCookie => ({ headers: { cookie: setCookie.split(';')[0] } });
const make = extra => createTrustedDeviceCookie({ secret: SECRET, ttl: '30d', ...extra });

test('every cookie carries its own device id', () => {
  const td = make();
  const a = td.readDeviceId(reqFor(td.issue('u1')), 'u1');
  const b = td.readDeviceId(reqFor(td.issue('u1')), 'u1');
  assert.equal(typeof a, 'string');
  assert.notEqual(a, b);
});

test('issue takes the app device id; extraClaims cannot replace it', () => {
  const td = make();
  const req = reqFor(td.issue('u1', { deviceId: 'laptop', extraClaims: { did: 'phone' } }));
  assert.equal(td.readDeviceId(req, 'u1'), 'laptop');
  assert.equal(td.readDeviceId(req, 'u2'), null);
  assert.equal(td.readDeviceId({ headers: {} }, 'u1'), null);
  assert.throws(() => td.issue('u1', { deviceId: '' }), { code: 'INVALID_ARGUMENT' });
});

test('isDeviceRevoked refuses one device and keeps the others', async () => {
  const seen = [];
  const td = make({
    isDeviceRevoked: (userId, deviceId) => {
      seen.push([userId, deviceId]);
      return deviceId === 'phone';
    },
  });
  const phone = reqFor(td.issue('u1', { deviceId: 'phone' }));
  const laptop = reqFor(td.issue('u1', { deviceId: 'laptop' }));
  assert.equal(td.verify(phone, 'u1'), false);
  assert.equal(td.verify(laptop, 'u1'), true);
  assert.equal(await td.verifyAsync(phone, 'u1'), false);
  assert.equal(await td.verifyAsync(laptop, 'u1'), true);
  assert.deepEqual(seen[0], ['u1', 'phone']);
});

test('isDeviceRevoked fails closed on anything but false', async () => {
  const broken = [
    () => {
      throw new Error('db down');
    },
    () => undefined,
    () => 0,
  ];
  for (const isDeviceRevoked of broken) {
    const td = make({ isDeviceRevoked });
    const req = reqFor(td.issue('u1'));
    assert.equal(td.verify(req, 'u1'), false);
    assert.equal(await td.verifyAsync(req, 'u1'), false);
  }
  const rejecting = make({ isDeviceRevoked: async () => Promise.reject(new Error('db down')) });
  assert.equal(await rejecting.verifyAsync(reqFor(rejecting.issue('u1')), 'u1'), false);
});

test('an async isDeviceRevoked needs verifyAsync', async () => {
  const td = make({ isDeviceRevoked: async () => false });
  const req = reqFor(td.issue('u1'));
  assert.throws(() => td.verify(req, 'u1'), { code: 'INVALID_ARGUMENT' });
  assert.equal(await td.verifyAsync(req, 'u1'), true);
});

// A cookie issued before device ids existed cannot be revoked one by one.
test('a cookie without a device id is refused once isDeviceRevoked is set', async () => {
  const now = Date.now();
  const token = seal({ uid: 'u1', iat: now, exp: now + 60_000, typ: 'td' }, SECRET, { ttlSeconds: 60, now });
  const req = { headers: { cookie: `__Host-td=${token}` } };
  assert.equal(make().verify(req, 'u1'), true);
  const td = make({ isDeviceRevoked: () => false });
  assert.equal(td.verify(req, 'u1'), false);
  assert.equal(await td.verifyAsync(req, 'u1'), false);
});

test('isDeviceRevoked must be a function', () => {
  assert.throws(() => make({ isDeviceRevoked: true }), { code: 'INVALID_ARGUMENT' });
});
