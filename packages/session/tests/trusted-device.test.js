import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createTrustedDeviceCookie } from '../src/trusted-device.js';
import { encodeToken } from '../src/token.js';

const SECRET = 'thirty-two-byte-secret-for-trusted-device';

const mkReq = cookie => ({ headers: cookie ? { cookie } : {} });

test('issue → verify roundtrip', () => {
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  const setCookie = td.issue('u1');
  const cookieVal = setCookie.match(/__Host-td=([^;]+)/)[1];
  const req = mkReq(`__Host-td=${cookieVal}`);
  assert.equal(td.verify(req, 'u1'), true);
});

test('verify: wrong user → false', () => {
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  const setCookie = td.issue('u1');
  const cookieVal = setCookie.match(/__Host-td=([^;]+)/)[1];
  const req = mkReq(`__Host-td=${cookieVal}`);
  assert.equal(td.verify(req, 'u2'), false);
});

test('verify: no cookie → false', () => {
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  assert.equal(td.verify(mkReq(), 'u1'), false);
});

test('verify: expired token → false', () => {
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  const now = 1_000_000_000_000;
  const setCookie = td.issue('u1', { now });
  const cookieVal = setCookie.match(/__Host-td=([^;]+)/)[1];
  const req = mkReq(`__Host-td=${cookieVal}`);
  const later = now + 40 * 86_400_000;
  assert.equal(td.verify(req, 'u1', { now: later }), false);
});

test('revoke: emits delete-cookie', () => {
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  const del = td.revoke();
  assert.match(del, /Max-Age=0/);
});

test('secret rotation: cookie minted under OLD verifies under [NEW, OLD]', () => {
  const OLD = 'thirty-two-byte-OLD-secret-goes-here-ok';
  const NEW = 'thirty-two-byte-NEW-secret-goes-here-ok';
  const oldTd = createTrustedDeviceCookie({ secret: OLD, ttl: '30d' });
  const setCookie = oldTd.issue('u1');
  const cookieVal = setCookie.match(/__Host-td=([^;]+)/)[1];
  const rotated = createTrustedDeviceCookie({ secret: [NEW, OLD], ttl: '30d' });
  const req = mkReq(`__Host-td=${cookieVal}`);
  assert.equal(rotated.verify(req, 'u1'), true);
});

test('extraClaims cannot clobber the reserved uid/iat/exp fields', () => {
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  const setCookie = td.issue('u1', {
    extraClaims: { uid: 'attacker', exp: Date.now() + 10 * 365 * 86_400_000, note: 'kept' },
  });
  const cookieVal = decodeURIComponent(setCookie.match(/__Host-td=([^;]+)/)[1]);
  // Verifies for the REAL user, not the smuggled one.
  assert.equal(td.verify(mkReq(`__Host-td=${encodeURIComponent(cookieVal)}`), 'u1'), true);
  assert.equal(td.verify(mkReq(`__Host-td=${encodeURIComponent(cookieVal)}`), 'attacker'), false);
});

test('createTrustedDeviceCookie rejects an empty or short secret', () => {
  for (const secret of ['', Buffer.alloc(0), 'short']) {
    assert.throws(
      () => createTrustedDeviceCookie({ secret, ttl: '30d' }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  }
});

test('revokedBefore invalidates cookies issued before a cutoff', () => {
  const cutoffs = new Map();
  const td = createTrustedDeviceCookie({
    secret: 'x'.repeat(32),
    ttl: '30d',
    revokedBefore: userId => cutoffs.get(userId),
  });
  const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
  const req = { headers: { cookie } };
  assert.equal(td.verify(req, 'u1', { now: 2_000 }), true);
  cutoffs.set('u1', 1_500); // "forget all devices"
  assert.equal(td.verify(req, 'u1', { now: 2_000 }), false);
});

test('verify throws on an async revokedBefore instead of failing open', () => {
  const td = createTrustedDeviceCookie({
    secret: 'x'.repeat(32),
    ttl: '30d',
    revokedBefore: async () => 1_500,
  });
  const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
  assert.throws(
    () => td.verify({ headers: { cookie } }, 'u1', { now: 2_000 }),
    err => err.code === 'INVALID_ARGUMENT' && /verifyAsync/.test(err.message),
  );
});

test('verify refuses a revokedBefore that returns something other than a number', () => {
  for (const bad of ['1500', NaN, Infinity, {}, true]) {
    const td = createTrustedDeviceCookie({ secret: 'x'.repeat(32), ttl: '30d', revokedBefore: () => bad });
    const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
    assert.equal(td.verify({ headers: { cookie } }, 'u1', { now: 2_000 }), false, String(bad));
  }
});

test('verify treats null/undefined from revokedBefore as no cutoff', () => {
  for (const none of [undefined, null]) {
    const td = createTrustedDeviceCookie({ secret: 'x'.repeat(32), ttl: '30d', revokedBefore: () => none });
    const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
    assert.equal(td.verify({ headers: { cookie } }, 'u1', { now: 2_000 }), true);
  }
});

test('verifyAsync awaits an async revokedBefore', async () => {
  const cutoffs = new Map();
  const td = createTrustedDeviceCookie({
    secret: 'x'.repeat(32),
    ttl: '30d',
    revokedBefore: async userId => cutoffs.get(userId),
  });
  const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
  const req = { headers: { cookie } };
  assert.equal(await td.verifyAsync(req, 'u1', { now: 2_000 }), true);
  cutoffs.set('u1', 1_500);
  assert.equal(await td.verifyAsync(req, 'u1', { now: 2_000 }), false);
});

test('verifyAsync fails closed when revokedBefore rejects or returns garbage', async () => {
  const cases = [
    async () => {
      throw new Error('db down');
    },
    async () => 'soon',
  ];
  for (const revokedBefore of cases) {
    const td = createTrustedDeviceCookie({ secret: 'x'.repeat(32), ttl: '30d', revokedBefore });
    const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
    assert.equal(await td.verifyAsync({ headers: { cookie } }, 'u1', { now: 2_000 }), false);
  }
});

test('verifyAsync also accepts a sync revokedBefore and a bad cookie', async () => {
  const td = createTrustedDeviceCookie({ secret: 'x'.repeat(32), ttl: '30d', revokedBefore: () => 1_500 });
  const cookie = td.issue('u1', { now: 1_000 }).split(';')[0];
  assert.equal(await td.verifyAsync({ headers: { cookie } }, 'u1', { now: 2_000 }), false);
  assert.equal(await td.verifyAsync({ headers: {} }, 'u1', { now: 2_000 }), false);
});

test('verify: a session token is not accepted as a trusted-device cookie', () => {
  const now = Date.now();
  const token = encodeToken({ sid: 's1', uid: 'u1', iat: now, exp: now + 60_000 }, SECRET, { now });
  const td = createTrustedDeviceCookie({ secret: SECRET, ttl: '30d' });
  assert.equal(td.verify(mkReq(`__Host-td=${token}`), 'u1'), false);
});
