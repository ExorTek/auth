/**
 * Token-pair layer: create / rotate / reuse-detection / revoke over the
 * in-memory store, for both access purposes.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import { create, rotate, revoke, revokeAll, tokenPair } from '../src/token-pair.js';
import { createStore } from '../src/stores.js';
import { decrypt, verify, generateKey, generateKeyPair, PasetoError, ErrorCode } from '../src/index.js';

const localSecret = () => ({ access: generateKey() });

test('namespace exposes create/rotate/revoke/revokeAll', () => {
  for (const fn of [tokenPair.create, tokenPair.rotate, tokenPair.revoke, tokenPair.revokeAll]) {
    assert.equal(typeof fn, 'function');
  }
  assert.ok(Object.isFrozen(tokenPair));
});

test('create issues a v4.local access token (default purpose) + opaque refresh', async () => {
  const store = createStore('memory');
  const secret = localSecret();
  const res = await create(
    { userId: 1 },
    { secret, access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store } },
  );
  assert.ok(res.accessToken.startsWith('v4.local.'));
  assert.ok(!res.refreshToken.includes('.'), 'opaque refresh is a bare random string');
  assert.equal(decrypt(res.accessToken, secret.access).userId, 1);
  assert.ok(res.accessExpiresAt instanceof Date);
  assert.ok(typeof res.familyId === 'string');
  store._stop();
});

test('access purpose:public issues a verifiable v4.public token', async () => {
  const store = createStore('memory');
  const { secretKey, publicKey } = generateKeyPair();
  const res = await create(
    { userId: 2 },
    {
      secret: { access: secretKey },
      access: { purpose: 'public', expiresIn: '15m' },
      refresh: { expiresIn: '7d', store },
    },
  );
  assert.ok(res.accessToken.startsWith('v4.public.'));
  assert.equal(verify(res.accessToken, publicKey).userId, 2);
  store._stop();
});

test('rotate issues a fresh pair and consumes the old refresh', async () => {
  const store = createStore('memory');
  const secret = localSecret();
  const opts = { secret, access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store } };
  const first = await create({ userId: 1 }, opts);
  const second = await rotate(first.refreshToken, opts);
  assert.notEqual(second.refreshToken, first.refreshToken);
  assert.equal(second.familyId, first.familyId, 'family is preserved across rotation');
  assert.equal(decrypt(second.accessToken, secret.access).userId, 1);
  store._stop();
});

test('reusing a rotated refresh token revokes the whole family (REFRESH_REUSED)', async () => {
  const store = createStore('memory');
  const secret = localSecret();
  const opts = { secret, access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store } };
  const first = await create({ userId: 1 }, opts);
  await rotate(first.refreshToken, opts);

  await assert.rejects(
    () => rotate(first.refreshToken, opts),
    err => err instanceof PasetoError && err.code === ErrorCode.REFRESH_REUSED,
  );
  store._stop();
});

test('an unknown refresh token is rejected with REVOKED', async () => {
  const store = createStore('memory');
  const opts = { secret: localSecret(), access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store } };
  await assert.rejects(
    () => rotate('never-issued', opts),
    err => err instanceof PasetoError && err.code === ErrorCode.REVOKED,
  );
  store._stop();
});

test('revoke removes a single refresh; revokeAll clears a family', async () => {
  const store = createStore('memory');
  const secret = localSecret();
  const opts = { secret, access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store } };

  const a = await create({ userId: 1 }, opts);
  await revoke(a.refreshToken, { store });
  await assert.rejects(
    () => rotate(a.refreshToken, opts),
    err => err.code === ErrorCode.REVOKED,
  );

  const b = await create({ userId: 2 }, opts);
  const count = await revokeAll(b.familyId, { store });
  assert.ok(count >= 1);
  await assert.rejects(
    () => rotate(b.refreshToken, opts),
    err => err.code === ErrorCode.REVOKED,
  );
  store._stop();
});

test('opaque:false mints a PASETO refresh token', async () => {
  const store = createStore('memory');
  const secret = { access: generateKey(), refresh: generateKey() };
  const res = await create(
    { userId: 9 },
    { secret, access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', opaque: false, store } },
  );
  assert.ok(res.refreshToken.startsWith('v4.local.'));
  assert.equal(decrypt(res.refreshToken, secret.refresh).kind, 'refresh');
  store._stop();
});

test('fractional refresh.tokenSize is rejected (INVALID_ARGUMENT)', async () => {
  const store = createStore('memory');
  await assert.rejects(
    () =>
      create(
        { userId: 1 },
        { secret: localSecret(), access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', tokenSize: 1.5, store } },
      ),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  store._stop();
});

test('missing required options throw INVALID_ARGUMENT', async () => {
  const store = createStore('memory');
  await assert.rejects(
    () => create({}, { secret: localSecret(), access: {}, refresh: { expiresIn: '7d', store } }),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  store._stop();
});

test('a numeric expiresIn is seconds for both the token exp and the reported expiry', async () => {
  const store = createStore('memory');
  const secret = { access: generateKey(), refresh: generateKey() };
  const res = await create(
    { userId: 1 },
    { secret, access: { expiresIn: 900 }, refresh: { expiresIn: '30d', opaque: false, store } },
  );
  const now = Date.now();
  const access = decrypt(res.accessToken, secret.access);
  const accessExp = Date.parse(access.exp);
  assert.ok(Math.abs(accessExp - res.accessExpiresAt.getTime()) < 2000, `access exp ${access.exp}`);
  assert.ok(accessExp - now > 890_000);

  const refresh = decrypt(res.refreshToken, secret.refresh);
  assert.ok(Math.abs(Date.parse(refresh.exp) - res.refreshExpiresAt.getTime()) < 2000, `refresh exp ${refresh.exp}`);
  store._stop();
});

test('opaque:false refuses a refresh key equal to the access key', async () => {
  const store = createStore('memory');
  const key = generateKey();
  await assert.rejects(
    create(
      { userId: 1 },
      {
        secret: { access: key, refresh: key },
        access: { expiresIn: '15m' },
        refresh: { expiresIn: '7d', opaque: false, store },
      },
    ),
    { code: 'INVALID_ARGUMENT' },
  );
  store._stop();
});

// reuse tombstone
test('rotate: concurrent replay revokes the family, no issued refresh survives', async () => {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  const options = { secret: localSecret(), access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store } };
  const p1 = await create({ sub: 'u' }, options);
  const results = await Promise.allSettled([rotate(p1.refreshToken, options), rotate(p1.refreshToken, options)]);
  assert.ok(results.some(r => r.status === 'rejected' && r.reason.code === ErrorCode.REFRESH_REUSED));
  for (const r of results.filter(x => x.status === 'fulfilled')) {
    await assert.rejects(
      () => rotate(r.value.refreshToken, options),
      err => err instanceof PasetoError && (err.code === ErrorCode.REVOKED || err.code === ErrorCode.REFRESH_REUSED),
    );
  }
});

test('rotate: family revoke between winner markUsed and store.add still kills the winner token', async () => {
  const inner = createStore('memory', { gc: { strategy: 'lazy' } });
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const slow = {
    ...inner,
    add: async (key, exp, meta) => {
      if (meta && meta.familyId) {
        await sleep(30);
      }
      return inner.add(key, exp, meta);
    },
    has: k => inner.has(k),
    markUsed: (...a) => inner.markUsed(...a),
    deleteAll: (...a) => inner.deleteAll(...a),
  };
  const options = { secret: localSecret(), access: { expiresIn: '15m' }, refresh: { expiresIn: '7d', store: slow } };
  const p1 = await create({ sub: 'victim' }, options);
  const legit = rotate(p1.refreshToken, options).then(
    v => v,
    e => e,
  );
  await sleep(5);
  const attacker = await rotate(p1.refreshToken, options).catch(e => e.code);
  assert.equal(attacker, ErrorCode.REFRESH_REUSED);
  const winner = await legit;
  if (winner instanceof Error) {
    assert.equal(winner.code, ErrorCode.REFRESH_REUSED);
  } else {
    await assert.rejects(() => rotate(winner.refreshToken, options), { code: ErrorCode.REVOKED });
  }
});

// hardening (mirrors @exortek/jwt token-pair)
const pairOptions = (store, extra = {}) => ({
  secret: localSecret(),
  access: { expiresIn: '15m' },
  refresh: { expiresIn: '7d', store },
  ...extra,
});
const isArgErr = err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT;

test('rotate / revoke: a non-string or empty refresh token is INVALID_ARGUMENT', async () => {
  const store = createStore('memory');
  const options = pairOptions(store);
  for (const bad of [undefined, null, 42, {}, '']) {
    await assert.rejects(() => rotate(bad, options), isArgErr);
    await assert.rejects(() => revoke(bad, { store }), isArgErr);
  }
  store._stop();
});

test('rotate: reuseWindow above 60 seconds is refused', async () => {
  const store = createStore('memory');
  const options = pairOptions(store);
  const pair = await create({ sub: 'u1' }, options);
  for (const bad of [61, 5000, '2m']) {
    await assert.rejects(() => rotate(pair.refreshToken, { ...options, reuseWindow: bad }), isArgErr);
  }
  await rotate(pair.refreshToken, { ...options, reuseWindow: 60 });
  store._stop();
});

test('create: refresh.tokenSize below 16 bytes is refused', async () => {
  for (const bad of [1, 15, 16.5]) {
    const store = createStore('memory');
    const options = pairOptions(store);
    options.refresh.tokenSize = bad;
    await assert.rejects(() => create({ sub: 'u1' }, options), isArgErr, `tokenSize ${bad}`);
    store._stop();
  }
});

test('rotate: a replay inside the grace window gets the same successor, sealed at rest', async () => {
  const store = createStore('memory');
  const options = pairOptions(store, { reuseWindow: '10s' });
  const first = await create({ userId: 1 }, options);
  const second = await rotate(first.refreshToken, options);
  const parent = await store.get(createHash('sha256').update(first.refreshToken).digest('hex'));
  assert.ok(parent.metadata.successor);
  assert.ok(!JSON.stringify(parent.metadata).includes(second.refreshToken));

  const replays = await Promise.all([rotate(first.refreshToken, options), rotate(first.refreshToken, options)]);
  for (const r of replays) {
    assert.equal(r.refreshToken, second.refreshToken);
    assert.equal(r.familyId, second.familyId);
    assert.equal(decrypt(r.accessToken, options.secret.access).userId, 1);
  }
  assert.equal(store.size(), 2, 'no extra refresh record minted');
  store._stop();
});
