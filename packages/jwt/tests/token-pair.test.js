import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, createSecretKey, generateKeyPairSync } from 'node:crypto';

import { tokenPair, create, rotate, revoke, revokeAll, verifyAccess } from '../src/token-pair.js';
import { createStore } from '../src/stores.js';
import { verify, JwtError, ErrorCode } from '../src/index.js';

const ACCESS_SECRET = randomBytes(32);
const REFRESH_SECRET = randomBytes(32);

function fresh() {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  return {
    store,
    options: {
      secret: { access: ACCESS_SECRET, refresh: REFRESH_SECRET },
      access: { alg: 'HS256', expiresIn: '15m' },
      refresh: { alg: 'HS256', expiresIn: '7d', store },
    },
  };
}

// create
test('create: emits access + opaque refresh + expiry metadata', async () => {
  const { options, store } = fresh();
  const pair = await create({ userId: 1, sub: 'u1' }, options);
  assert.equal(typeof pair.accessToken, 'string');
  assert.equal(typeof pair.refreshToken, 'string');
  assert.ok(pair.accessExpiresAt instanceof Date);
  assert.ok(pair.refreshExpiresAt instanceof Date);
  assert.equal(typeof pair.familyId, 'string');
  assert.equal(store.size(), 1);
  store._stop();
});

test('create: access token is a valid JWT decodable via verify()', async () => {
  const { options } = fresh();
  const pair = await create({ userId: 42 }, options);
  const { payload } = await verify(pair.accessToken, ACCESS_SECRET, { alg: ['HS256'] });
  assert.equal(payload.userId, 42);
  options.refresh.store._stop();
});

test('create: custom tokenSize + encoding hex', async () => {
  const { options } = fresh();
  options.refresh.tokenSize = 24;
  options.refresh.encoding = 'hex';
  const pair = await create({}, options);
  assert.equal(pair.refreshToken.length, 48); // 24 bytes hex
  options.refresh.store._stop();
});

test('create: opaque refresh works without refresh.alg', async () => {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  const pair = await create(
    { sub: 'u1' },
    {
      secret: { access: ACCESS_SECRET, refresh: REFRESH_SECRET },
      access: { alg: 'HS256', expiresIn: '15m' },
      refresh: { expiresIn: '7d', store },
    },
  );
  assert.equal(typeof pair.refreshToken, 'string');
  store._stop();
});

test('create: refresh.alg required when refresh.opaque is false', async () => {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  await assert.rejects(
    create(
      { sub: 'u1' },
      {
        secret: { access: ACCESS_SECRET, refresh: REFRESH_SECRET },
        access: { alg: 'HS256', expiresIn: '15m' },
        refresh: { opaque: false, expiresIn: '7d', store },
      },
    ),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  store._stop();
});

test('create: custom hashFn wins over hashAlgo', async () => {
  const { options, store } = fresh();
  let called = 0;
  options.refresh.hashFn = async pt => {
    called++;
    return `SHA_NOOP_${pt.slice(0, 8)}`;
  };
  const pair = await create({}, options);
  assert.ok(called >= 1);
  // Re-derive the store key using the same custom hashFn and confirm the
  // store contains it.
  const key = `SHA_NOOP_${pair.refreshToken.slice(0, 8)}`;
  assert.equal(await store.has(key), true);
  store._stop();
});

test('create: fully custom generate() is used verbatim', async () => {
  const { options, store } = fresh();
  options.refresh.generate = async () => ({
    plaintext: 'RT_test_xyz',
    storeKey: 'STORE_KEY_test_xyz',
  });
  const pair = await create({}, options);
  assert.equal(pair.refreshToken, 'RT_test_xyz');
  assert.equal(await store.has('STORE_KEY_test_xyz'), true);
  store._stop();
});

// rotate
test('rotate: happy path — issues new pair, marks old refresh consumed', async () => {
  const { options, store } = fresh();
  const first = await create({ userId: 1 }, options);
  const second = await rotate(first.refreshToken, options);
  // Refresh tokens must differ (random bytes → deterministically unique).
  // Access tokens may collide within the same second when the payload
  // is identical — that's a JWT determinism property, not a bug.
  assert.notEqual(second.refreshToken, first.refreshToken);
  assert.equal(second.familyId, first.familyId);
  // Store now has 2 entries: old (marked usedAt) + new
  assert.equal(store.size(), 2);
  store._stop();
});

test('rotate: unknown refresh token → REVOKED', async () => {
  const { options, store } = fresh();
  await assert.rejects(
    () => rotate('never-existed', options),
    err => err instanceof JwtError && err.code === ErrorCode.REVOKED,
  );
  store._stop();
});

test('rotate: reuse detection → REFRESH_REUSED + family revoked', async () => {
  const { options, store } = fresh();
  const first = await create({ userId: 1 }, options);
  await rotate(first.refreshToken, options); // first rotate — OK
  await new Promise(r => setTimeout(r, 1100)); // move past 0s grace
  await assert.rejects(
    () => rotate(first.refreshToken, options),
    err => err instanceof JwtError && err.code === ErrorCode.REFRESH_REUSED,
  );
  // Family is nuked — the new refresh is also gone; only the tombstone remains.
  assert.equal(store.size(), 1);
  assert.ok(await store.has(`fam-revoked:${first.familyId}`));
  store._stop();
});

test('rotate: within reuseWindow → idempotent replay allowed', async () => {
  const { options, store } = fresh();
  options.reuseWindow = '10s';
  const first = await create({ userId: 1 }, options);
  const second = await rotate(first.refreshToken, options);
  const third = await rotate(first.refreshToken, options); // still within 10s
  // the replay gets the SAME successor, not a parallel lineage
  assert.equal(third.refreshToken, second.refreshToken);
  assert.equal(third.familyId, second.familyId);
  assert.ok(third.accessToken);
  assert.equal(store.size(), 2, 'no extra refresh record minted by the replay');
  store._stop();
});

test('rotate: detectReuse=false silently allows re-rotation', async () => {
  const { options, store } = fresh();
  options.detectReuse = false;
  const first = await create({ userId: 1 }, options);
  await rotate(first.refreshToken, options);
  await new Promise(r => setTimeout(r, 1100));
  await rotate(first.refreshToken, options); // no throw
  store._stop();
});

// revoke
test('revoke: token gone after revoke', async () => {
  const { options, store } = fresh();
  const pair = await create({ userId: 1 }, options);
  await revoke(pair.refreshToken, { store });
  await assert.rejects(
    () => rotate(pair.refreshToken, options),
    err => err.code === ErrorCode.REVOKED,
  );
  store._stop();
});

// revokeAll
test('revokeAll: nukes every refresh in the family', async () => {
  const { options, store } = fresh();
  const p1 = await create({ userId: 1 }, options);
  const p2 = await rotate(p1.refreshToken, options);
  const outsider = await create({ userId: 2 }, options); // different family
  const count = await revokeAll(p2.familyId, { store });
  assert.equal(count, 2); // both p1 (used) + p2 (fresh)
  assert.equal(await store.has(await _hashOf(outsider.refreshToken)), true);
  store._stop();
});

// atomicity + grace-window
test('rotate: concurrent rotations of the same refresh are serialised (no double-spend)', async () => {
  const { options, store } = fresh();
  const pair = await create({ userId: 1 }, options);
  // Two parallel rotate calls with the same input. Without the mutex,
  // both would observe usedAt:null and both succeed — the double-spend
  // reuse detection exists to catch. The second call must land after
  // the first marked usedAt, tripping REVOKED-or-REUSED semantics.
  const results = await Promise.allSettled([rotate(pair.refreshToken, options), rotate(pair.refreshToken, options)]);
  // At most one rotation may mint a pair; the replay revokes the family,
  // so the winner may be rejected too if the revoke lands first.
  const fulfilled = results.filter(r => r.status === 'fulfilled');
  const rejected = results.filter(r => r.status === 'rejected');
  assert.ok(fulfilled.length <= 1, 'no double-spend');
  assert.ok(rejected.length >= 1, 'the replay must fail');
  assert.equal(rejected[0].reason.code, ErrorCode.REFRESH_REUSED);
  store._stop();
});

test('rotate: grace-window replay does not slide the window forward', async () => {
  const { options, store } = fresh();
  options.reuseWindow = '2s';
  const pair = await create({ userId: 1 }, options);
  const first = await rotate(pair.refreshToken, options);
  assert.ok(first.refreshToken);

  // Read the record and force usedAt back so we're at (grace - 1)s.
  const { createHash } = await import('node:crypto');
  const key = createHash('sha256').update(pair.refreshToken).digest('hex');
  const rec = await store.get(key);
  assert.ok(rec);
  const originalUsedAt = rec.metadata.usedAt;

  // Replay inside the grace window — issues a fresh pair but must NOT
  // touch usedAt (or the grace window slides).
  const second = await rotate(pair.refreshToken, options);
  assert.ok(second.refreshToken);
  const recAfter = await store.get(key);
  assert.equal(recAfter.metadata.usedAt, originalUsedAt, 'usedAt must not be re-stamped on replay');
  store._stop();
});

// atomic rotate path
test("rotate: uses the store's atomic rotate when it provides one", async () => {
  const { options, store } = fresh();
  let rotateCalls = 0;
  const origRotate = store.rotate.bind(store);
  store.rotate = async (...args) => {
    rotateCalls++;
    return origRotate(...args);
  };
  store.markUsed = async () => assert.fail('markUsed must not be called when rotate is available');
  const pair = await create({ userId: 1 }, options);
  await rotate(pair.refreshToken, options);
  assert.equal(rotateCalls, 1);
  store._stop();
});

// markUsed CAS path
test('rotate: uses atomic markUsed when store provides it (no mutex)', async () => {
  const { options, store } = fresh();
  delete store.rotate;
  let markUsedCalls = 0;
  const origMarkUsed = store.markUsed.bind(store);
  store.markUsed = async (key, nowSec) => {
    markUsedCalls++;
    return origMarkUsed(key, nowSec);
  };
  const pair = await create({ userId: 1 }, options);
  await rotate(pair.refreshToken, options);
  assert.equal(markUsedCalls, 1);
  store._stop();
});

test('rotate: falls back to get+add when markUsed is absent', async () => {
  const { options, store } = fresh();
  delete store.rotate;
  delete store.markUsed;
  const pair = await create({ userId: 1 }, options);
  const rotated = await rotate(pair.refreshToken, options);
  assert.ok(rotated.refreshToken);
  assert.equal(rotated.familyId, pair.familyId);
  store._stop();
});

// namespace
test('tokenPair namespace exposes create/rotate/revoke/revokeAll', () => {
  assert.equal(tokenPair.create, create);
  assert.equal(tokenPair.rotate, rotate);
  assert.equal(tokenPair.revoke, revoke);
  assert.equal(tokenPair.revokeAll, revokeAll);
});

async function _hashOf(refreshToken) {
  const { createHash } = await import('node:crypto');
  return createHash('sha256').update(refreshToken).digest('hex');
}

test('create: a signed refresh token is typed refresh+jwt and needs its own key', async () => {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  const base = {
    access: { alg: 'HS256', expiresIn: '15m' },
    refresh: { opaque: false, alg: 'HS256', expiresIn: '7d', store },
  };
  await assert.rejects(
    create({ sub: 'u1' }, { ...base, secret: { access: ACCESS_SECRET, refresh: Buffer.from(ACCESS_SECRET) } }),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
  );

  const res = await create({ sub: 'u1' }, { ...base, secret: { access: ACCESS_SECRET, refresh: REFRESH_SECRET } });
  const header = JSON.parse(Buffer.from(res.refreshToken.split('.')[0], 'base64url').toString());
  assert.equal(header.typ, 'refresh+jwt');
  // The refresh token is not an access token under the access key.
  await assert.rejects(verify(res.refreshToken, ACCESS_SECRET, { alg: ['HS256'] }));
  store._stop();
});

// reuse tombstone
test('rotate: concurrent replay revokes the family, no issued refresh survives', async () => {
  const { options, store } = fresh();
  const p1 = await create({ sub: 'u' }, options);
  const results = await Promise.allSettled([rotate(p1.refreshToken, options), rotate(p1.refreshToken, options)]);
  assert.ok(results.some(r => r.status === 'rejected' && r.reason.code === ErrorCode.REFRESH_REUSED));
  for (const r of results.filter(x => x.status === 'fulfilled')) {
    await assert.rejects(
      () => rotate(r.value.refreshToken, options),
      err => err instanceof JwtError && (err.code === ErrorCode.REVOKED || err.code === ErrorCode.REFRESH_REUSED),
    );
  }
  store._stop();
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
  const options = {
    secret: { access: ACCESS_SECRET, refresh: REFRESH_SECRET },
    access: { alg: 'HS256', expiresIn: '15m' },
    refresh: { expiresIn: '7d', store: slow },
  };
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
  inner._stop();
});

// access expiry
test('create: access.expiresIn is required', async () => {
  const { options, store } = fresh();
  delete options.access.expiresIn;
  await assert.rejects(
    () => create({ sub: 'u' }, options),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT && /access\.expiresIn/.test(err.message),
  );
  await assert.rejects(() => rotate('x', options), { code: ErrorCode.INVALID_ARGUMENT });
  store._stop();
});

test('create: accessExpiresAt equals the exp claim of the access token', async () => {
  const { options, store } = fresh();
  const pair = await create({ sub: 'u' }, options);
  const { payload } = await verify(pair.accessToken, ACCESS_SECRET, { alg: ['HS256'] });
  assert.equal(pair.accessExpiresAt.getTime(), payload.exp * 1000);
  store._stop();
});

// argument guards (JOSE-15)
test('rotate / revoke: a non-string or empty refresh token is a typed INVALID_ARGUMENT', async () => {
  const { options, store } = fresh();
  for (const bad of [undefined, null, 42, {}, '']) {
    await assert.rejects(
      rotate(bad, options),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(
      revoke(bad, { store }),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
  store._stop();
});

// reuseWindow cap (JOSE-07)
test('rotate: reuseWindow above 60 seconds is refused', async () => {
  const { options, store } = fresh();
  const pair = await create({ sub: 'u1' }, options);
  for (const bad of [61, 5000, '2m', '1h']) {
    await assert.rejects(
      rotate(pair.refreshToken, { ...options, reuseWindow: bad }),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
  // refused before the token is touched: it still rotates
  await rotate(pair.refreshToken, { ...options, reuseWindow: 60 });
  store._stop();
});

// refresh token entropy floor (JOSE-20)
test('create: refresh.tokenSize below 16 bytes or non-integer is refused', async () => {
  for (const bad of [1, 8, 15, 16.5, NaN, '32']) {
    const { options, store } = fresh();
    options.refresh.tokenSize = bad;
    await assert.rejects(
      create({ sub: 'u1' }, options),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
      `tokenSize ${bad}`,
    );
    store._stop();
  }
  const { options, store } = fresh();
  options.refresh.tokenSize = 16;
  assert.ok((await create({ sub: 'u1' }, options)).refreshToken);
  store._stop();
});

// same-key guard (JOSE-12)
test('create: a signed refresh under the access key is refused whatever shape the key takes', async () => {
  const raw = randomBytes(32);
  const oct = (extra = {}) => ({ kty: 'oct', k: raw.toString('base64url'), ...extra });
  const shapes = [
    ['string vs KeyObject', raw.toString('latin1'), createSecretKey(Buffer.from(raw.toString('latin1'), 'utf8'))],
    ['Buffer vs KeyObject', raw, createSecretKey(raw)],
    ['Buffer vs JWK', raw, oct()],
    ['KeyObject vs JWK', createSecretKey(raw), oct()],
    [
      'JWK vs JWK with another member order and kid',
      oct({ kid: 'a' }),
      { kid: 'b', k: raw.toString('base64url'), kty: 'oct' },
    ],
  ];
  for (const [name, access, refresh] of shapes) {
    const { options, store } = fresh();
    options.secret = { access, refresh };
    options.refresh.opaque = false;
    await assert.rejects(
      create({ sub: 'u1' }, options),
      err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
      name,
    );
    store._stop();
  }
});

test('create: the same asymmetric key as a KeyObject and as a JWK is refused, distinct keys pass', async () => {
  const a = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const b = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const make = (access, refresh) => {
    const { options, store } = fresh();
    options.secret = { access, refresh };
    options.access.alg = 'ES256';
    options.refresh = { ...options.refresh, alg: 'ES256', opaque: false };
    return { options, store };
  };
  const same = make(a.privateKey, a.privateKey.export({ format: 'jwk' }));
  await assert.rejects(create({ sub: 'u1' }, same.options), err => err.code === ErrorCode.INVALID_ARGUMENT);
  same.store._stop();
  const distinct = make(a.privateKey, b.privateKey);
  assert.ok((await create({ sub: 'u1' }, distinct.options)).refreshToken);
  distinct.store._stop();
});

// verifyAccess (JOSE-12)
test('verifyAccess: accepts an access token, refuses a signed refresh token and a pinned typ mismatch', async () => {
  const { options, store } = fresh();
  options.refresh.opaque = false;
  const pair = await create({ sub: 'u1' }, options);

  const ok = await verifyAccess(pair.accessToken, options);
  assert.equal(ok.payload.sub, 'u1');

  // a refresh JWT signed under a key the verifier also holds is still not an access token
  const asAccess = { ...options, secret: { ...options.secret, access: options.secret.refresh } };
  await assert.rejects(
    verifyAccess(pair.refreshToken, asAccess),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_TYP,
  );

  await assert.rejects(
    verifyAccess(pair.accessToken, { ...options, access: { ...options.access, typ: 'at+jwt' } }),
    err => err.code === ErrorCode.INVALID_TYP,
  );
  store._stop();
});

test('verifyAccess: a top-level typ pins the type when access.typ is unset', async () => {
  const { options, store } = fresh();
  const pair = await create({ sub: 'u1' }, options);
  // the token carries typ "JWT"; the jwt.verify spelling of the pin must not be dropped
  await assert.rejects(
    verifyAccess(pair.accessToken, { ...options, typ: 'at+jwt' }),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_TYP,
  );
  const ok = await verifyAccess(pair.accessToken, { ...options, typ: 'JWT' });
  assert.equal(ok.payload.sub, 'u1');
  // access.typ still wins over the top-level option
  await assert.rejects(
    verifyAccess(pair.accessToken, { ...options, typ: 'JWT', access: { ...options.access, typ: 'at+jwt' } }),
    err => err.code === ErrorCode.INVALID_TYP,
  );
  store._stop();
});

test('rotate: a grace replay returns the same successor and the store never holds it in clear', async () => {
  const { options, store } = fresh();
  options.reuseWindow = '10s';
  const first = await create({ userId: 1 }, options);
  const second = await rotate(first.refreshToken, options);
  const { createHash } = await import('node:crypto');
  const parent = await store.get(createHash('sha256').update(first.refreshToken).digest('hex'));
  assert.ok(parent.metadata.successor, 'successor recorded on the parent');
  assert.ok(!JSON.stringify(parent.metadata).includes(second.refreshToken), 'successor is sealed');
  const replay = await rotate(first.refreshToken, options);
  assert.equal(replay.refreshToken, second.refreshToken);
  store._stop();
});

test('rotate: concurrent grace replays never fork the lineage', async () => {
  const { options, store } = fresh();
  options.reuseWindow = '10s';
  const first = await create({ userId: 1 }, options);
  const second = await rotate(first.refreshToken, options);
  const replays = await Promise.all([rotate(first.refreshToken, options), rotate(first.refreshToken, options)]);
  for (const r of replays) {
    assert.equal(r.refreshToken, second.refreshToken);
  }
  assert.equal(store.size(), 2);
  store._stop();
});
