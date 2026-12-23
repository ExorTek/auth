import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createTokenPair } from '../src/token-pair.js';
import { createMemoryRegistryStore } from '../src/registry-store.js';

class FakeError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const invalidArgument = message => new FakeError('INVALID_ARGUMENT', message);
const guards = {
  invalidArgument,
  assertObject(value, name) {
    if (value === null || typeof value !== 'object') {
      throw invalidArgument(`${name} must be an object`);
    }
  },
  assertNonEmptyString(value, name) {
    if (typeof value !== 'string' || value === '') {
      throw invalidArgument(`${name} must be a non-empty string`);
    }
  },
};

let minted = 0;
// Set to make the next access-token mint throw, as a signer or KMS outage would.
let failNextMint = false;
const pairApi = createTokenPair({
  ErrorClass: FakeError,
  codes: { REVOKED: 'REVOKED', REFRESH_REUSED: 'REFRESH_REUSED', STORE_ERROR: 'STORE_ERROR' },
  guards,
  graceLabel: 'exortek-test-grace-successor',
  assertFormatOptions(options) {
    if (!options.refresh || !options.refresh.store) {
      throw invalidArgument('refresh.store is required');
    }
    if (options.access?.expiresIn === undefined || options.refresh.expiresIn === undefined) {
      throw invalidArgument('expiresIn is required');
    }
  },
  mintAccess(payload, _secret, access) {
    if (failNextMint) {
      failNextMint = false;
      throw new Error('signer unavailable');
    }
    minted += 1;
    const ttl = Number.parseInt(access.expiresIn, 10);
    return { token: `access.${minted}`, expiresAt: new Date((Math.floor(Date.now() / 1000) + ttl) * 1000) };
  },
  mintSignedRefresh(_payload, _secret, _refresh, expiresInSec) {
    minted += 1;
    return `signed.${minted}.${expiresInSec}`;
  },
});

// Minimal Store with optional atomic markUsed.
function makeStore({ atomic }) {
  const map = new Map();
  const store = {
    async add(key, expiresAt, metadata) {
      map.set(key, { expiresAt, metadata });
    },
    async has(key) {
      return map.has(key);
    },
    async get(key) {
      return map.get(key) ?? null;
    },
    async delete(key) {
      map.delete(key);
    },
    async deleteAll(filter) {
      let n = 0;
      for (const [key, rec] of map) {
        if (rec.metadata && rec.metadata.familyId === filter.familyId) {
          map.delete(key);
          n += 1;
        }
      }
      return n;
    },
    size: () => map.size,
  };
  if (atomic) {
    store.markUsed = async (key, nowSec) => {
      const rec = map.get(key);
      if (!rec) {
        return null;
      }
      if (typeof rec.metadata.usedAt === 'number') {
        return { swapped: false, record: rec };
      }
      rec.metadata = { ...rec.metadata, usedAt: nowSec };
      return { swapped: true, record: rec };
    };
  }
  return store;
}

const opts = (store, extra = {}) => ({
  secret: { access: 'a', refresh: 'r' },
  access: { expiresIn: '60s' },
  refresh: { expiresIn: '1h', store, ...extra.refresh },
  ...extra.top,
});

for (const atomic of [true, false]) {
  const label = atomic ? 'atomic markUsed' : 'mutex fallback';

  test(`create: stores a hashed refresh record and returns the pair (${label})`, async () => {
    const store = makeStore({ atomic });
    const pair = await pairApi.create({ sub: 'u1' }, opts(store));
    assert.equal(typeof pair.accessToken, 'string');
    assert.equal(typeof pair.refreshToken, 'string');
    assert.equal(typeof pair.familyId, 'string');
    assert.ok(pair.refreshExpiresAt instanceof Date);
    assert.equal(store.size(), 1);
    // The plaintext is never the store key.
    assert.equal(await store.has(pair.refreshToken), false);
  });

  test(`rotate: issues a new pair and consumes the old refresh (${label})`, async () => {
    const store = makeStore({ atomic });
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const second = await pairApi.rotate(first.refreshToken, opts(store));
    assert.notEqual(second.refreshToken, first.refreshToken);
    assert.equal(second.familyId, first.familyId);
  });

  test(`rotate: reuse outside the grace window revokes the family (${label})`, async () => {
    const store = makeStore({ atomic });
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const second = await pairApi.rotate(first.refreshToken, opts(store));
    await assert.rejects(pairApi.rotate(first.refreshToken, opts(store)), { code: 'REFRESH_REUSED' });
    // The tombstone blocks the sibling too.
    await assert.rejects(pairApi.rotate(second.refreshToken, opts(store)), { code: 'REVOKED' });
  });

  test(`rotate: unknown refresh token is REVOKED (${label})`, async () => {
    const store = makeStore({ atomic });
    await assert.rejects(pairApi.rotate('nope', opts(store)), { code: 'REVOKED' });
  });

  test(`rotate: grace replay returns the same successor, no second lineage (${label})`, async () => {
    const store = makeStore({ atomic });
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const o = opts(store, { top: { reuseWindow: '30s' } });
    const second = await pairApi.rotate(first.refreshToken, o);
    const replay = await pairApi.rotate(first.refreshToken, o);
    assert.equal(replay.refreshToken, second.refreshToken);
    assert.equal(replay.familyId, first.familyId);
    // create + rotate wrote two records; the replay minted none.
    assert.equal(store.size(), 2);
  });

  test(`rotate: detectReuse:false lets a spent token rotate again (${label})`, async () => {
    const store = makeStore({ atomic });
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const o = opts(store, { top: { detectReuse: false } });
    await pairApi.rotate(first.refreshToken, o);
    const again = await pairApi.rotate(first.refreshToken, o);
    assert.equal(typeof again.refreshToken, 'string');
  });

  test(`rotate: concurrent rotation of one token never yields two pairs (${label})`, async () => {
    const store = makeStore({ atomic });
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const results = await Promise.allSettled([
      pairApi.rotate(first.refreshToken, opts(store)),
      pairApi.rotate(first.refreshToken, opts(store)),
    ]);
    // Serialised by the mutex: one wins. With atomic markUsed the loser tombstones
    // the family while the winner is still minting, so the winner is discarded too.
    const won = results.filter(r => r.status === 'fulfilled').length;
    assert.ok(won <= 1);
    if (!atomic) {
      assert.equal(won, 1);
    }
    const failed = results.filter(r => r.status === 'rejected');
    assert.ok(failed.length >= 1);
    assert.ok(failed.every(r => r.reason.code === 'REFRESH_REUSED'));
  });
}

test('rotate: reuseWindow above 60 seconds is rejected', async () => {
  const store = makeStore({ atomic: true });
  const first = await pairApi.create({ sub: 'u1' }, opts(store));
  await assert.rejects(pairApi.rotate(first.refreshToken, opts(store, { top: { reuseWindow: 61 } })), {
    code: 'INVALID_ARGUMENT',
  });
});

test('create: fractional or tiny tokenSize is INVALID_ARGUMENT', async () => {
  const store = makeStore({ atomic: true });
  for (const tokenSize of [1.5, 8, 0]) {
    await assert.rejects(pairApi.create({}, opts(store, { refresh: { tokenSize } })), { code: 'INVALID_ARGUMENT' });
  }
});

test('create: refresh.generate must return { plaintext, storeKey }', async () => {
  const store = makeStore({ atomic: true });
  await assert.rejects(pairApi.create({}, opts(store, { refresh: { generate: async () => ({}) } })), {
    code: 'INVALID_ARGUMENT',
  });
  const pair = await pairApi.create(
    {},
    opts(store, { refresh: { generate: async () => ({ plaintext: 'p', storeKey: 'k' }) } }),
  );
  assert.equal(pair.refreshToken, 'p');
  assert.equal(await store.has('k'), true);
});

test('create: opaque:false mints a signed refresh through the hook', async () => {
  const store = makeStore({ atomic: true });
  const pair = await pairApi.create({}, opts(store, { refresh: { opaque: false } }));
  assert.match(pair.refreshToken, /^signed\.\d+\.3600$/);
});

test('revoke: deletes one record; revokeAll removes the family and counts', async () => {
  const store = makeStore({ atomic: true });
  const first = await pairApi.create({}, opts(store));
  await pairApi.revoke(first.refreshToken, { store });
  assert.equal(store.size(), 0);

  const a = await pairApi.create({}, opts(store, { top: { familyId: 'fam' } }));
  await pairApi.create({}, opts(store, { top: { familyId: 'fam' } }));
  assert.ok(a);
  assert.equal(await pairApi.revokeAll('fam', { store }), 2);
});

test('revoke / revokeAll validate their arguments', async () => {
  await assert.rejects(pairApi.revoke('t', {}), { code: 'INVALID_ARGUMENT' });
  await assert.rejects(pairApi.revokeAll('', { store: makeStore({ atomic: true }) }), { code: 'INVALID_ARGUMENT' });
  await assert.rejects(pairApi.revokeAll('f', null), { code: 'INVALID_ARGUMENT' });
});

test('rotate: reuse still revokes the family when the store has no room for the tombstone', async () => {
  const store = makeStore({ atomic: true });
  const first = await pairApi.create({ sub: 'u1' }, opts(store));
  await pairApi.rotate(first.refreshToken, opts(store));
  const add = store.add;
  const capacity = store.size();
  store.add = async (key, ...rest) => {
    if (!(await store.has(key)) && store.size() >= capacity) {
      throw new FakeError('STORE_ERROR', 'store is full');
    }
    return add(key, ...rest);
  };
  await assert.rejects(
    () => pairApi.rotate(first.refreshToken, opts(store)),
    err => err.code === 'REFRESH_REUSED',
  );
  assert.equal(await store.has(`fam-revoked:${first.familyId}`), true);
  assert.equal(store.size(), 1); // only the tombstone is left
});

const registryStore = () =>
  createMemoryRegistryStore(
    { StoreError: FakeError, storeErrorCode: 'STORE_ERROR', parseIntervalSeconds: () => 300 },
    { gc: { strategy: 'lazy' } },
  );

const storeKinds = [
  ['registry memory store', registryStore],
  ['custom store with markUsed', () => makeStore({ atomic: true })],
  ['custom store without markUsed', () => makeStore({ atomic: false })],
];

for (const [label, mk] of storeKinds) {
  test(`rotate: a failed mint of the successor leaves the refresh token usable (${label})`, async () => {
    const store = mk();
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    failNextMint = true;
    await assert.rejects(() => pairApi.rotate(first.refreshToken, opts(store)), /signer unavailable/);
    const retried = await pairApi.rotate(first.refreshToken, opts(store));
    assert.equal(retried.familyId, first.familyId);
    // The parent is spent now: a replay is reuse.
    await assert.rejects(() => pairApi.rotate(first.refreshToken, opts(store)), { code: 'REFRESH_REUSED' });
  });
}

for (const atomic of [true, false]) {
  test(`rotate: a failed write of the successor leaves the refresh token usable (custom store, atomic ${atomic})`, async () => {
    const store = makeStore({ atomic });
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const add = store.add;
    let failed = false;
    store.add = async (key, expiresAt, metadata) => {
      // The successor is the only new unused record the rotation writes.
      if (!failed && metadata?.usedAt === null && !(await store.has(key))) {
        failed = true;
        throw new Error('ECONNRESET');
      }
      return add(key, expiresAt, metadata);
    };
    await assert.rejects(() => pairApi.rotate(first.refreshToken, opts(store)), { code: 'STORE_ERROR' });
    const retried = await pairApi.rotate(first.refreshToken, opts(store));
    assert.equal(retried.familyId, first.familyId);
  });
}

test('rotate: the registry store rotates in one atomic step', async () => {
  const store = registryStore();
  const first = await pairApi.create({ sub: 'u1' }, opts(store));
  const calls = [];
  for (const name of ['add', 'markUsed', 'get', 'has', 'rotate']) {
    const original = store[name];
    store[name] = (...args) => {
      calls.push(name);
      return original(...args);
    };
  }
  await pairApi.rotate(first.refreshToken, opts(store));
  assert.deepEqual(calls, ['get', 'rotate']);
});

const tick = () => new Promise(resolve => setTimeout(resolve, 2));

for (const [label, mk] of storeKinds) {
  test(`create: a familyId reused after reuse detection starts a family that rotates (${label})`, async () => {
    const store = mk();
    const o = opts(store, { top: { familyId: 'session-42' } });
    const first = await pairApi.create({ sub: 'u1' }, o);
    const second = await pairApi.rotate(first.refreshToken, opts(store));
    await assert.rejects(() => pairApi.rotate(first.refreshToken, opts(store)), { code: 'REFRESH_REUSED' });
    await assert.rejects(() => pairApi.rotate(second.refreshToken, opts(store)), { code: 'REVOKED' });

    await tick();
    const relogin = await pairApi.create({ sub: 'u1' }, o);
    assert.equal(relogin.familyId, 'session-42');
    const rotated = await pairApi.rotate(relogin.refreshToken, opts(store));
    assert.equal(rotated.familyId, 'session-42');
  });
}

// Hold the store's final rotation write until `release()` is called, so a
// revocation can land while the rotation is in flight.
function holdRotation(store) {
  let release;
  const gate = new Promise(resolve => (release = resolve));
  let reached;
  const arrived = new Promise(resolve => (reached = resolve));
  if (typeof store.rotate === 'function') {
    const original = store.rotate;
    store.rotate = async (...args) => {
      reached();
      await gate;
      return original(...args);
    };
  } else {
    const original = store.add;
    store.add = async (key, expiresAt, metadata) => {
      if (metadata?.usedAt === null && !(await store.has(key))) {
        reached();
        await gate;
      }
      return original(key, expiresAt, metadata);
    };
  }
  return { arrived, release };
}

for (const [label, mk] of storeKinds) {
  test(`revokeAll: a rotation in flight does not survive (${label})`, async () => {
    const store = mk();
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const { arrived, release } = holdRotation(store);
    const inFlight = pairApi.rotate(first.refreshToken, opts(store)).then(
      pair => ({ pair }),
      error => ({ error }),
    );
    await arrived;
    await pairApi.revokeAll(first.familyId, { store });
    release();
    const result = await inFlight;
    if (result.pair) {
      await assert.rejects(
        () => pairApi.rotate(result.pair.refreshToken, opts(store)),
        err => ['REVOKED', 'REFRESH_REUSED'].includes(err.code),
      );
    } else {
      assert.ok(['REVOKED', 'REFRESH_REUSED'].includes(result.error.code), result.error.message);
    }
    assert.equal(await store.has(`fam-revoked:${first.familyId}`), true);
  });

  test(`revoke: revoking a token that was already rotated revokes its successor (${label})`, async () => {
    const store = mk();
    const first = await pairApi.create({ sub: 'u1' }, opts(store));
    const second = await pairApi.rotate(first.refreshToken, opts(store));
    await pairApi.revoke(first.refreshToken, { store });
    await assert.rejects(
      () => pairApi.rotate(second.refreshToken, opts(store)),
      err => ['REVOKED', 'REFRESH_REUSED'].includes(err.code),
    );
  });

  test(`revoke: revoking an unused token leaves the rest of the family alone (${label})`, async () => {
    const store = mk();
    const a = await pairApi.create({ sub: 'u1' }, opts(store, { top: { familyId: 'fam' } }));
    const b = await pairApi.create({ sub: 'u1' }, opts(store, { top: { familyId: 'fam' } }));
    await pairApi.revoke(a.refreshToken, { store });
    await assert.rejects(() => pairApi.rotate(a.refreshToken, opts(store)), { code: 'REVOKED' });
    assert.equal((await pairApi.rotate(b.refreshToken, opts(store))).familyId, 'fam');
  });
}

test('revokeAll: the tombstone lives for options.expiresIn, 30 days by default', async () => {
  const store = registryStore();
  const now = Math.floor(Date.now() / 1000);
  await pairApi.revokeAll('f1', { store });
  const byDefault = (await store.get('fam-revoked:f1')).expiresAt - now;
  assert.ok(byDefault >= 30 * 86400 - 2 && byDefault <= 30 * 86400 + 2, String(byDefault));
  await pairApi.revokeAll('f2', { store, expiresIn: '7d' });
  const explicit = (await store.get('fam-revoked:f2')).expiresAt - now;
  assert.ok(explicit >= 7 * 86400 - 2 && explicit <= 7 * 86400 + 2, String(explicit));
  await assert.rejects(() => pairApi.revokeAll('f3', { store, expiresIn: 'soon' }), { code: 'INVALID_ARGUMENT' });
});
