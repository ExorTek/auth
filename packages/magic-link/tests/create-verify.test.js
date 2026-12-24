import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import {
  MagicLinkError,
  ErrorCode,
  createMagicLink,
  hashEmailValue,
  listPendingForEmail,
  revokeAllForEmail,
  verifyMagicLink,
} from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

const SECRET = randomBytes(32);
const BASE_URL = 'https://myapp.com/auth/verify';

test('round-trip: create → verify returns { valid: true, email }', async () => {
  const store = memoryStore();
  try {
    const { token, url } = await createMagicLink({
      secret: SECRET,
      email: 'user@example.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    assert.match(token, /^mlink_v2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    assert.match(url, new RegExp(`^${BASE_URL.replace('/', '\\/')}\\?token=`));
    const res = await verifyMagicLink(token, { secret: SECRET, store });
    assert.equal(res.valid, true);
    if (res.valid) assert.equal(res.email, 'user@example.com');
  } finally {
    store._stop();
  }
});

test('consume defaults to true — second verify with same token → consumed', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    const first = await verifyMagicLink(token, { secret: SECRET, store });
    assert.equal(first.valid, true);
    const second = await verifyMagicLink(token, { secret: SECRET, store });
    assert.equal(second.valid, false);
    assert.equal(second.reason, 'consumed');
  } finally {
    store._stop();
  }
});

test('consume: false — link stays valid for a second verify (two-phase flow)', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    const a = await verifyMagicLink(token, { secret: SECRET, store, consume: false });
    const b = await verifyMagicLink(token, { secret: SECRET, store, consume: false });
    assert.equal(a.valid, true);
    assert.equal(b.valid, true);
  } finally {
    store._stop();
  }
});

test('verify: malformed on bogus / non-string inputs', async () => {
  const store = memoryStore();
  try {
    for (const input of ['', 'nope', 'mlink_v0.a.b', 'mlink_v1.only-two', null]) {
      const res = await verifyMagicLink(input, { secret: SECRET, store });
      assert.equal(res.valid, false);
      assert.equal(res.reason, 'malformed');
    }
  } finally {
    store._stop();
  }
});

test('verify: wrong secret → bad_signature', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    const res = await verifyMagicLink(token, { secret: randomBytes(32), store });
    assert.equal(res.valid, false);
    assert.equal(res.reason, 'bad_signature');
  } finally {
    store._stop();
  }
});

test('verify: expired', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '5m',
      store,
      now: 1_000_000,
    });
    const res = await verifyMagicLink(token, {
      secret: SECRET,
      store,
      now: 1_000_000 + 6 * 60_000,
    });
    assert.equal(res.valid, false);
    assert.equal(res.reason, 'expired');
  } finally {
    store._stop();
  }
});

test('expectedEmail: match passes, wrong email fails (short-circuit via eh)', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'right@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    const ok = await verifyMagicLink(token, {
      secret: SECRET,
      store,
      expectedEmail: 'right@x.com',
    });
    assert.equal(ok.valid, true);
    // Wrong expected → email_mismatch even without touching the store,
    // because the payload carries eh (default hashEmail: true).
    const store2 = memoryStore();
    try {
      // Fresh store — proves the reject comes from eh, not from store lookup.
      const bad = await verifyMagicLink(token, {
        secret: SECRET,
        store: store2,
        expectedEmail: 'wrong@x.com',
      });
      assert.equal(bad.valid, false);
      assert.equal(bad.reason, 'email_mismatch');
    } finally {
      store2._stop();
    }
  } finally {
    store._stop();
  }
});

test('hashEmail: false — expectedEmail check still works via the store record', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'right@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      hashEmail: false,
      store,
    });
    const bad = await verifyMagicLink(token, {
      secret: SECRET,
      store,
      expectedEmail: 'wrong@x.com',
    });
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'email_mismatch');
  } finally {
    store._stop();
  }
});

test('email binding: poisoned store row swap detected via eh cross-check', async () => {
  const store = memoryStore();
  try {
    const { token, id } = await createMagicLink({
      secret: SECRET,
      email: 'real@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    // Simulate a poisoned store: swap the email under the same id.
    const rec = await store.getById(id);
    rec.email = 'attacker@x.com';
    await store.put(rec);
    const res = await verifyMagicLink(token, { secret: SECRET, store });
    assert.equal(res.valid, false);
    assert.equal(res.reason, 'email_binding_mismatch');
  } finally {
    store._stop();
  }
});

test('redirectTo + metadata are returned on successful verify', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      redirectTo: '/dashboard',
      metadata: { intent: 'login', ip: '1.2.3.4' },
      store,
    });
    const res = await verifyMagicLink(token, { secret: SECRET, store });
    assert.equal(res.valid, true);
    if (res.valid) {
      assert.equal(res.redirectTo, '/dashboard');
      assert.deepEqual(res.metadata, { intent: 'login', ip: '1.2.3.4' });
    }
  } finally {
    store._stop();
  }
});

test('maxPerEmail: exceeding cap throws RATE_LIMITED', async () => {
  const store = memoryStore();
  try {
    const opts = {
      secret: SECRET,
      email: 'spammer@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
      maxPerEmail: { count: 3, window: '1h' },
    };
    await createMagicLink(opts);
    await createMagicLink(opts);
    await createMagicLink(opts);
    await assert.rejects(
      createMagicLink(opts),
      err => err instanceof MagicLinkError && err.code === ErrorCode.RATE_LIMITED,
    );
  } finally {
    store._stop();
  }
});

test('maxPerEmail: distinct emails have independent counters', async () => {
  const store = memoryStore();
  try {
    const base = {
      secret: SECRET,
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
      maxPerEmail: { count: 2, window: '1h' },
    };
    await createMagicLink({ ...base, email: 'a@x.com' });
    await createMagicLink({ ...base, email: 'a@x.com' });
    // 'b' is fresh — should not be capped.
    await createMagicLink({ ...base, email: 'b@x.com' });
  } finally {
    store._stop();
  }
});

test('secret shorter than 32 bytes → INVALID_SECRET', async () => {
  const store = memoryStore();
  try {
    await assert.rejects(
      createMagicLink({
        secret: 'too-short',
        email: 'u@x.com',
        baseUrl: BASE_URL,
        expiresIn: '15m',
        store,
      }),
      err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_SECRET,
    );
  } finally {
    store._stop();
  }
});

test('bad email shape → INVALID_ARGUMENT', async () => {
  const store = memoryStore();
  try {
    for (const bad of ['not-an-email', '@x', 'x@', '', null]) {
      await assert.rejects(
        createMagicLink({
          secret: SECRET,
          email: bad,
          baseUrl: BASE_URL,
          expiresIn: '15m',
          store,
        }),
        err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
  } finally {
    store._stop();
  }
});

test('custom prefix round-trips; mismatch → malformed', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
      prefix: 'login_v1',
    });
    assert.ok(token.startsWith('login_v1.'));
    const ok = await verifyMagicLink(token, { secret: SECRET, store, prefix: 'login_v1' });
    assert.equal(ok.valid, true);
    const bad = await verifyMagicLink(token, { secret: SECRET, store }); // default prefix
    assert.equal(bad.valid, false);
    assert.equal(bad.reason, 'malformed');
  } finally {
    store._stop();
  }
});

test('url: appends ?token= when baseUrl has no query string', async () => {
  const store = memoryStore();
  try {
    const { url } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: 'https://x.com/verify',
      expiresIn: '15m',
      store,
    });
    assert.match(url, /^https:\/\/x\.com\/verify\?token=/);
  } finally {
    store._stop();
  }
});

test('url: appends &token= when baseUrl already has a query string', async () => {
  const store = memoryStore();
  try {
    const { url } = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: 'https://x.com/verify?lang=en',
      expiresIn: '15m',
      store,
    });
    assert.match(url, /\?lang=en&token=/);
  } finally {
    store._stop();
  }
});

test('listPendingForEmail: returns non-consumed, non-expired records only', async () => {
  const store = memoryStore();
  try {
    const a = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    // Consume one.
    await verifyMagicLink(a.token, { secret: SECRET, store });
    const pending = await listPendingForEmail('u@x.com', { store });
    assert.equal(pending.length, 1);
  } finally {
    store._stop();
  }
});

test('revokeAllForEmail: invalidates every pending link for the email', async () => {
  const store = memoryStore();
  try {
    const a = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    const b = await createMagicLink({
      secret: SECRET,
      email: 'u@x.com',
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
    });
    const n = await revokeAllForEmail('u@x.com', { store });
    assert.equal(n, 2);
    assert.equal((await verifyMagicLink(a.token, { secret: SECRET, store })).valid, false);
    assert.equal((await verifyMagicLink(b.token, { secret: SECRET, store })).valid, false);
  } finally {
    store._stop();
  }
});

test('hashEmailValue: deterministic + secret-namespaced', () => {
  const a = hashEmailValue(SECRET, 'x@y.com');
  const b = hashEmailValue(SECRET, 'x@y.com');
  const c = hashEmailValue(randomBytes(32), 'x@y.com');
  assert.equal(a, b);
  assert.notEqual(a, c);
});

test('email case and padding do not create a second identity', async () => {
  const store = memoryStore();
  try {
    const base = {
      secret: SECRET,
      baseUrl: BASE_URL,
      expiresIn: '15m',
      store,
      maxPerEmail: { count: 2, window: '1h' },
    };
    await createMagicLink({ ...base, email: 'victim@x.com' });
    await createMagicLink({ ...base, email: 'Victim@X.com' });
    // The rate limit is shared across spellings…
    await assert.rejects(
      createMagicLink({ ...base, email: ' VICTIM@x.com ' }),
      err => err instanceof MagicLinkError && err.code === ErrorCode.RATE_LIMITED,
    );
    // …and so is revocation.
    assert.equal(await revokeAllForEmail('VICTIM@X.COM', { store }), 2);
    assert.deepEqual(await listPendingForEmail('victim@x.com', { store }), []);
  } finally {
    store._stop();
  }
});

// Bounded memory store

const mint = (store, email, extra = {}) =>
  createMagicLink({ secret: SECRET, email, baseUrl: BASE_URL, expiresIn: '15m', store, ...extra });

test('a full rate-limit store throws STORE_FULL, not a bare Error', async () => {
  const store = memoryStore({ maxRateKeys: 3 });
  try {
    const maxPerEmail = { count: 1, window: '1h' };
    for (const e of ['a', 'b', 'c']) {
      await mint(store, `${e}@example.com`, { maxPerEmail });
      await mint(store, `${e}@example.com`, { maxPerEmail }).catch(() => {}); // over its cap: protected
    }
    await assert.rejects(
      mint(store, 'd@example.com', { maxPerEmail }),
      err => err instanceof MagicLinkError && err.code === ErrorCode.STORE_FULL && err.status === 503,
    );
    // existing keys keep working (and are still limited)
    await assert.rejects(mint(store, 'a@example.com', { maxPerEmail }), err => err.code === ErrorCode.RATE_LIMITED);
  } finally {
    store._stop();
  }
});

test('rate counters under their cap are evicted instead of locking issuance', async () => {
  const store = memoryStore({ maxRateKeys: 3 });
  try {
    const maxPerEmail = { count: 5, window: '1h' };
    for (let i = 0; i < 20; i++) {
      await mint(store, `user${i}@example.com`, { maxPerEmail });
    }
    const { token } = await mint(store, 'late@example.com', { maxPerEmail });
    assert.equal((await verifyMagicLink(token, { secret: SECRET, store })).valid, true);
  } finally {
    store._stop();
  }
});

test('a flood of requests cannot evict a pending link', async () => {
  const store = memoryStore({ maxRecords: 5 });
  try {
    const victim = await mint(store, 'victim@example.com');
    let refused = 0;
    for (let i = 0; i < 20; i++) {
      await mint(store, `junk${i}@example.com`).catch(err => {
        assert.equal(err.code, ErrorCode.STORE_FULL);
        refused += 1;
      });
    }
    assert.ok(refused > 0, 'the store must refuse new records once full of pending links');
    assert.equal((await verifyMagicLink(victim.token, { secret: SECRET, store })).valid, true);
  } finally {
    store._stop();
  }
});

test('a full store reclaims consumed and expired records before refusing', async () => {
  const store = memoryStore({ maxRecords: 2 });
  try {
    const a = await mint(store, 'a@example.com');
    await mint(store, 'b@example.com');
    await verifyMagicLink(a.token, { secret: SECRET, store }); // consumes a
    await mint(store, 'c@example.com'); // reclaims the consumed slot
    assert.equal(store._size(), 2);
  } finally {
    store._stop();
  }
});

test('maxPendingPerEmail revokes the oldest pending links beyond the cap', async () => {
  const store = memoryStore();
  try {
    const links = [];
    for (let i = 0; i < 4; i++) {
      links.push(await mint(store, 'multi@example.com', { maxPendingPerEmail: 2, now: Date.now() + i }));
    }
    const pending = await listPendingForEmail('multi@example.com', { store });
    assert.equal(pending.length, 2);
    assert.equal((await verifyMagicLink(links[0].token, { secret: SECRET, store })).valid, false);
    assert.equal((await verifyMagicLink(links[3].token, { secret: SECRET, store })).valid, true);
  } finally {
    store._stop();
  }
});

test('by default at most 5 links per email stay pending', async () => {
  const store = memoryStore();
  try {
    const links = [];
    for (let i = 0; i < 300; i++) {
      links.push(await mint(store, 'flood@example.com', { now: Date.now() + i }));
    }
    assert.equal((await listPendingForEmail('flood@example.com', { store })).length, 5);
    assert.equal((await verifyMagicLink(links[0].token, { secret: SECRET, store })).reason, 'consumed');
    assert.equal((await verifyMagicLink(links[299].token, { secret: SECRET, store })).valid, true);
  } finally {
    store._stop();
  }
});

test('maxPendingPerEmail: Infinity keeps every pending link', async () => {
  const store = memoryStore();
  try {
    for (let i = 0; i < 8; i++) {
      await mint(store, 'multi@example.com', { maxPendingPerEmail: Infinity });
    }
    assert.equal((await listPendingForEmail('multi@example.com', { store })).length, 8);
  } finally {
    store._stop();
  }
});

test('a store without listByEmail gets no default pending cap', async () => {
  const store = memoryStore();
  try {
    const bare = { put: store.put, getById: store.getById, consume: store.consume };
    for (let i = 0; i < 8; i++) {
      await mint(bare, 'multi@example.com');
    }
    assert.equal((await listPendingForEmail('multi@example.com', { store })).length, 8);
  } finally {
    store._stop();
  }
});

test('filler addresses cannot reset a per-email counter that sits at its cap', async () => {
  const store = memoryStore({ maxRateKeys: 500 });
  try {
    const maxPerEmail = { count: 3, window: '1h' };
    let minted = 0;
    for (let round = 0; round < 4; round++) {
      for (let i = 0; i < 3; i++) {
        await mint(store, 'target@example.com', { maxPerEmail }).then(
          () => (minted += 1),
          () => {},
        );
      }
      for (let i = 0; i < 520; i++) {
        await mint(store, `f${round}-${i}@example.com`, { maxPerEmail }).catch(() => {});
      }
    }
    assert.equal(minted, 3);
  } finally {
    store._stop();
  }
});

test('memoryStore caps rate counters at maxRecords by default', async () => {
  const store = memoryStore({ maxRecords: 2 });
  try {
    const maxPerEmail = { count: 1, window: '1h' };
    for (const e of ['a', 'b']) {
      const { token } = await mint(store, `${e}@example.com`, { maxPerEmail });
      await verifyMagicLink(token, { secret: SECRET, store }); // frees the record slot
      await mint(store, `${e}@example.com`, { maxPerEmail }).catch(() => {}); // over its cap: protected
    }
    await assert.rejects(
      mint(store, 'c@example.com', { maxPerEmail }),
      err => err.code === ErrorCode.STORE_FULL && /memoryIncrStore/.test(err.message),
    );
  } finally {
    store._stop();
  }
});

test('maxPendingPerEmail validates its value and needs listByEmail', async () => {
  const store = memoryStore();
  try {
    for (const bad of [0, -1, 1.5, '2', NaN, -Infinity]) {
      await assert.rejects(
        mint(store, 'a@example.com', { maxPendingPerEmail: bad }),
        err => err.code === 'INVALID_ARGUMENT',
      );
    }
    const bare = { put: store.put, getById: store.getById, consume: store.consume };
    await assert.rejects(
      mint(bare, 'a@example.com', { maxPendingPerEmail: 2 }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  } finally {
    store._stop();
  }
});

test('a consume reply other than true/1/false/0/null is a STORE_ERROR, never a success', async () => {
  const store = memoryStore();
  try {
    for (const reply of ['OK', { ok: 1 }, 2, undefined]) {
      const { token } = await mint(store, 'reply@example.com', { maxPendingPerEmail: Infinity });
      const odd = { ...store, getAndConsume: undefined, consume: async () => reply };
      await assert.rejects(
        verifyMagicLink(token, { secret: SECRET, store: odd }),
        err => err instanceof MagicLinkError && err.code === ErrorCode.STORE_ERROR,
        String(reply),
      );
    }
    for (const [reply, valid] of [
      [true, true],
      [1, true],
      [false, false],
      [0, false],
      [null, false],
    ]) {
      const { token } = await mint(store, 'reply@example.com', { maxPendingPerEmail: Infinity });
      const res = await verifyMagicLink(token, {
        secret: SECRET,
        store: { ...store, getAndConsume: undefined, consume: async () => reply },
      });
      assert.equal(res.valid, valid, String(reply));
      if (!valid) assert.equal(res.reason, 'consumed');
    }
  } finally {
    store._stop();
  }
});

test('addresses with control characters, angle brackets or quotes are refused', async () => {
  const store = memoryStore();
  try {
    for (const email of [
      'a\u0000@b.co',
      'a\u0008@b.co',
      'a@b.co\u0085',
      '<a@b.co>',
      '"a"@b.co',
      'a@b.co\r\nBcc: x@y.z',
    ]) {
      await assert.rejects(
        mint(store, email),
        err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT,
        JSON.stringify(email),
      );
      await assert.rejects(listPendingForEmail(email, { store }), err => err.code === ErrorCode.INVALID_ARGUMENT);
    }
  } finally {
    store._stop();
  }
});

test('a consuming verify reads and consumes in one store call when the store can', async () => {
  const store = memoryStore();
  try {
    const { token } = await mint(store, 'one@example.com');
    const calls = [];
    const spy = new Proxy(store, {
      get: (target, prop) =>
        typeof target[prop] === 'function'
          ? (...args) => {
              calls.push(prop);
              return target[prop](...args);
            }
          : target[prop],
    });
    assert.equal((await verifyMagicLink(token, { secret: SECRET, store: spy })).valid, true);
    assert.deepEqual(calls, ['getAndConsume']);
    assert.equal((await verifyMagicLink(token, { secret: SECRET, store: spy })).reason, 'consumed');
  } finally {
    store._stop();
  }
});

test('without an email hash, a wrong expectedEmail never consumes the link', async () => {
  const store = memoryStore();
  try {
    const { token } = await mint(store, 'owner@example.com', { hashEmail: false });
    const wrong = await verifyMagicLink(token, { secret: SECRET, store, expectedEmail: 'other@example.com' });
    assert.equal(wrong.reason, 'email_mismatch');
    assert.equal((await verifyMagicLink(token, { secret: SECRET, store })).valid, true);
  } finally {
    store._stop();
  }
});

test('a getAndConsume reply of the wrong shape is a STORE_ERROR', async () => {
  const store = memoryStore();
  try {
    const { token } = await mint(store, 'shape@example.com');
    for (const reply of ['OK', true, { record: {} }, { consumed: true }]) {
      await assert.rejects(
        verifyMagicLink(token, { secret: SECRET, store: { ...store, getAndConsume: async () => reply } }),
        err => err instanceof MagicLinkError && err.code === ErrorCode.STORE_ERROR,
      );
    }
    const missing = { ...store, getAndConsume: async () => null };
    assert.equal((await verifyMagicLink(token, { secret: SECRET, store: missing })).reason, 'not_found');
  } finally {
    store._stop();
  }
});

test('email validation pins dot edge cases and rejects long adversarial input fast', async () => {
  const store = memoryStore();
  try {
    for (const email of ['user@example.com', 'a@b.c', 'a@sub.domain.co.uk', 'a@a..b']) {
      const { token } = await createMagicLink({
        secret: SECRET,
        email,
        baseUrl: BASE_URL,
        expiresIn: '15m',
        store,
      });
      assert.ok(token);
    }
    for (const bad of [
      'no-at.com',
      'a@nodot',
      'a@.leadingdot',
      'a@trailing.',
      '@example.com',
      'a@b .com',
      'a@@b.com',
    ]) {
      await assert.rejects(
        createMagicLink({ secret: SECRET, email: bad, baseUrl: BASE_URL, expiresIn: '15m', store }),
        err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT,
        bad,
      );
    }
    const adversarial = `a@${'.'.repeat(50_000)} `;
    const start = performance.now();
    await assert.rejects(
      createMagicLink({ secret: SECRET, email: adversarial, baseUrl: BASE_URL, expiresIn: '15m', store }),
      err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    assert.ok(performance.now() - start < 50, 'adversarial email must reject in < 50 ms');
  } finally {
    store._stop();
  }
});
