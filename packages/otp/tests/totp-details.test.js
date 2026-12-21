import { test } from 'node:test';
import assert from 'node:assert/strict';
import { totp, verifyTotp, verifyTotpDetailed } from '../src/index.js';
import { OtpError } from '../src/internal/errors.js';

const SECRET = 'JBSWY3DPEHPK3PXP';
const T = 1234567890 * 1000;

function makeStore() {
  const map = new Map();
  return {
    keys: () => [...map.keys()],
    async incr(key) {
      const count = (map.get(key) ?? 0) + 1;
      map.set(key, count);
      return { count };
    },
  };
}

test('verifyTotpDetailed: reports matched counter and delta', async () => {
  const center = Math.floor(T / 1000 / 30);
  const past = totp(SECRET, { timestamp: T - 30_000 });
  const res = await verifyTotpDetailed(past, SECRET, { timestamp: T });
  assert.deepEqual(res, { valid: true, counter: center - 1, delta: -1 });
  const now = await verifyTotpDetailed(totp(SECRET, { timestamp: T }), SECRET, { timestamp: T });
  assert.equal(now.delta, 0);
});

test('verifyTotpDetailed: wrong code → { valid: false }', async () => {
  assert.deepEqual(await verifyTotpDetailed('000000', SECRET, { timestamp: T }), { valid: false });
  assert.deepEqual(await verifyTotpDetailed(undefined, SECRET, { timestamp: T }), { valid: false });
});

test('verifyTotp: stays boolean', async () => {
  assert.equal(await verifyTotp(totp(SECRET, { timestamp: T }), SECRET, { timestamp: T }), true);
});

test('afterCounter: a stateless last-step column rejects the second use', async () => {
  const code = totp(SECRET, { timestamp: T });
  const first = await verifyTotpDetailed(code, SECRET, { timestamp: T, afterCounter: 0 });
  assert.equal(first.valid, true);
  const again = await verifyTotpDetailed(code, SECRET, { timestamp: T + 20_000, afterCounter: first.counter });
  assert.equal(again.valid, false);
  assert.equal(await verifyTotp(code, SECRET, { timestamp: T + 20_000, afterCounter: first.counter }), false);
});

test('afterCounter: a newer step is still accepted', async () => {
  const first = await verifyTotpDetailed(totp(SECRET, { timestamp: T }), SECRET, { timestamp: T });
  const next = totp(SECRET, { timestamp: T + 30_000 });
  const res = await verifyTotpDetailed(next, SECRET, { timestamp: T + 30_000, afterCounter: first.counter });
  assert.equal(res.valid, true);
});

test('afterCounter: must be a non-negative integer', async () => {
  await assert.rejects(
    verifyTotpDetailed('123456', SECRET, { afterCounter: -1 }),
    err => err instanceof OtpError && err.code === 'INVALID_ARGUMENT',
  );
});

test('replay: missing key → INVALID_ARGUMENT', async () => {
  const code = totp(SECRET, { timestamp: T });
  await assert.rejects(
    verifyTotp(code, SECRET, { timestamp: T, replay: { store: makeStore() } }),
    err => err instanceof OtpError && err.code === 'INVALID_ARGUMENT',
  );
});

test('replay: store without incr → INVALID_ARGUMENT', async () => {
  const code = totp(SECRET, { timestamp: T });
  await assert.rejects(
    verifyTotp(code, SECRET, { timestamp: T, replay: { key: 'u1', store: {} } }),
    err => err instanceof OtpError && err.code === 'INVALID_ARGUMENT',
  );
});

test('replay: spelling variants of one secret share one marker', async () => {
  const store = makeStore();
  const code = totp(SECRET, { timestamp: T });
  const opts = { timestamp: T, replay: { key: 'u1', store } };
  assert.equal(await verifyTotp(code, SECRET, opts), true);
  assert.equal(await verifyTotp(code, SECRET.toLowerCase(), opts), false);
  assert.equal(await verifyTotp(code, 'JBSW Y3DP EHPK 3PXP', opts), false);
  assert.equal(store.keys().length, 1);
});

test('replay: 20 concurrent uses of one code → exactly one accepted', async () => {
  const store = makeStore();
  const code = totp(SECRET, { timestamp: T });
  const results = await Promise.all(
    Array.from({ length: 20 }, () => verifyTotp(code, SECRET, { timestamp: T, replay: { key: 'u1', store } })),
  );
  assert.equal(results.filter(Boolean).length, 1);
});
