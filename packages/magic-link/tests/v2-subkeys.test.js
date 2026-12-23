import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import {
  DEFAULT_PREFIX,
  createMagicLink,
  hashEmailValue,
  listPendingForEmail,
  revokeAllForEmail,
  verifyMagicLink,
} from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

const SECRET = 'v1-fixture-secret-0123456789abcdef';
const EMAIL = 'user@example.com';
const BASE_URL = 'https://myapp.com/auth/verify';
// 2100-01-01, so the memory store's wall-clock sweep never drops the fixtures.
const NOW = 4102444800000;

// Tokens and records exactly as @exortek/magic-link 3.0.0 issued them.
const V1 = {
  token:
    'mlink_v1.eyJpZCI6IjVDblh2Mkkta2ZhazBGbTJaWE9yOEEiLCJpYXQiOjQxMDI0NDQ4MDAsImV4cCI6NDEwMjQ0NTcwMCwiZWgiOiIwdU9OUHkyc3hueG00WTZYZjJZWjAzcGFocHZxOU54TVBkYjh4NnlIM21FIn0.55O6X15kDrnMXPTj1nf0pFh3oUsSrLv59IKk3Zwxpx8',
  record: { id: '5CnXv2I-kfak0Fm2ZXOr8A', email: EMAIL, createdAt: NOW, expiresAt: NOW + 900_000 },
};
const V1_CUSTOM = {
  token:
    'login_v1.eyJpZCI6ImJ5RXpPNWthYmZ1NE1sQzhJbHpfUmciLCJpYXQiOjQxMDI0NDQ4MDAsImV4cCI6NDEwMjQ0NTcwMCwiZWgiOiIwdU9OUHkyc3hueG00WTZYZjJZWjAzcGFocHZxOU54TVBkYjh4NnlIM21FIn0.qUdswV4WVj2Fq7VXunN2CaY4EL215CT8K8IbwOpzklg',
  record: { id: 'byEzO5kabfu4MlC8Ilz_Rg', email: EMAIL, createdAt: NOW, expiresAt: NOW + 900_000 },
};

const mac = (key, data) => createHmac('sha256', key).update(data).digest();
const sigKey = mac(SECRET, 'exortek/magic-link/v2/sig');
const emailKey = mac(SECRET, 'exortek/magic-link/v2/email');

const forge = (prefix, payload, key) => {
  const body = `${prefix}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}`;
  return `${body}.${mac(key, body).toString('base64url')}`;
};
const parse = token => {
  const [prefix, payload, tag] = token.split('.');
  return { prefix, payload: JSON.parse(Buffer.from(payload, 'base64url').toString()), tag };
};

async function withStore(fn) {
  const store = memoryStore();
  try {
    await fn(store);
  } finally {
    store._stop();
  }
}

const create = (store, extra) =>
  createMagicLink({ secret: SECRET, email: EMAIL, baseUrl: BASE_URL, expiresIn: '15m', now: NOW, store, ...extra });
const verify = (token, store, extra) => verifyMagicLink(token, { secret: SECRET, store, now: NOW, ...extra });

test('issues mlink_v2 tokens signed and email-hashed with separate sub-keys', () =>
  withStore(async store => {
    assert.equal(DEFAULT_PREFIX, 'mlink_v2');
    const { token } = await create(store);
    const { prefix, payload, tag } = parse(token);
    assert.equal(prefix, 'mlink_v2');

    const body = token.slice(0, token.lastIndexOf('.'));
    assert.equal(tag, mac(sigKey, body).toString('base64url'));
    assert.notEqual(tag, mac(SECRET, body).toString('base64url'));
    assert.notEqual(tag, mac(emailKey, body).toString('base64url'));

    assert.equal(payload.eh, mac(emailKey, EMAIL).toString('base64url'));
    assert.equal(payload.eh, hashEmailValue(SECRET, EMAIL));
    assert.notEqual(payload.eh, mac(SECRET, EMAIL).toString('base64url'));
    assert.notEqual(payload.eh, mac(sigKey, EMAIL).toString('base64url'));

    const res = await verify(token, store, { expectedEmail: EMAIL });
    assert.equal(res.valid, true);
  }));

for (const [name, fixture, prefix] of [
  ['default prefix', V1, undefined],
  ['explicit mlink_v1 prefix', V1, 'mlink_v1'],
  ['explicit DEFAULT_PREFIX', V1, DEFAULT_PREFIX],
  ['custom prefix', V1_CUSTOM, 'login_v1'],
]) {
  test(`v1 token still verifies after upgrade, once — ${name}`, () =>
    withStore(async store => {
      await store.put({ ...fixture.record });
      const res = await verify(fixture.token, store, { prefix, expectedEmail: 'User@Example.com' });
      assert.deepEqual(res, { valid: true, id: fixture.record.id, email: EMAIL });
      assert.deepEqual(await verify(fixture.token, store, { prefix }), { valid: false, reason: 'consumed' });
    }));
}

test('v1 token keeps its email checks', () =>
  withStore(async store => {
    await store.put({ ...V1.record });
    assert.deepEqual(await verify(V1.token, store, { expectedEmail: 'other@example.com' }), {
      valid: false,
      reason: 'email_mismatch',
    });
    await store.put({ ...V1.record, email: 'attacker@example.com' });
    assert.deepEqual(await verify(V1.token, store), { valid: false, reason: 'email_binding_mismatch' });
  }));

test('v1 records are still listed and revoked by email', () =>
  withStore(async store => {
    await store.put({ ...V1.record });
    await create(store);
    assert.equal((await listPendingForEmail(EMAIL, { store })).length, 2);
    assert.equal(await revokeAllForEmail(EMAIL, { store }), 2);
    assert.deepEqual(await verify(V1.token, store), { valid: false, reason: 'consumed' });
  }));

test('cross-version and tampered tokens are rejected', () =>
  withStore(async store => {
    const { token, id } = await create(store);
    const { payload, tag } = parse(token);
    const encoded = token.split('.')[1];
    const rejected = [
      `mlink_v1.${encoded}.${tag}`,
      V1.token.replace('mlink_v1.', 'mlink_v2.'),
      forge('mlink_v2', payload, SECRET),
      forge('mlink_v2', payload, emailKey),
      forge('mlink_v1', payload, sigKey),
      `mlink_v2.${Buffer.from(JSON.stringify({ ...payload, exp: payload.exp + 1 })).toString('base64url')}.${tag}`,
    ];
    for (const bad of rejected) {
      assert.deepEqual(await verify(bad, store), { valid: false, reason: 'bad_signature' }, bad);
    }
    // A v2 signature over a v1-style email hash does not bind.
    const stale = forge('mlink_v2', { ...payload, id, eh: mac(SECRET, EMAIL).toString('base64url') }, sigKey);
    assert.deepEqual(await verify(stale, store), { valid: false, reason: 'email_binding_mismatch' });
  }));

test('custom prefix issues sub-key tokens', () =>
  withStore(async store => {
    const { token } = await create(store, { prefix: 'login_v1' });
    const body = token.slice(0, token.lastIndexOf('.'));
    assert.equal(parse(token).tag, mac(sigKey, body).toString('base64url'));
    assert.equal(parse(token).payload.eh, mac(emailKey, EMAIL).toString('base64url'));
    assert.equal((await verify(token, store, { prefix: 'login_v1' })).valid, true);
    assert.deepEqual(await verify(token, store), { valid: false, reason: 'malformed' });
  }));

test('a different secret rejects both versions', () =>
  withStore(async store => {
    await store.put({ ...V1.record });
    const { token } = await create(store);
    const secret = randomBytes(32);
    for (const t of [token, V1.token]) {
      assert.deepEqual(await verify(t, store, { secret }), { valid: false, reason: 'bad_signature' });
    }
  }));

for (const prefix of ['mlink_v1', 'mlink_v2']) {
  test(`explicit prefix '${prefix}' at create time issues mlink_v2`, () =>
    withStore(async store => {
      const { token } = await create(store, { prefix });
      assert.equal(parse(token).prefix, 'mlink_v2');
    }));
}

for (const [name, fixture, prefix] of [
  ['default prefix', V1, undefined],
  ['custom prefix', V1_CUSTOM, 'login_v1'],
]) {
  test(`acceptLegacy: false refuses a raw-secret v1 token — ${name}`, () =>
    withStore(async store => {
      await store.put({ ...fixture.record });
      assert.deepEqual(await verify(fixture.token, store, { prefix, acceptLegacy: false }), {
        valid: false,
        reason: 'bad_signature',
      });
      const { token } = await create(store, { prefix });
      assert.equal((await verify(token, store, { prefix, acceptLegacy: false })).valid, true);
    }));
}

test('acceptLegacy must be a boolean', () =>
  withStore(async store => {
    await assert.rejects(verify(V1.token, store, { acceptLegacy: 'no' }), err => err.code === 'INVALID_ARGUMENT');
  }));
