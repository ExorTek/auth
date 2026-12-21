import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { MagicLinkError, ErrorCode, createMagicLink, verifyMagicLink } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';

const SECRET = randomBytes(32);

async function create(overrides) {
  const store = memoryStore();
  try {
    return await createMagicLink({
      secret: SECRET,
      email: 'user@example.com',
      baseUrl: 'https://myapp.com/auth/verify',
      expiresIn: '15m',
      store,
      ...overrides,
    });
  } finally {
    store._stop();
  }
}

function invalid(err) {
  return err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT;
}

test('redirectTo: same-origin relative paths are accepted', async () => {
  for (const redirectTo of ['/', '/dashboard', '/a/b?x=1#frag']) {
    await assert.doesNotReject(create({ redirectTo }), redirectTo);
  }
});

test('redirectTo: absolute, protocol-relative and scheme URLs are refused by default', async () => {
  for (const redirectTo of [
    'https://evil.example/phish',
    '//evil.example',
    '/\\evil.example',
    '\\\\evil.example',
    'javascript:alert(1)',
    'dashboard',
    '/ok\r\nSet-Cookie: a=b',
    '/tab\there',
    '',
  ]) {
    await assert.rejects(create({ redirectTo }), invalid, JSON.stringify(redirectTo));
  }
});

test('redirectTo: allowedRedirectOrigins admits exact origins only', async () => {
  const allowedRedirectOrigins = ['https://app.example'];
  await assert.doesNotReject(create({ redirectTo: 'https://app.example/home', allowedRedirectOrigins }));
  for (const redirectTo of [
    'https://app.example.evil.net/home',
    'http://app.example/home',
    'https://evil.example/home',
    'https://app.example@evil.example/',
  ]) {
    await assert.rejects(create({ redirectTo, allowedRedirectOrigins }), invalid, redirectTo);
  }
});

test('allowedRedirectOrigins must be an array of http(s) origins', async () => {
  await assert.rejects(create({ allowedRedirectOrigins: 'https://app.example' }), invalid);
  await assert.rejects(create({ allowedRedirectOrigins: ['https://app.example/path'] }), invalid);
  await assert.rejects(create({ allowedRedirectOrigins: ['javascript:alert(1)'] }), invalid);
});

test('baseUrl: https is required, plain http only for loopback or with allowInsecureBaseUrl', async () => {
  await assert.rejects(create({ baseUrl: 'http://app.example/verify' }), invalid);
  await assert.rejects(create({ baseUrl: 'javascript:alert(1)//' }), invalid);
  await assert.rejects(create({ baseUrl: '/relative' }), invalid);
  await assert.doesNotReject(create({ baseUrl: 'http://localhost:3000/verify' }));
  await assert.doesNotReject(create({ baseUrl: 'http://127.0.0.1:3000/verify' }));
  await assert.doesNotReject(create({ baseUrl: 'http://app.example/verify', allowInsecureBaseUrl: true }));
});

test('redirectTo still round-trips through verify', async () => {
  const store = memoryStore();
  try {
    const { token } = await createMagicLink({
      secret: SECRET,
      email: 'user@example.com',
      baseUrl: 'https://myapp.com/auth/verify',
      expiresIn: '15m',
      redirectTo: '/welcome',
      store,
    });
    const res = await verifyMagicLink(token, { secret: SECRET, store });
    assert.equal(res.valid && res.redirectTo, '/welcome');
  } finally {
    store._stop();
  }
});

test('expiresIn: refuses more than 24h unless maxExpiresIn raises the ceiling', async () => {
  await assert.rejects(create({ expiresIn: '365d' }), invalid);
  await assert.rejects(create({ expiresIn: '25h' }), invalid);
  await assert.doesNotReject(create({ expiresIn: '24h' }));
  await assert.doesNotReject(create({ expiresIn: '7d', maxExpiresIn: '7d' }));
  await assert.rejects(create({ expiresIn: '8d', maxExpiresIn: '7d' }), invalid);
});

test('maxExpiresIn must be a positive duration', async () => {
  await assert.rejects(create({ maxExpiresIn: '0s' }), invalid);
  await assert.rejects(create({ maxExpiresIn: 'soon' }), invalid);
});
