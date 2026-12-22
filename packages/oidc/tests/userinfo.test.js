import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildUserInfo } from '../src/internal/userinfo.js';

const stored = { name: 'Ada', email: 'ada@example.com', email_verified: true, phone_number: '+1', role: 'admin' };

test('only the claims of the granted scopes are released', () => {
  assert.deepEqual(buildUserInfo('u1', stored, ['openid', 'email']), {
    sub: 'u1',
    email: 'ada@example.com',
    email_verified: true,
  });
});

test('the claims policy narrows what a scope releases and never adds to it', () => {
  assert.deepEqual(buildUserInfo('u1', stored, ['profile', 'email'], ['email', 'role', 'phone_number']), {
    sub: 'u1',
    email: 'ada@example.com',
  });
});

test('sub comes from the token, not from the stored claims', () => {
  assert.deepEqual(buildUserInfo('u1', { sub: 'other' }, ['openid']), { sub: 'u1' });
});
