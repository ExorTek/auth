/**
 * `mapStandardClaims` reads `email_verified` as OIDC Core §5.1 defines it, a
 * boolean, and also as the string "true" some OPs put in UserInfo. Nothing
 * else counts as verified.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { mapStandardClaims } from '../src/index.js';

const map = email_verified => mapStandardClaims({ sub: 's', email: 'a@b.test', email_verified });

test('true and "true" are verified', () => {
  assert.equal(map(true).emailVerified, true);
  assert.equal(map('true').emailVerified, true);
});

test('every other value is not', () => {
  for (const value of [false, 'false', 'TRUE', 1, '1', 'yes', null, undefined, {}]) {
    assert.notEqual(map(value).emailVerified, true, JSON.stringify(value));
  }
});
