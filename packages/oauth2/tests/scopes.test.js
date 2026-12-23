/**
 * The granted scope in a token response, as the providers write it.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { narrowedScopes } from '../src/flow/scopes.js';

test('a space-delimited grant (RFC 6749 §3.3)', () => {
  assert.deepEqual(narrowedScopes(['read', 'write'], 'read write'), []);
  assert.deepEqual(narrowedScopes(['read', 'write'], 'read'), ['write']);
});

test('a comma-separated grant (GitHub) is not reported as narrowed', () => {
  assert.deepEqual(narrowedScopes(['read:user', 'user:email'], 'read:user,user:email'), []);
  assert.deepEqual(narrowedScopes(['read:user', 'user:email'], 'read:user'), ['user:email']);
});

test('a JSON array grant (Twitch) is read too', () => {
  assert.deepEqual(narrowedScopes(['openid', 'user:read:email'], ['openid', 'user:read:email']), []);
  assert.deepEqual(narrowedScopes(['user:read:email', 'chat:read'], ['user:read:email', 7]), ['chat:read']);
});

test('no usable grant reports nothing', () => {
  assert.deepEqual(narrowedScopes(['read'], undefined), []);
  assert.deepEqual(narrowedScopes(['read'], ''), []);
  assert.deepEqual(narrowedScopes(['read'], []), []);
});
