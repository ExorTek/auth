/**
 * Every ErrorCode answers with a deliberate HTTP status. A code left out of
 * `OAuth2Error.statuses` falls back to 500, which the login adapters turn into
 * a generic `server_error` and log as an internal failure.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ErrorCode, OAuth2Error } from '../src/index.js';

test('every ErrorCode has its own status', () => {
  const missing = Object.values(ErrorCode).filter(code => !Object.hasOwn(OAuth2Error.statuses, code));
  assert.deepEqual(missing, []);
});

test('a refused unverified email is a 403, not a server error', () => {
  assert.equal(new OAuth2Error(ErrorCode.EMAIL_UNVERIFIED, 'x').status, 403);
});
