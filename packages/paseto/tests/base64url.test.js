import { test } from 'node:test';
import assert from 'node:assert/strict';

import { encode } from '../src/internal/base64url.js';
import { PasetoError, ErrorCode } from '../src/index.js';

test('encode: a non-buffer input is INVALID_ARGUMENT with the cause attached', () => {
  assert.throws(
    () => encode('not bytes'),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT && err.cause instanceof TypeError,
  );
});
