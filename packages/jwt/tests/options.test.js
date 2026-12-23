import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { verify, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64 = value => Buffer.from(value).toString('base64url');

function forge(payloadJson) {
  const head = `${b64('{"alg":"HS256","typ":"JWT"}')}.${b64(payloadJson)}`;
  return `${head}.${createHmac('sha256', SECRET).update(head).digest('base64url')}`;
}

const invalidArgument = (token, options) =>
  assert.rejects(
    () => verify(token, SECRET, { alg: ['HS256'], ...options }),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
  );

const now = Math.floor(Date.now() / 1000);

// An Invalid Date turned every time comparison into a comparison with NaN,
// so an expired token passed; a number or a string was silently ignored.
test('currentDate: anything but a valid Date → INVALID_ARGUMENT', async () => {
  const expired = forge(`{"exp":${now - 100000}}`);
  for (const currentDate of [new Date(NaN), new Date('garbage'), 123, '2026-01-01', null, {}]) {
    await invalidArgument(expired, { currentDate });
  }
});

test('currentDate: a valid Date still drives the clock', async () => {
  const token = forge(`{"exp":${now - 100}}`);
  const { payload } = await verify(token, SECRET, { alg: ['HS256'], currentDate: new Date((now - 200) * 1000) });
  assert.equal(payload.exp, now - 100);
});
