import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { verify, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64 = value => Buffer.from(value).toString('base64url');

// Adds an `exp` an hour ahead unless the payload sets one: verify requires it.
function forge(payloadJson) {
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const body = payloadJson.includes('"exp"')
    ? payloadJson
    : `{"exp":${exp}${payloadJson === '{}' ? '' : ','}${payloadJson.slice(1)}`;
  const head = `${b64('{"alg":"HS256","typ":"JWT"}')}.${b64(body)}`;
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

// A string list option was iterated per character ('sub' required s, u, b)
// and a string limit compared as NaN, which switched the cap off.
test('requiredClaims / requiredScopes: must be arrays of strings', async () => {
  const token = forge('{"sub":"u","scope":"read"}');
  for (const value of ['sub', [1], ['sub', null], { 0: 'sub', length: 1 }]) {
    await invalidArgument(token, { requiredClaims: value });
    await invalidArgument(token, { requiredScopes: value });
  }
  const { payload } = await verify(token, SECRET, { alg: ['HS256'], requiredClaims: [], requiredScopes: ['read'] });
  assert.equal(payload.sub, 'u');
});

test('knownCriticalHeaders: a string or a non-iterable is refused', async () => {
  const token = forge('{"sub":"u"}');
  for (const value of ['exp', 5, {}, [1]]) {
    await invalidArgument(token, { knownCriticalHeaders: value });
  }
  const { payload } = await verify(token, SECRET, { alg: ['HS256'], knownCriticalHeaders: new Set(['x']) });
  assert.equal(payload.sub, 'u');
});

test('maxTokenSize: must be a non-negative safe integer', async () => {
  const token = forge('{"sub":"u"}');
  for (const value of ['8kb', '8192', NaN, -1, 1.5, Infinity, null]) {
    await invalidArgument(token, { maxTokenSize: value });
  }
  await assert.rejects(
    () => verify(token, SECRET, { alg: ['HS256'], maxTokenSize: 0 }),
    err => err instanceof JwtError && err.code === ErrorCode.TOKEN_TOO_LARGE,
  );
});
