import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { verify, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64 = value => Buffer.from(value).toString('base64url');

// Raw payload text lets a test carry values JSON.stringify cannot produce (1e400).
function forge(payloadJson) {
  const head = `${b64('{"alg":"HS256","typ":"JWT"}')}.${b64(payloadJson)}`;
  return `${head}.${createHmac('sha256', SECRET).update(head).digest('base64url')}`;
}

const reject = (token, options, code) =>
  assert.rejects(
    () => verify(token, SECRET, { alg: ['HS256'], ...options }),
    err => err instanceof JwtError && err.code === code,
  );

const now = Math.floor(Date.now() / 1000);

// JOSE-06 — numeric dates
test('exp: non-finite NumericDate (1e400) → INVALID_PAYLOAD', async () => {
  await reject(forge('{"exp":1e400}'), {}, ErrorCode.INVALID_PAYLOAD);
});

test('nbf: non-finite NumericDate → INVALID_PAYLOAD', async () => {
  await reject(forge('{"nbf":-1e400}'), {}, ErrorCode.INVALID_PAYLOAD);
});

test('iat: non-finite NumericDate → INVALID_PAYLOAD', async () => {
  await reject(forge('{"iat":1e400}'), { maxAge: 60 }, ErrorCode.INVALID_PAYLOAD);
});

test('maxAge: iat in the future is not "fresh" → INVALID_PAYLOAD', async () => {
  await reject(forge(`{"iat":${now + 100000}}`), { maxAge: 60 }, ErrorCode.INVALID_PAYLOAD);
});

test('maxAge: iat inside clockTolerance of now still passes', async () => {
  const { payload } = await verify(forge(`{"iat":${now + 5}}`), SECRET, {
    alg: ['HS256'],
    maxAge: 60,
    clockTolerance: 10,
  });
  assert.equal(payload.iat, now + 5);
});

test('clockTolerance: negative value is refused', async () => {
  await reject(forge(`{"exp":${now + 60}}`), { clockTolerance: -5 }, ErrorCode.INVALID_ARGUMENT);
});

test('requiredClaims: inherited names are not "present"', async () => {
  await reject(forge('{"sub":"u"}'), { requiredClaims: ['toString'] }, ErrorCode.MISSING_CLAIM);
  await reject(forge('{"sub":"u"}'), { requiredClaims: ['constructor'] }, ErrorCode.MISSING_CLAIM);
});

test('requireExp: token without exp → MISSING_CLAIM', async () => {
  await reject(forge('{"sub":"u"}'), { requireExp: true }, ErrorCode.MISSING_CLAIM);
});

test('requireExp: token with exp passes', async () => {
  const { payload } = await verify(forge(`{"exp":${now + 60}}`), SECRET, { alg: ['HS256'], requireExp: true });
  assert.equal(payload.exp, now + 60);
});

test('requireExp: off by default, exp-less tokens still verify', async () => {
  const { payload } = await verify(forge('{"sub":"u"}'), SECRET, { alg: ['HS256'] });
  assert.equal(payload.sub, 'u');
});
