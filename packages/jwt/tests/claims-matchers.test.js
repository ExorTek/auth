import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { verify, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64 = value => Buffer.from(value).toString('base64url');

// Raw payload text lets a test carry values JSON.stringify cannot produce (1e400).
// Adds an `exp` an hour ahead unless the payload sets one: verify requires it.
function forge(payloadJson) {
  const exp = Math.floor(Date.now() / 1000) + 3600;
  const body = payloadJson.includes('"exp"')
    ? payloadJson
    : `{"exp":${exp}${payloadJson === '{}' ? '' : ','}${payloadJson.slice(1)}`;
  const head = `${b64('{"alg":"HS256","typ":"JWT"}')}.${b64(body)}`;
  return `${head}.${createHmac('sha256', SECRET).update(head).digest('base64url')}`;
}

const reject = (token, options, code) =>
  assert.rejects(
    () => verify(token, SECRET, { alg: ['HS256'], ...options }),
    err => err instanceof JwtError && err.code === code,
  );

test('issuer: non-string iss cannot satisfy a RegExp matcher', async () => {
  await reject(forge('{"iss":["https://good.example"]}'), { issuer: /good/ }, ErrorCode.INVALID_ISSUER);
  await reject(forge('{"iss":{}}'), { issuer: /object/ }, ErrorCode.INVALID_ISSUER);
});

test('issuer: a /g RegExp gives the same answer on every call', async () => {
  const token = forge('{"iss":"good"}');
  const matcher = /good/g;
  for (let i = 0; i < 3; i++) {
    const { payload } = await verify(token, SECRET, { alg: ['HS256'], issuer: matcher });
    assert.equal(payload.iss, 'good');
  }
});

test('audience: a /y RegExp gives the same answer on every call', async () => {
  const token = forge('{"aud":"api"}');
  const matcher = /api/y;
  for (let i = 0; i < 3; i++) {
    const { payload } = await verify(token, SECRET, { alg: ['HS256'], audience: matcher });
    assert.equal(payload.aud, 'api');
  }
});

test('issuer: a /g RegExp inside an array matcher is stateless too', async () => {
  const token = forge('{"iss":"good"}');
  const matchers = [/good/g];
  for (let i = 0; i < 3; i++) {
    await verify(token, SECRET, { alg: ['HS256'], issuer: matchers });
  }
});
