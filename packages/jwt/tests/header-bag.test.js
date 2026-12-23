import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { sign, verify, decodeProtectedHeader, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);

const rejects = (options, code) =>
  assert.rejects(
    () => sign({ a: 1 }, SECRET, { alg: 'HS256', expiresIn: '5m', ...options }),
    err => err instanceof JwtError && err.code === code,
    JSON.stringify(options),
  );

// `alg` in the bag was dropped silently; `crit` and `b64` were emitted, and
// b64: false produced a token jwt.verify refuses and jws.verify reads as
// an unencoded payload.
test('options.header: alg, crit and b64 are refused', async () => {
  await rejects({ header: { alg: 'HS512' } }, ErrorCode.INVALID_HEADER);
  await rejects({ header: { x: 1, crit: ['x'] } }, ErrorCode.INVALID_HEADER);
  await rejects({ header: { b64: false } }, ErrorCode.INVALID_HEADER);
});

test('options.header: must be an object when set', async () => {
  for (const header of ['str', 5, true]) {
    await rejects({ header }, ErrorCode.INVALID_ARGUMENT);
  }
  const token = await sign({ a: 1 }, SECRET, { alg: 'HS256', expiresIn: '5m', header: null });
  assert.deepEqual(decodeProtectedHeader(token), { alg: 'HS256', typ: 'JWT' });
});

test('options.header: an own __proto__ member is refused', async () => {
  await rejects({ header: JSON.parse('{"__proto__":{"b64":false}}') }, ErrorCode.INVALID_HEADER);
});

test('typ / kid / cty must be strings, in the bag and as top-level options', async () => {
  await rejects({ header: { typ: 123 } }, ErrorCode.INVALID_HEADER);
  await rejects({ header: { kid: 5 } }, ErrorCode.INVALID_HEADER);
  await rejects({ header: { cty: {} } }, ErrorCode.INVALID_HEADER);
  await rejects({ kid: 5 }, ErrorCode.INVALID_HEADER);
  await rejects({ kid: null }, ErrorCode.INVALID_HEADER);
  await rejects({ typ: 123 }, ErrorCode.INVALID_HEADER);
});

test('crit: set through the dedicated option, checked against the header', async () => {
  const token = await sign({ a: 1 }, SECRET, { alg: 'HS256', expiresIn: '5m', header: { x: 1 }, crit: ['x'] });
  assert.deepEqual(decodeProtectedHeader(token), { alg: 'HS256', typ: 'JWT', x: 1, crit: ['x'] });
  const { payload } = await verify(token, SECRET, { alg: ['HS256'], knownCriticalHeaders: ['x'] });
  assert.equal(payload.a, 1);
  await rejects({ crit: ['alg'] }, ErrorCode.INVALID_HEADER);
  await rejects({ crit: ['missing'] }, ErrorCode.INVALID_HEADER);
});
