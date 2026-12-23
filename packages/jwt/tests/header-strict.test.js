import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { verify, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64uJson = v => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');

/** A compact HS256 JWT with an arbitrary protected header, signed by hand. */
function forge(header, payload = { sub: 'u', exp: Math.floor(Date.now() / 1000) + 60 }) {
  const input = `${b64uJson(header)}.${b64uJson(payload)}`;
  return `${input}.${createHmac('sha256', SECRET).update(input).digest('base64url')}`;
}

const isCode = code => err => err instanceof JwtError && err.code === code;

test('verify: a kid that is not a string is refused before the resolver runs', async () => {
  for (const kid of [{ $ne: null }, ['a'], 5, null]) {
    let called = false;
    const resolver = () => {
      called = true;
      return SECRET;
    };
    await assert.rejects(
      () => verify(forge({ alg: 'HS256', kid }), resolver, { alg: ['HS256'] }),
      isCode(ErrorCode.INVALID_HEADER),
      `kid=${JSON.stringify(kid)}`,
    );
    assert.equal(called, false);
  }
  const ok = await verify(forge({ alg: 'HS256', kid: 'k1' }), () => SECRET, { alg: ['HS256'] });
  assert.equal(ok.kid, 'k1');
});

test('verify: crit may not list a spec-defined parameter, and listed names must be own members', async () => {
  await assert.rejects(
    () => verify(forge({ alg: 'HS256', crit: ['alg'] }), SECRET, { alg: ['HS256'], knownCriticalHeaders: ['alg'] }),
    isCode(ErrorCode.INVALID_HEADER),
  );
  await assert.rejects(
    () =>
      verify(forge({ alg: 'HS256', crit: ['toString'] }), SECRET, {
        alg: ['HS256'],
        knownCriticalHeaders: ['toString'],
      }),
    isCode(ErrorCode.INVALID_HEADER),
  );
});
