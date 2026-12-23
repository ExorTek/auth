import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';

import { sign, verify, verifyJson, JwsError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64uJson = v => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url');

/** A compact HS256 JWS with an arbitrary protected header, signed by hand. */
function forge(header, payload = { a: 1 }) {
  const input = `${b64uJson(header)}.${b64uJson(payload)}`;
  return `${input}.${createHmac('sha256', SECRET).update(input).digest('base64url')}`;
}

const isCode = code => err => err instanceof JwsError && err.code === code;

test('verify: a kid that is not a string is refused before the resolver runs', async () => {
  for (const kid of [{ $ne: null }, ['a'], 5, null, true]) {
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
    assert.equal(called, false, `resolver must not see kid=${JSON.stringify(kid)}`);
  }
  const ok = await verify(forge({ alg: 'HS256', kid: 'k1' }), () => SECRET, { alg: ['HS256'] });
  assert.equal(ok.kid, 'k1');
});

test('verifyJson: a kid that is not a string is refused', async () => {
  const jws = { payload: b64uJson({ a: 1 }), protected: b64uJson({ alg: 'HS256', kid: 7 }) };
  const input = `${jws.protected}.${jws.payload}`;
  jws.signature = createHmac('sha256', SECRET).update(input).digest('base64url');
  await assert.rejects(() => verifyJson(jws, SECRET, { alg: ['HS256'] }), isCode(ErrorCode.INVALID_HEADER));
});

test('sign: a kid that is not a string is refused', async () => {
  for (const kid of [5, null, { a: 1 }]) {
    await assert.rejects(() => sign({ a: 1 }, SECRET, { alg: 'HS256', kid }), isCode(ErrorCode.INVALID_HEADER));
  }
});

test('crit: a spec-defined parameter may not be listed (RFC 7515 §4.1.11)', async () => {
  await assert.rejects(
    () => sign({ a: 1 }, SECRET, { alg: 'HS256', kid: 'k', crit: ['kid'] }),
    isCode(ErrorCode.INVALID_HEADER),
  );
  await assert.rejects(
    () => verify(forge({ alg: 'HS256', crit: ['alg'] }), SECRET, { alg: ['HS256'], knownCriticalHeaders: ['alg'] }),
    isCode(ErrorCode.INVALID_HEADER),
  );
});

test('crit: a listed name must be an own member of the header', async () => {
  await assert.rejects(
    () =>
      verify(forge({ alg: 'HS256', crit: ['toString'] }), SECRET, {
        alg: ['HS256'],
        knownCriticalHeaders: ['toString'],
      }),
    isCode(ErrorCode.INVALID_HEADER),
  );
});

test('options.header: must be an object, own members only, typed members', async () => {
  await assert.rejects(
    () => sign({ a: 1 }, SECRET, { alg: 'HS256', header: 'str' }),
    isCode(ErrorCode.INVALID_ARGUMENT),
  );
  await assert.rejects(
    () => sign({ a: 1 }, SECRET, { alg: 'HS256', header: JSON.parse('{"__proto__":{"alg":"none"}}') }),
    isCode(ErrorCode.INVALID_HEADER),
  );
  await assert.rejects(
    () => sign({ a: 1 }, SECRET, { alg: 'HS256', header: { typ: 123 } }),
    isCode(ErrorCode.INVALID_HEADER),
  );
  await assert.rejects(
    () => sign({ a: 1 }, SECRET, { alg: 'HS256', header: { kid: null } }),
    isCode(ErrorCode.INVALID_HEADER),
  );
  const token = await sign({ a: 1 }, SECRET, { alg: 'HS256', header: { typ: 'x+jwt', cty: 'json', x: 1 } });
  const { header } = await verify(token, SECRET, { alg: ['HS256'] });
  assert.deepEqual(header, { alg: 'HS256', typ: 'x+jwt', cty: 'json', x: 1 });
});

test('EdDSA: a small-order Ed25519 public JWK is refused as a verification key', async () => {
  const identity = Buffer.alloc(32);
  identity[0] = 1;
  const header = b64uJson({ alg: 'EdDSA' });
  const payload = b64uJson({ admin: true });
  // R = identity point, S = 0: verifies for every message under a small-order key
  const sig = Buffer.concat([identity, Buffer.alloc(32)]).toString('base64url');
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: identity.toString('base64url') };
  await assert.rejects(
    () => verify(`${header}.${payload}.${sig}`, jwk, { alg: ['EdDSA'] }),
    isCode(ErrorCode.INVALID_KEY),
  );
});
