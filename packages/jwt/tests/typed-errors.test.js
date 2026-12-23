import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';

import { sign, decode, JwtError, ErrorCode } from '../src/index.js';

const SECRET = randomBytes(32);
const b64 = value => Buffer.from(value).toString('base64url');

const isJwtError = code => err => err instanceof JwtError && err.code === code;

// node:crypto refuses PKCS#1 v1.5 padding with an rsa-pss key; that error
// escaped as a plain Error with an OpenSSL code.
test('sign: a key node:crypto cannot sign with under alg → INVALID_KEY with cause', async () => {
  const { privateKey } = generateKeyPairSync('rsa-pss', { modulusLength: 2048 });
  await assert.rejects(
    () => sign({ sub: 'u' }, privateKey, { alg: 'RS256', expiresIn: '5m' }),
    err => isJwtError(ErrorCode.INVALID_KEY)(err) && err.cause instanceof Error,
  );
});

test('sign: a payload JSON.stringify cannot serialise → INVALID_PAYLOAD with cause', async () => {
  const cyclic = { sub: 'u' };
  cyclic.self = cyclic;
  for (const payload of [{ n: 1n }, cyclic]) {
    await assert.rejects(
      () => sign(payload, SECRET, { alg: 'HS256', expiresIn: '5m' }),
      err => isJwtError(ErrorCode.INVALID_PAYLOAD)(err) && err.cause instanceof TypeError,
    );
  }
});

test('decode: a protected header that is not a JSON object → INVALID_HEADER', () => {
  for (const header of ['null', '[]', '"x"', '5']) {
    const token = `${b64(header)}.${b64('{"sub":"u"}')}.`;
    assert.throws(() => decode(token), isJwtError(ErrorCode.INVALID_HEADER));
  }
});
