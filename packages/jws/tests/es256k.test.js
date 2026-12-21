import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVerify, generateKeyPairSync } from 'node:crypto';

import { sign, verify, decodeProtectedHeader, JwsError, ErrorCode } from '../src/index.js';

const k1 = () => generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
const p256 = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const b64u = s => Buffer.from(s, 'base64url');

test('ES256K: sign + verify roundtrip on secp256k1 (RFC 8812)', async () => {
  const { publicKey, privateKey } = k1();
  const token = await sign({ hi: 'there' }, privateKey, { alg: 'ES256K' });
  assert.equal(decodeProtectedHeader(token).alg, 'ES256K');
  const { payload } = await verify(token, publicKey, { alg: ['ES256K'] });
  assert.deepEqual(payload, { hi: 'there' });
});

test('ES256K: signature is 64-byte R||S and verifies with node:crypto over SHA-256', async () => {
  const { publicKey, privateKey } = k1();
  const token = await sign({ a: 1 }, privateKey, { alg: 'ES256K' });
  const [h, p, s] = token.split('.');
  assert.equal(b64u(s).length, 64);
  const ok = createVerify('sha256').update(`${h}.${p}`).verify({ key: publicKey, dsaEncoding: 'ieee-p1363' }, b64u(s));
  assert.equal(ok, true);
});

test('ES256K: a P-256 key is refused for ES256K', async () => {
  const { publicKey, privateKey } = p256();
  await assert.rejects(
    () => sign({ a: 1 }, privateKey, { alg: 'ES256K' }),
    err => err instanceof JwsError,
  );
  const k = k1();
  const token = await sign({ a: 1 }, k.privateKey, { alg: 'ES256K' });
  await assert.rejects(() => verify(token, publicKey, { alg: ['ES256K'] }), JwsError);
});

test('ES256K: a secp256k1 key is refused for ES256', async () => {
  const { privateKey } = k1();
  await assert.rejects(
    () => sign({ a: 1 }, privateKey, { alg: 'ES256' }),
    err => err instanceof JwsError,
  );
});

test('ES256K: tampered payload fails with INVALID_SIGNATURE', async () => {
  const { publicKey, privateKey } = k1();
  const token = await sign({ a: 1 }, privateKey, { alg: 'ES256K' });
  const [h, , s] = token.split('.');
  const forged = `${h}.${Buffer.from('{"a":2}').toString('base64url')}.${s}`;
  await assert.rejects(
    () => verify(forged, publicKey, { alg: ['ES256K'] }),
    err => err instanceof JwsError && err.code === ErrorCode.INVALID_SIGNATURE,
  );
});

test('ES256K: not in the allowlist is rejected', async () => {
  const { publicKey, privateKey } = k1();
  const token = await sign({ a: 1 }, privateKey, { alg: 'ES256K' });
  await assert.rejects(() => verify(token, publicKey, { alg: ['ES256'] }), JwsError);
});
