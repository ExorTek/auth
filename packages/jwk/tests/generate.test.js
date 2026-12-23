import { test } from 'node:test';
import assert from 'node:assert/strict';

import { generateKeyPairSync } from 'node:crypto';

import { generate } from '../src/generate.js';
import { ErrorCode, exportJWK, validate } from '../src/index.js';

test('generate rejects an invalid use, key_ops or kid before generating', async () => {
  for (const bad of [{ use: 'signing' }, { key_ops: 'sign' }, { key_ops: [1] }, { kid: 42 }, { alg: 7 }]) {
    for (const kty of ['EC', 'RSA', 'OKP', 'oct']) {
      await assert.rejects(
        () => generate(kty, bad),
        err => err.code === 'INVALID_ARGUMENT',
        `${kty} ${JSON.stringify(bad)}`,
      );
    }
  }
});

test('generate and exportJWK refuse a use that conflicts with key_ops (RFC 7517 §4.3)', async () => {
  for (const bad of [
    { use: 'sig', key_ops: ['encrypt'] },
    { use: 'enc', key_ops: ['sign'] },
    { use: 'sig', key_ops: ['verify', 'wrapKey'] },
  ]) {
    for (const kty of ['EC', 'RSA', 'OKP', 'oct']) {
      await assert.rejects(
        () => generate(kty, bad),
        err => err.code === ErrorCode.KEY_OPS_CONFLICT,
        `${kty} ${JSON.stringify(bad)}`,
      );
    }
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    await assert.rejects(
      () => exportJWK(publicKey, bad),
      err => err.code === ErrorCode.KEY_OPS_CONFLICT,
      `exportJWK ${JSON.stringify(bad)}`,
    );
  }
});

test('generate output with use and key_ops passes validate', async () => {
  const { publicJwk, privateJwk } = await generate('EC', { use: 'sig', key_ops: ['sign', 'verify'] });
  assert.ok(validate(publicJwk));
  assert.ok(validate(privateJwk));
});

test('generate still accepts valid common options next to kty-specific ones', async () => {
  const { publicJwk } = await generate('EC', {
    curve: 'P-384',
    use: 'sig',
    kid: 'k',
    alg: 'ES384',
    key_ops: ['verify'],
  });
  assert.equal(publicJwk.crv, 'P-384');
  assert.deepEqual(publicJwk.key_ops, ['verify']);
});

test('generate: inherited names are not curves, and a bad exponent is a JwkError', async () => {
  const { JwkError } = await import('../src/index.js');
  for (const [kty, curve] of [
    ['EC', 'constructor'],
    ['EC', '__proto__'],
    ['OKP', 'toString'],
  ]) {
    await assert.rejects(
      () => generate(kty, { curve }),
      err => err instanceof JwkError && err.code === ErrorCode.UNSUPPORTED_CURVE,
      `${kty}/${curve}`,
    );
  }
  for (const publicExponent of [1, 2, 65536, 1.5, '65537', 2 ** 33 + 1]) {
    await assert.rejects(
      () => generate('RSA', { publicExponent }),
      err => err instanceof JwkError && err.code === ErrorCode.INVALID_ARGUMENT,
      `publicExponent=${publicExponent}`,
    );
  }
});

test('generate / toPublic: the public JWK carries the public counterpart of key_ops', async () => {
  const { toPublic } = await import('../src/index.js');
  const signing = await generate('EC', { key_ops: ['sign'] });
  assert.deepEqual(signing.privateJwk.key_ops, ['sign']);
  assert.deepEqual(signing.publicJwk.key_ops, ['verify']);
  assert.deepEqual(toPublic(signing.privateJwk).key_ops, ['verify']);

  const enc = await generate('RSA', { key_ops: ['decrypt', 'unwrapKey'] });
  assert.deepEqual(enc.publicJwk.key_ops, ['encrypt', 'wrapKey']);

  // derive* have no public counterpart: the member is dropped when nothing is left
  const ecdh = await generate('EC', { key_ops: ['deriveKey', 'deriveBits'] });
  assert.equal('key_ops' in ecdh.publicJwk, false);

  const plain = await generate('EC');
  assert.equal('key_ops' in plain.publicJwk, false);
});
