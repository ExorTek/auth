import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

import { cipher, encryptAsymmetric, decryptAsymmetric, encryptHybrid, decryptHybrid } from '../../src/cipher/index.js';
import { CryptoError, ErrorCode } from '../../src/errors.js';

const isCode = code => err => err instanceof CryptoError && err.code === code;

describe('cipher asymmetric: key type and size are enforced', () => {
  /** @type {Record<string, { publicKey: import('node:crypto').KeyObject, privateKey: import('node:crypto').KeyObject }>} */
  const weak = {};
  let good;

  before(() => {
    weak['rsa-512'] = generateKeyPairSync('rsa', { modulusLength: 512 });
    weak['rsa-1024'] = generateKeyPairSync('rsa', { modulusLength: 1024 });
    weak['rsa-pss-2048'] = generateKeyPairSync('rsa-pss', { modulusLength: 2048 });
    weak.ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    weak.ed25519 = generateKeyPairSync('ed25519');
    weak.x25519 = generateKeyPairSync('x25519');
    good = generateKeyPairSync('rsa', { modulusLength: 2048 });
  });

  for (const name of ['rsa-512', 'rsa-1024', 'rsa-pss-2048', 'ec', 'ed25519', 'x25519']) {
    it(`refuses a ${name} key in all four functions with INVALID_KEY`, () => {
      const { publicKey, privateKey } = weak[name];
      const ct = Buffer.alloc(256, 1);
      assert.throws(() => encryptAsymmetric('x', publicKey, { algo: 'rsa-oaep-256' }), isCode(ErrorCode.INVALID_KEY));
      assert.throws(() => decryptAsymmetric(ct, privateKey, { algo: 'rsa-oaep-256' }), isCode(ErrorCode.INVALID_KEY));
      assert.throws(() => encryptHybrid('x', publicKey), isCode(ErrorCode.INVALID_KEY));
      const envelope = { encryptedKey: ct, iv: Buffer.alloc(12), tag: Buffer.alloc(16), ciphertext: Buffer.alloc(1) };
      assert.throws(() => decryptHybrid(envelope, privateKey), isCode(ErrorCode.INVALID_KEY));
    });
  }

  it('names the 2048-bit floor', () => {
    assert.throws(
      () => encryptAsymmetric('x', weak['rsa-1024'].publicKey, { algo: 'rsa-oaep-256' }),
      err => isCode(ErrorCode.INVALID_KEY)(err) && /2048/.test(err.message),
    );
  });

  it('a plaintext too large for the key is INVALID_ARGUMENT naming the maximum', () => {
    assert.throws(
      () => encryptAsymmetric(Buffer.alloc(500), good.publicKey, { algo: 'rsa-oaep-256' }),
      err => isCode(ErrorCode.INVALID_ARGUMENT)(err) && /190 bytes/.test(err.message),
    );
    assert.throws(
      () => encryptAsymmetric(Buffer.alloc(500), good.publicKey, { algo: 'rsa-oaep' }),
      err => isCode(ErrorCode.INVALID_ARGUMENT)(err) && /214 bytes/.test(err.message),
    );
    // The largest allowed plaintext still round-trips.
    const max = Buffer.alloc(190, 7);
    const enc = encryptAsymmetric(max, good.publicKey, { algo: 'rsa-oaep-256' });
    assert.deepEqual(decryptAsymmetric(enc, good.privateKey, { algo: 'rsa-oaep-256' }), max);
  });

  it('polymorphic encrypt refuses aad with an asymmetric key', () => {
    assert.throws(
      () => cipher.encrypt('x', good.publicKey, { aad: Buffer.from('ctx') }),
      isCode(ErrorCode.INVALID_ARGUMENT),
    );
    assert.throws(
      () => cipher.decrypt(Buffer.alloc(256), good.privateKey, { aad: Buffer.from('ctx') }),
      isCode(ErrorCode.INVALID_ARGUMENT),
    );
  });

  it('a 2048-bit RSA key still works for both functions and hybrid', () => {
    const env = encryptHybrid('payload', good.publicKey);
    assert.equal(decryptHybrid(env, good.privateKey).toString(), 'payload');
  });
});
