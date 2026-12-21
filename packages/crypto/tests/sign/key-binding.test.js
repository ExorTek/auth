import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { sign, verify } from '../../src/index.js';
import { CryptoError, ErrorCode } from '../../src/errors.js';

describe('sign / verify — algo is bound to the key type, curve and size', () => {
  const generate = async () => ({
    rsa: crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }),
    'rsa-1024': crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }),
    p256: crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
    p384: crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }),
    p521: crypto.generateKeyPairSync('ec', { namedCurve: 'secp521r1' }),
    ed: crypto.generateKeyPairSync('ed25519'),
  });
  const MATCH = {
    rs256: 'rsa',
    rs384: 'rsa',
    rs512: 'rsa',
    ps256: 'rsa',
    ps384: 'rsa',
    ps512: 'rsa',
    es256: 'p256',
    es384: 'p384',
    es512: 'p521',
    eddsa: 'ed',
  };
  const invalidKey = err => err instanceof CryptoError && err.code === ErrorCode.INVALID_KEY;

  it('every algo accepts only its own key and refuses every other pair', async () => {
    const keys = await generate();
    for (const [algo, own] of Object.entries(MATCH)) {
      for (const [name, pair] of Object.entries(keys)) {
        if (name === 'rsa-1024') {
          continue;
        }
        if (name === own) {
          const sig = sign('m', pair.privateKey, { algo });
          assert.equal(verify('m', sig, pair.publicKey, { algo, encoding: undefined }), true, `${algo}/${name}`);
        } else {
          assert.throws(() => sign('m', pair.privateKey, { algo }), invalidKey, `sign ${algo}/${name}`);
          assert.throws(
            () => verify('m', Buffer.alloc(64), pair.publicKey, { algo }),
            invalidKey,
            `verify ${algo}/${name}`,
          );
        }
      }
    }
  });

  it('refuses RSA keys under 2048 bits', async () => {
    const { 'rsa-1024': weak } = await generate();
    for (const algo of ['rs256', 'ps256']) {
      assert.throws(() => sign('m', weak.privateKey, { algo }), invalidKey);
      assert.throws(() => verify('m', Buffer.alloc(128), weak.publicKey, { algo }), invalidKey);
    }
  });
});

describe('sign — OpenSSL refusals surface as CryptoError', () => {
  it('an RSA-PSS key restricted to sha256 cannot sign ps512: INVALID_KEY, not a raw OpenSSL error', () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa-pss', {
      modulusLength: 2048,
      hashAlgorithm: 'sha256',
      mgf1HashAlgorithm: 'sha256',
      saltLength: 32,
    });
    assert.throws(
      () => sign('x', privateKey, { algo: 'ps512' }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_KEY && err.cause instanceof Error,
    );
  });
});
