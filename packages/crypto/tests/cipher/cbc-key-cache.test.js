import { describe, it, mock } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { encryptSymmetric, decryptSymmetric, generateKey } from '../../src/cipher/index.js';

describe('aes-256-cbc: the HMAC / encryption key split is derived once per key', () => {
  it('100 encryptions and decryptions with one KeyObject run hkdfSync twice', async () => {
    const key = await generateKey('aes-256-cbc');
    const spy = mock.method(crypto, 'hkdfSync');
    try {
      for (let i = 0; i < 100; i++) {
        const enc = encryptSymmetric(`m${i}`, key, { algo: 'aes-256-cbc' });
        assert.equal(
          decryptSymmetric(enc.ciphertext, key, { algo: 'aes-256-cbc', iv: enc.iv, tag: enc.tag }).toString(),
          `m${i}`,
        );
      }
      assert.equal(spy.mock.callCount(), 2);
    } finally {
      spy.mock.restore();
    }
  });

  it('a different key gets its own sub-keys', async () => {
    const a = await generateKey('aes-256-cbc');
    const b = await generateKey('aes-256-cbc');
    const enc = encryptSymmetric('x', a, { algo: 'aes-256-cbc' });
    assert.throws(() => decryptSymmetric(enc.ciphertext, b, { algo: 'aes-256-cbc', iv: enc.iv, tag: enc.tag }));
  });
});
