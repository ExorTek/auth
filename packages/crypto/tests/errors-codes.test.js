import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { encryptSymmetric, decryptSymmetric, fingerprint, generateKey } from '../src/index.js';
import { CryptoError, ErrorCode } from '../src/errors.js';

const code = expected => err => err instanceof CryptoError && err.code === expected;

describe('every failure carries a CryptoError code', () => {
  it('a symmetric key whose length does not match the algorithm → INVALID_KEY', async () => {
    const key256 = await generateKey();
    assert.throws(() => encryptSymmetric('x', key256, { algo: 'aes-128-gcm' }), code(ErrorCode.INVALID_KEY));
    const key128 = crypto.createSecretKey(crypto.randomBytes(16));
    assert.throws(() => encryptSymmetric('x', key128), code(ErrorCode.INVALID_KEY));
    assert.throws(
      () => decryptSymmetric(Buffer.alloc(16), key128, { iv: Buffer.alloc(12), tag: Buffer.alloc(16) }),
      code(ErrorCode.INVALID_KEY),
    );
  });

  it('a duck-typed object that only looks like a KeyObject → INVALID_KEY', () => {
    const fake = { type: 'secret', symmetricKeySize: 32 };
    assert.throws(() => encryptSymmetric('x', fake), code(ErrorCode.INVALID_KEY));
  });

  it('fingerprint of deeply nested input → INVALID_ARGUMENT, not a RangeError', () => {
    let deep = {};
    const root = deep;
    for (let i = 0; i < 20_000; i++) {
      deep.n = {};
      deep = deep.n;
    }
    assert.throws(() => fingerprint(root), code(ErrorCode.INVALID_ARGUMENT));
    let arr = [];
    const top = arr;
    for (let i = 0; i < 20_000; i++) {
      const next = [];
      arr.push(next);
      arr = next;
    }
    assert.throws(() => fingerprint(top), code(ErrorCode.INVALID_ARGUMENT));
  });

  it('fingerprint still handles reasonable nesting', () => {
    let v = 1;
    for (let i = 0; i < 60; i++) {
      v = { v };
    }
    assert.match(fingerprint(v), /^[0-9a-f]{64}$/);
  });
});
