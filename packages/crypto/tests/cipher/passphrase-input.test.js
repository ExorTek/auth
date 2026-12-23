import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { encryptWithPassphrase } from '../../src/cipher/index.js';
import { pbkdf2 } from '../../src/index.js';
import { CryptoError, ErrorCode } from '../../src/errors.js';

const isCode = code => err => err instanceof CryptoError && err.code === code;

describe('encryptWithPassphrase: typed errors for bad input', () => {
  it('a non-string hash is UNSUPPORTED_ALGORITHM, not a raw TypeError', async () => {
    await assert.rejects(
      encryptWithPassphrase('x', 'pw', { kdf: 5, iterations: 1 }),
      isCode(ErrorCode.UNSUPPORTED_ALGORITHM),
    );
    await assert.rejects(encryptWithPassphrase('x', 'pw', { hash: 5 }), isCode(ErrorCode.UNSUPPORTED_ALGORITHM));
  });

  it('a prototype name as hash is UNSUPPORTED_ALGORITHM', async () => {
    for (const hash of ['constructor', '__proto__', 'toString', 'md5']) {
      await assert.rejects(
        encryptWithPassphrase('x', 'pw', { hash, iterations: 1 }),
        err => isCode(ErrorCode.UNSUPPORTED_ALGORITHM)(err) && !/native code/.test(err.message),
      );
    }
  });

  it('an empty passphrase is INVALID_ARGUMENT', async () => {
    await assert.rejects(encryptWithPassphrase('x', ''), isCode(ErrorCode.INVALID_ARGUMENT));
    await assert.rejects(encryptWithPassphrase('x', Buffer.alloc(0)), isCode(ErrorCode.INVALID_ARGUMENT));
  });
});

describe('pbkdf2: keyLength is capped', () => {
  const salt = Buffer.alloc(16, 1);

  it('a huge keyLength is INVALID_ARGUMENT, not a raw RangeError', async () => {
    await assert.rejects(pbkdf2('pw', { salt, iterations: 1, keyLength: 2 ** 31 }), isCode(ErrorCode.INVALID_ARGUMENT));
  });

  it('the cap is 255 × the digest length', async () => {
    await assert.rejects(
      pbkdf2('pw', { salt, iterations: 1, keyLength: 255 * 32 + 1, hash: 'sha256' }),
      err => isCode(ErrorCode.INVALID_ARGUMENT)(err) && /8160/.test(err.message),
    );
    const key = await pbkdf2('pw', { salt, iterations: 1, keyLength: 255 * 32, hash: 'sha256' });
    assert.equal(key.length, 8160);
  });
});
