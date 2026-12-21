import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  token,
  encryptSymmetric,
  generateKey,
  generateKeyPair,
  generateSignKeyPair,
  sign,
  encryptAsymmetric,
} from '../src/index.js';
import { CryptoError, ErrorCode } from '../src/errors.js';

const INHERITED = ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf'];

function isCoded(code) {
  return err => err instanceof CryptoError && err.code === code;
}

describe('option lookups ignore inherited Object.prototype keys', () => {
  for (const name of INHERITED) {
    it(`token rejects encoding "${name}"`, () => {
      assert.throws(() => token(32, { encoding: name }), isCoded(ErrorCode.INVALID_ARGUMENT));
    });

    it(`encryptSymmetric rejects algo "${name}" with UNSUPPORTED_ALGORITHM`, async () => {
      const key = await generateKey();
      await assert.rejects(
        async () => encryptSymmetric('x', key, { algo: name }),
        isCoded(ErrorCode.UNSUPPORTED_ALGORITHM),
      );
    });

    it(`generateKey rejects algo "${name}"`, async () => {
      await assert.rejects(async () => generateKey(name), isCoded(ErrorCode.UNSUPPORTED_ALGORITHM));
    });

    it(`generateKeyPair rejects algo "${name}"`, async () => {
      await assert.rejects(async () => generateKeyPair(name), isCoded(ErrorCode.UNSUPPORTED_ALGORITHM));
    });

    it(`generateSignKeyPair rejects algo "${name}"`, async () => {
      await assert.rejects(async () => generateSignKeyPair(name), isCoded(ErrorCode.UNSUPPORTED_ALGORITHM));
    });

    it(`sign rejects algo "${name}"`, async () => {
      const { privateKey } = await generateSignKeyPair('es256');
      await assert.rejects(async () => sign('x', privateKey, { algo: name }), isCoded(ErrorCode.UNSUPPORTED_ALGORITHM));
    });

    it(`encryptAsymmetric rejects algo "${name}"`, async () => {
      const { publicKey } = await generateKeyPair('rsa-oaep-256');
      await assert.rejects(
        async () => encryptAsymmetric('x', publicKey, { algo: name }),
        isCoded(ErrorCode.UNSUPPORTED_ALGORITHM),
      );
    });
  }
});
