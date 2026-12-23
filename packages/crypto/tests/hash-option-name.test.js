import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

import {
  hash,
  hmac,
  verifyHmac,
  signValue,
  unsignValue,
  fingerprint,
  pbkdf2,
  cipher,
  CryptoError,
  ErrorCode,
} from '../src/index.js';

const SALT = Buffer.alloc(16, 1);
const badArgument = err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT;

// Each entry: the old option name and a call that takes the digest options.
const CALLS = [
  ['hash', 'algo', o => hash('data', o)],
  ['hmac', 'algo', o => hmac('data', 'secret', o)],
  ['verifyHmac', 'algo', o => verifyHmac('data', hmac('data', 'secret', { hash: 'sha512' }), 'secret', o)],
  ['signValue', 'algo', o => signValue('value', 'secret'.repeat(4), o)],
  [
    'unsignValue',
    'algo',
    o => unsignValue(signValue('value', 'secret'.repeat(4), { hash: 'sha512' }), 'secret'.repeat(4), o),
  ],
  ['fingerprint', 'algo', o => fingerprint({ a: 1 }, o)],
  ['pbkdf2', 'digest', o => pbkdf2('pw', { salt: SALT, iterations: 1000, encoding: 'hex', ...o })],
];

describe('options.hash is the digest selector everywhere', () => {
  it('hash() reads options.hash', () => {
    assert.equal(hash('x', { hash: 'sha512' }), createHash('sha512').update('x').digest('hex'));
  });

  for (const [name, legacy, call] of CALLS) {
    it(`${name}: options.hash and the deprecated options.${legacy} agree`, async () => {
      const current = await call({ hash: 'sha512' });
      assert.deepEqual(current, await call({ [legacy]: 'sha512' }));
      assert.notDeepEqual(current, await call({ hash: 'sha256' }));
    });

    it(`${name}: two different names with different values are refused`, async () => {
      await assert.rejects(async () => call({ hash: 'sha256', [legacy]: 'sha512' }), badArgument);
    });
  }

  it('passphrase encryption: hash and kdf are interchangeable', async () => {
    const fromHash = await cipher.encryptWithPassphrase('secret', 'pw', { hash: 'sha256' });
    assert.equal((await cipher.decryptWithPassphrase(fromHash, 'pw', { kdf: 'sha256' })).toString(), 'secret');
    const fromKdf = await cipher.encryptWithPassphrase('secret', 'pw', { kdf: 'sha256' });
    assert.equal((await cipher.decryptWithPassphrase(fromKdf, 'pw', { hash: 'sha256' })).toString(), 'secret');
    await assert.rejects(cipher.encryptWithPassphrase('x', 'pw', { hash: 'sha256', kdf: 'sha512' }), badArgument);
    await assert.rejects(cipher.decryptWithPassphrase(fromKdf, 'pw', { hash: 'sha256', kdf: 'sha512' }), badArgument);
  });
});
