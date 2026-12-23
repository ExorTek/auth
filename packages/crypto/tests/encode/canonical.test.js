import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

import { encode, hmac, verifyHmac, sign, verify, CryptoError, ErrorCode } from '../../src/index.js';

const badEncoding = err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ENCODING;

describe('MAC and signature strings verify in exactly one spelling', () => {
  const secret = 'k';
  const data = 'payload';
  const hex = hmac(data, secret);
  const b64 = hmac(data, secret, { encoding: 'base64' });
  const b64url = hmac(data, secret, { encoding: 'base64url' });

  it('canonical spellings verify', () => {
    assert.equal(verifyHmac(data, hex, secret), true);
    assert.equal(verifyHmac(data, b64, secret, { encoding: 'base64' }), true);
    assert.equal(verifyHmac(data, b64url, secret, { encoding: 'base64url' }), true);
  });

  it('upper-case hex is refused', () => {
    assert.equal(verifyHmac(data, hex.toUpperCase(), secret), false);
  });

  it('base64 without padding or with surplus padding is refused', () => {
    assert.ok(b64.endsWith('='));
    assert.equal(verifyHmac(data, b64.replace(/=+$/, ''), secret, { encoding: 'base64' }), false);
    assert.equal(verifyHmac(data, `${b64}=`, secret, { encoding: 'base64' }), false);
  });

  it('base64url with padding is refused', () => {
    assert.equal(verifyHmac(data, `${b64url}=`, secret, { encoding: 'base64url' }), false);
  });

  it('sign / verify follow the same rule', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const algo = 'eddsa';
    const sigHex = sign('m', privateKey, { algo, encoding: 'hex' });
    const sigB64 = sign('m', privateKey, { algo, encoding: 'base64' });
    const sigUrl = sign('m', privateKey, { algo, encoding: 'base64url' });
    assert.equal(verify('m', sigHex, publicKey, { algo, encoding: 'hex' }), true);
    assert.equal(verify('m', sigHex.toUpperCase(), publicKey, { algo, encoding: 'hex' }), false);
    assert.equal(verify('m', sigB64, publicKey, { algo, encoding: 'base64' }), true);
    assert.equal(verify('m', sigB64.replace(/=+$/, ''), publicKey, { algo, encoding: 'base64' }), false);
    assert.equal(verify('m', sigUrl, publicKey, { algo, encoding: 'base64url' }), true);
    assert.equal(verify('m', `${sigUrl}==`, publicKey, { algo, encoding: 'base64url' }), false);
  });
});

describe('encode.*.decode is canonical by default, lenient with { loose: true }', () => {
  it('hex: lower case only by default', () => {
    assert.deepEqual(encode.hex.decode('deadbeef'), Buffer.from([0xde, 0xad, 0xbe, 0xef]));
    assert.throws(() => encode.hex.decode('DEADBEEF'), badEncoding);
    assert.deepEqual(encode.hex.decode('DEADBEEF', { loose: true }), Buffer.from([0xde, 0xad, 0xbe, 0xef]));
    assert.throws(() => encode.hex.decode('abc', { loose: true }), badEncoding);
  });

  it('base64url: unpadded only by default', () => {
    assert.deepEqual(encode.base64url.decode('QQ'), Buffer.from('A'));
    assert.throws(() => encode.base64url.decode('QQ=='), badEncoding);
    assert.deepEqual(encode.base64url.decode('QQ==', { loose: true }), Buffer.from('A'));
    assert.throws(() => encode.base64url.decode('QQ=', { loose: true }), badEncoding);
  });

  it('base64: canonical padded spelling only by default', () => {
    assert.deepEqual(encode.base64.decode('QUI='), Buffer.from('AB'));
    assert.throws(() => encode.base64.decode('QUJ='), badEncoding);
    assert.throws(() => encode.base64.decode('QUI'), badEncoding);
    assert.throws(() => encode.base64.decode('QUI=='), badEncoding);
    assert.deepEqual(encode.base64.decode('QUJ=', { loose: true }), Buffer.from('AB'));
    assert.deepEqual(encode.base64.decode('QUI', { loose: true }), Buffer.from('AB'));
  });

  it('options must be an object', () => {
    assert.throws(
      () => encode.hex.decode('aa', 'loose'),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('passphrase tokens in hex are read in lower case only', () => {
  it('an upper-cased hex token is INVALID_CIPHERTEXT', async () => {
    const { encryptWithPassphrase, decryptWithPassphrase } = await import('../../src/cipher/index.js');
    const opts = { encoding: 'hex' };
    const token = await encryptWithPassphrase('x', 'a passphrase', opts);
    assert.equal((await decryptWithPassphrase(token, 'a passphrase', opts)).toString(), 'x');
    await assert.rejects(
      decryptWithPassphrase(token.toUpperCase(), 'a passphrase', opts),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_CIPHERTEXT,
    );
  });
});
