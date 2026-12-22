import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync } from 'node:crypto';

import { pbkdf2, SUPPORTED_PBKDF2_HASHES } from '../../src/index.js';
import { CryptoError, ErrorCode } from '../../src/errors.js';

describe('pbkdf2', () => {
  const salt = Buffer.from('0123456789abcdef', 'utf8');

  it('returns a Buffer of the requested length by default', async () => {
    const key = await pbkdf2('passphrase', { salt, iterations: 1000 });
    assert.ok(Buffer.isBuffer(key));
    assert.equal(key.length, 32);
  });

  it('is deterministic under the same (password, salt, iterations, keyLength, digest) tuple', async () => {
    const opts = { salt, iterations: 1000, keyLength: 32, digest: 'sha256' };
    const a = await pbkdf2('pass', opts);
    const b = await pbkdf2('pass', opts);
    assert.deepEqual(a, b);
  });

  it('produces different keys for different salts', async () => {
    const a = await pbkdf2('pass', { salt: Buffer.from('a'.repeat(16)), iterations: 1000 });
    const b = await pbkdf2('pass', { salt: Buffer.from('b'.repeat(16)), iterations: 1000 });
    assert.notDeepEqual(a, b);
  });

  it('produces different keys for different passwords', async () => {
    const a = await pbkdf2('pass-a', { salt, iterations: 1000 });
    const b = await pbkdf2('pass-b', { salt, iterations: 1000 });
    assert.notDeepEqual(a, b);
  });

  it('honors keyLength option', async () => {
    for (const keyLength of [16, 32, 64, 128]) {
      const key = await pbkdf2('pass', { salt, iterations: 1000, keyLength });
      assert.equal(key.length, keyLength);
    }
  });

  it('honors encoding option', async () => {
    const hex = await pbkdf2('pass', { salt, iterations: 1000, encoding: 'hex' });
    const b64u = await pbkdf2('pass', { salt, iterations: 1000, encoding: 'base64url' });
    const buf = await pbkdf2('pass', { salt, iterations: 1000, encoding: 'buffer' });
    assert.equal(typeof hex, 'string');
    assert.equal(typeof b64u, 'string');
    assert.ok(Buffer.isBuffer(buf));
    assert.deepEqual(Buffer.from(hex, 'hex'), buf);
    assert.deepEqual(Buffer.from(b64u, 'base64url'), buf);
  });

  it('supports each documented digest', async () => {
    for (const digest of SUPPORTED_PBKDF2_HASHES) {
      const key = await pbkdf2('pass', { salt, iterations: 1000, digest });
      assert.equal(key.length, 32);
    }
  });

  it('accepts string or Buffer for both password and salt', async () => {
    const a = await pbkdf2('pass', { salt: 'saltysalt', iterations: 1000 });
    const b = await pbkdf2(Buffer.from('pass'), { salt: Buffer.from('saltysalt'), iterations: 1000 });
    assert.deepEqual(a, b);
  });

  it('requires salt', async () => {
    await assert.rejects(
      () => pbkdf2('pass'),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(
      () => pbkdf2('pass', {}),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  it('rejects unsupported digest', async () => {
    await assert.rejects(
      () => pbkdf2('pass', { salt, digest: 'md5' }),
      err => err instanceof CryptoError && err.code === ErrorCode.UNSUPPORTED_ALGORITHM,
    );
  });

  it('rejects non-positive iterations and keyLength', async () => {
    await assert.rejects(
      () => pbkdf2('pass', { salt, iterations: 0 }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    await assert.rejects(
      () => pbkdf2('pass', { salt, keyLength: -1 }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

// RFC 7914 section 11 publishes PBKDF2-HMAC-SHA-256 vectors (RFC 8018 itself
// has none; RFC 6070 is SHA-1 only, which this library does not offer).
describe('pbkdf2 RFC 7914 section 11 vectors', () => {
  it('P="passwd", S="salt", c=1, dkLen=64', async () => {
    const key = await pbkdf2('passwd', {
      salt: 'salt',
      iterations: 1,
      keyLength: 64,
      digest: 'sha256',
      encoding: 'hex',
    });
    assert.equal(
      key,
      '55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783',
    );
  });

  it('P="Password", S="NaCl", c=80000, dkLen=64', async () => {
    const key = await pbkdf2('Password', {
      salt: 'NaCl',
      iterations: 80000,
      keyLength: 64,
      digest: 'sha256',
      encoding: 'hex',
    });
    assert.equal(
      key,
      '4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d',
    );
  });
});

describe('pbkdf2 default iterations', () => {
  it('follows the shared table per digest', async () => {
    const salt = Buffer.alloc(16, 1);
    for (const [digest, iterations] of [
      ['sha256', 600_000],
      ['sha384', 600_000],
      ['sha512', 210_000],
    ]) {
      const key = await pbkdf2('pw', { salt, digest });
      assert.deepEqual(key, pbkdf2Sync('pw', salt, iterations, 32, digest), digest);
    }
  });
});
