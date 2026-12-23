import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { signValue, unsignValue, hmac, verifyHmac } from '../../src/hash/index.js';
import { CryptoError, ErrorCode } from '../../src/errors.js';

const isInvalid = err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT;

describe('signValue / unsignValue: secret length', () => {
  for (const [label, secret] of [
    ['empty string', ''],
    ['empty Buffer', Buffer.alloc(0)],
    ['5-byte string', 'short'],
    ['15-byte Buffer', Buffer.alloc(15, 1)],
  ]) {
    it(`refuses a ${label}`, () => {
      assert.throws(() => signValue('x', secret), isInvalid);
      assert.throws(() => unsignValue('x.abc', secret), isInvalid);
    });
  }

  it('counts UTF-8 bytes, not characters', () => {
    // 8 characters, 16 bytes.
    assert.equal(unsignValue(signValue('x', 'éééééééé'), 'éééééééé'), 'x');
  });

  it('names the minimum and recommends 32 bytes', () => {
    assert.throws(
      () => signValue('x', 'short'),
      err => isInvalid(err) && /at least 16 bytes/.test(err.message) && /32/.test(err.message),
    );
  });

  it('a 32-byte secret round-trips', () => {
    const secret = randomBytes(32);
    assert.equal(unsignValue(signValue('uid=1', secret), secret), 'uid=1');
  });

  it('allowShortSecret: true keeps interop with an existing short secret', () => {
    const signed = signValue('x', 'short', { allowShortSecret: true });
    assert.equal(unsignValue(signed, 'short', { allowShortSecret: true }), 'x');
  });

  it('allowShortSecret does not admit an empty secret', () => {
    assert.throws(() => signValue('x', '', { allowShortSecret: true }), isInvalid);
    assert.throws(() => unsignValue('x.abc', '', { allowShortSecret: true }), isInvalid);
  });
});

describe('hmac / verifyHmac: zero-length key', () => {
  it('hmac refuses an empty key', () => {
    assert.throws(() => hmac('x', ''), isInvalid);
    assert.throws(() => hmac('x', Buffer.alloc(0)), isInvalid);
    assert.throws(() => hmac('x', new Uint8Array(0)), isInvalid);
  });

  it('verifyHmac refuses an empty key', () => {
    const mac = hmac('x', 'k');
    assert.throws(() => verifyHmac('x', mac, ''), isInvalid);
    assert.throws(() => verifyHmac('x', mac, Buffer.alloc(0)), isInvalid);
  });

  it('a short, non-empty key is still accepted for webhook interop', () => {
    assert.equal(verifyHmac('x', hmac('x', 'k'), 'k'), true);
  });
});
