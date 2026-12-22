import { test } from 'node:test';
import assert from 'node:assert/strict';

import { MIN_SECRET_BYTES, makeCoerceSecret, secretByteLength } from '../src/secret.js';

class TooShort extends Error {}
class WrongType extends Error {}

const coerce = makeCoerceSecret({
  tooShort: message => new TooShort(message),
  wrongType: message => new WrongType(message),
});

test('MIN_SECRET_BYTES is 32', () => {
  assert.equal(MIN_SECRET_BYTES, 32);
});

test('secretByteLength counts UTF-8 bytes for strings and length for bytes', () => {
  assert.equal(secretByteLength('é'.repeat(16)), 32);
  assert.equal(secretByteLength(new Uint8Array(7)), 7);
  assert.equal(secretByteLength(Buffer.alloc(9)), 9);
});

test('coerceSecret: a string becomes its UTF-8 bytes', () => {
  const out = coerce('s'.repeat(32), 'fn.secret');
  assert.ok(Buffer.isBuffer(out));
  assert.equal(out.toString('utf8'), 's'.repeat(32));
});

test('coerceSecret: a Buffer is returned as is, a Uint8Array is copied into a Buffer', () => {
  const buf = Buffer.alloc(32, 1);
  assert.equal(coerce(buf, 'fn.secret'), buf);
  const u8 = new Uint8Array(32).fill(2);
  const out = coerce(u8, 'fn.secret');
  assert.ok(Buffer.isBuffer(out));
  assert.deepEqual([...out], [...u8]);
});

test('coerceSecret: short secrets throw tooShort with the byte count', () => {
  assert.throws(
    () => coerce('short', 'fn.secret'),
    err => {
      assert.ok(err instanceof TooShort);
      assert.equal(err.message, 'fn.secret must be at least 32 bytes; got 5');
      return true;
    },
  );
  assert.throws(() => coerce(new Uint8Array(31), 'fn.secret'), TooShort);
});

test('coerceSecret: the hint is appended to the too-short message', () => {
  const hinted = makeCoerceSecret({
    tooShort: message => new TooShort(message),
    wrongType: message => new WrongType(message),
    hint: 'Generate one with randomBytes(32).',
  });
  assert.throws(() => hinted('x', 'fn.secret'), {
    message: 'fn.secret must be at least 32 bytes; got 1. Generate one with randomBytes(32).',
  });
});

test('coerceSecret: other types throw wrongType', () => {
  for (const bad of [undefined, null, 42, {}, ['x']]) {
    assert.throws(
      () => coerce(bad, 'fn.secret'),
      err => {
        assert.ok(err instanceof WrongType);
        assert.equal(err.message, 'fn.secret must be a string, Buffer, or Uint8Array');
        return true;
      },
    );
  }
});
