import { test } from 'node:test';
import assert from 'node:assert/strict';
import { normalizePassword, MAX_PASSWORD_BYTES } from '../src/internal/normalize.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

test('NFKC: composed and decomposed é hash to the same bytes', () => {
  const composed = normalizePassword('café');
  const decomposed = normalizePassword('café');
  assert.deepEqual(composed, decomposed);
});

test('rejects empty', () => {
  assert.throws(
    () => normalizePassword(''),
    err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('rejects null byte', () => {
  assert.throws(
    () => normalizePassword('nul\0inside'),
    err => err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('rejects passwords over MAX_PASSWORD_BYTES', () => {
  const big = 'a'.repeat(MAX_PASSWORD_BYTES + 1);
  assert.throws(
    () => normalizePassword(big),
    err => err.code === ErrorCode.PASSWORD_TOO_LONG,
  );
});

test('accepts Buffer input', () => {
  const buf = Buffer.from('hello', 'utf8');
  assert.deepEqual(normalizePassword(buf), buf);
});

test('normalize: false disables Unicode normalization', () => {
  const composed = normalizePassword('café', { normalize: false });
  const decomposed = normalizePassword('café', { normalize: false });
  assert.notDeepEqual(composed, decomposed);
});

test('rejects non-string / non-buffer', () => {
  assert.throws(
    () => normalizePassword(42),
    err => err.code === ErrorCode.INVALID_ARGUMENT,
  );
  assert.throws(
    () => normalizePassword({}),
    err => err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('normalizePassword rejects an oversized input before normalizing it', () => {
  const huge = 'a'.repeat(5_000_000);
  const started = Date.now();
  assert.throws(
    () => normalizePassword(huge),
    err => err.code === 'PASSWORD_TOO_LONG',
  );
  assert.ok(Date.now() - started < 200);
});

test('normalizePassword refuses binary input that is not valid UTF-8', () => {
  for (const bytes of [
    [0xff, 0x41, 0x42, 0x43],
    [0xfe, 0x41, 0x42, 0x43],
    [0xc3, 0x28],
  ]) {
    assert.throws(
      () => normalizePassword(Buffer.from(bytes)),
      err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    assert.throws(
      () => normalizePassword(new Uint8Array(bytes)),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
});

test('normalizePassword still accepts valid multi-byte UTF-8 binary input', () => {
  assert.deepEqual(normalizePassword(Buffer.from('café', 'utf8')), normalizePassword('café'));
});

test('normalize.js source holds no raw 0x00 byte (NUL is written as an escape)', async () => {
  const { readFile } = await import('node:fs/promises');
  const src = await readFile(new URL('../src/internal/normalize.js', import.meta.url));
  assert.equal(src.includes(0), false);
});
