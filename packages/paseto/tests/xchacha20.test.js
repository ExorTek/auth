/**
 * Known-answer tests for the in-package primitives that node:crypto does
 * not expose (HChaCha20, keyed BLAKE2b).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { hchacha20 } from '../src/internal/xchacha20.js';
import { blake2b } from '../src/internal/blake2b.js';

test('HChaCha20 matches draft-irtf-cfrg-xchacha §2.2.1', () => {
  const key = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
  const nonce = Buffer.from('000000090000004a0000000031415927', 'hex');
  assert.equal(
    hchacha20(key, nonce).toString('hex'),
    '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
  );
});

test('keyed BLAKE2b-512 matches the official blake2b-kat (key 00..3f, input 00)', () => {
  const key = Buffer.from(Array.from({ length: 64 }, (_, i) => i));
  assert.equal(
    Buffer.from(blake2b(Buffer.from([0]), { key })).toString('hex'),
    '961f6dd1e4dd30f63901690c512e78e4b45e4742ed197c3c5e45c549fd25f2e4187b0bc9fe30492b16b0d0bc4ef9b0f34c7003fac09a5ef1532e69430234cebd',
  );
});
