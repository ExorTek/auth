import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesEqual, concat } from '../../src/internal/bytes.js';
import { readCertAaguid } from '../../src/attestation/_common.js';

describe('internal/bytes', () => {
  test('bytesEqual compares length and content', () => {
    assert.equal(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
    assert.equal(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
    assert.equal(bytesEqual(new Uint8Array([1]), new Uint8Array([1, 2])), false);
  });

  test('concat joins the chunks in order', () => {
    assert.deepEqual([...concat(new Uint8Array([1]), new Uint8Array(0), new Uint8Array([2, 3]))], [1, 2, 3]);
  });
});

describe('attestation/_common — readCertAaguid', () => {
  test('a certificate without the extension yields null', () => {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE {}, ... } with no [3] extensions
    assert.equal(readCertAaguid(new Uint8Array([0x30, 0x02, 0x30, 0x00])), null);
  });
});
