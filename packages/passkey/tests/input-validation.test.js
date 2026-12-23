/**
 * Input that would reach the browser malformed, or fail later with a less
 * direct message, is refused where it enters.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as authBegin } from '../src/authentication/index.js';
import { deserializeCredential } from '../src/credential.js';
import { assertExpectedOrigins } from '../src/webauthn/related-origins.js';
import { PasskeyError, ErrorCode } from '../src/errors.js';
import { memoryIncrStore } from './_helpers/challengeStore.js';

const invalidArgument = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;
const base = () => ({ rpId: 'example.com', challengeSecret: 'a'.repeat(64), challengeStore: memoryIncrStore() });

describe('authentication.begin', () => {
  for (const [label, allowCredentials] of [
    ['an id that is a number', [{ id: 5 }]],
    ['an entry that is a string', ['x']],
    ['an id that is not base64url', [{ id: 'a+b' }]],
    ['empty id bytes', [{ id: new Uint8Array(0) }]],
    ['a type other than public-key', [{ id: 'AQID', type: 'x' }]],
    ['transports that are not strings', [{ id: 'AQID', transports: [5] }]],
    ['not an array', { id: 'AQID' }],
  ]) {
    test(`allowCredentials with ${label} → INVALID_ARGUMENT`, async () => {
      await assert.rejects(() => authBegin({ ...base(), allowCredentials }), invalidArgument);
    });
  }

  for (const rpId of [[], [''], ['example.com', 5], 5, '']) {
    test(`rpId ${JSON.stringify(rpId)} → INVALID_ARGUMENT`, async () => {
      await assert.rejects(() => authBegin({ ...base(), rpId }), invalidArgument);
    });
  }

  test('valid descriptors pass; hints are de-duplicated', async () => {
    const { options } = await authBegin({
      ...base(),
      allowCredentials: [{ id: 'AQID', transports: ['usb'] }, { id: new Uint8Array([1]) }],
      hints: ['security-key', 'security-key', 'hybrid'],
    });
    assert.deepEqual(
      options.allowCredentials.map(c => c.id),
      ['AQID', 'AQ'],
    );
    assert.deepEqual(options.hints, ['security-key', 'hybrid']);
  });
});

describe('deserializeCredential', () => {
  const row = {
    id: 'AQID',
    publicKeyBase64Url: 'pQECAyY',
    algorithm: -7,
    counter: 0,
  };

  for (const [label, override] of [
    ['counter 2^32', { counter: 2 ** 32 }],
    ['counter 2^40 as a string', { counter: String(2 ** 40) }],
    ['algorithm -999', { algorithm: -999 }],
    ['userHandle 5', { userHandle: 5 }],
    ['userHandle not base64url', { userHandle: '!!' }],
    ['userId 5', { userId: 5 }],
    ['transports [5]', { transports: [5] }],
    ['transports "usb"', { transports: 'usb' }],
    ['backupEligible "true"', { backupEligible: 'true' }],
    ['backedUp 1', { backedUp: 1 }],
  ]) {
    test(`${label} → INVALID_ARGUMENT`, () => {
      assert.throws(() => deserializeCredential({ ...row, ...override }), invalidArgument);
    });
  }

  test('a valid row with NULL columns passes', () => {
    const out = deserializeCredential({
      ...row,
      counter: '4294967295',
      userHandle: 'dTE',
      transports: ['usb'],
      userId: null,
      backupEligible: null,
    });
    assert.equal(out.counter, 4294967295);
    assert.equal(out.userId, undefined);
    assert.equal(out.backupEligible, undefined);
  });
});

describe('relatedOrigins.assertExpectedOrigins', () => {
  test('a RegExp expectedOrigin is named as unsupported, not as missing', () => {
    assert.throws(
      () => assertExpectedOrigins({ rpId: 'example.com', expectedOrigin: /https:\/\/example\.com/ }),
      err => invalidArgument(err) && /RegExp/.test(err.message),
    );
  });

  test('a single-label rpId other than localhost is refused', () => {
    assert.throws(() => assertExpectedOrigins({ rpId: 'com', expectedOrigin: 'https://example.com' }), invalidArgument);
  });

  test('localhost still works', () => {
    assertExpectedOrigins({ rpId: 'localhost', expectedOrigin: 'http://localhost' });
  });
});
