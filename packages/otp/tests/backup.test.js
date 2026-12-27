import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import {
  backupCodes,
  backupPresets,
  normalizeBackupCode,
  compareBackupCode,
  verifyBackupCode,
  hashBackupCode,
  hashBackupCodes,
  verifyHashedBackupCode,
  enroll,
  OtpError,
} from '../src/index.js';

test('backupCodes: default 10 codes, dash-grouped', () => {
  const codes = backupCodes();
  assert.equal(codes.length, 10);
  // Each code is a dash-separated string with the raw length of 10.
  for (const c of codes) {
    assert.equal(c.replace(/-/g, '').length, 10);
    assert.match(c, /^[0-9A-Z]+(-[0-9A-Z]+)+$/);
  }
});

test('backupCodes: default and Crockford presets never print 0, 1, O, I, L or U', () => {
  const batches = {
    default: backupCodes(100),
    crockford: backupCodes(100, backupPresets.crockford),
    long: backupCodes(100, backupPresets.long),
    short: backupCodes(100, backupPresets.short),
  };
  for (const [name, codes] of Object.entries(batches)) {
    assert.doesNotMatch(codes.join('').replace(/-/g, ''), /[01OILU]/, name);
  }
});

// Codes issued with the earlier 32-character alphabet contain 0 and 1.
test('backupCodes: a stored code containing 0 and 1 still verifies', () => {
  const secret = 's'.repeat(32);
  const stored = createHmac('sha256', secret).update('exortek-otp-backup-v1\0A0B1C0D1E0').digest('base64url');
  assert.equal(hashBackupCode('A0B1C-0D1E0', secret), stored);
  assert.equal(verifyHashedBackupCode('a0b1c 0d1e0', [stored], secret), 0);
  assert.equal(verifyHashedBackupCode('AOBIC-ODLEO', [stored], secret), 0);
});

test('backupCodes: all unique in a batch', () => {
  const codes = backupCodes(50);
  const set = new Set(codes);
  assert.equal(set.size, codes.length);
});

test('backupCodes: single group with groups: 1', () => {
  const codes = backupCodes(5, { groups: 1 });
  for (const c of codes) {
    assert.doesNotMatch(c, /-/);
  }
});

test('backupCodes: custom length + groups', () => {
  const codes = backupCodes(3, { length: 12, groups: 3 });
  for (const c of codes) {
    assert.equal(c.replace(/-/g, '').length, 12);
    assert.equal(c.split('-').length, 3);
  }
});

test('backupCodes: rejects out-of-range args', () => {
  assert.throws(() => backupCodes(0), OtpError);
  assert.throws(() => backupCodes(200), OtpError);
  assert.throws(() => backupCodes(10, { length: 3 }), OtpError);
  assert.throws(() => backupCodes(10, { groups: 20, length: 10 }), OtpError);
});

test('normalizeBackupCode: strips whitespace / dashes / lower-case', () => {
  assert.equal(normalizeBackupCode('abcd-1234'), 'ABCD1234');
  assert.equal(normalizeBackupCode(' AbCd 12 34 '), 'ABCD1234');
  assert.equal(normalizeBackupCode(''), '');
  assert.equal(normalizeBackupCode(null), '');
});

test('compareBackupCode: user paste vs stored — timing-safe match', () => {
  const [stored] = backupCodes(1);
  // User pastes with different case + spaces.
  const pasteStyle = stored.toLowerCase().replace(/-/g, ' ');
  assert.equal(compareBackupCode(pasteStyle, stored), true);
});

test('compareBackupCode: rejects mismatch without throwing', () => {
  const [a] = backupCodes(1);
  assert.equal(compareBackupCode('WRONG-CODE', a), false);
  assert.equal(compareBackupCode('', a), false);
  assert.equal(compareBackupCode(null, a), false);
});

// Preset shapes

test('backupPresets.numeric: Google-style 4-4 digits', () => {
  const codes = backupCodes(5, backupPresets.numeric);
  for (const c of codes) {
    assert.match(c, /^\d{4}-\d{4}$/);
  }
});

test('backupPresets.long: 12 unambiguous chars in 3 groups', () => {
  const codes = backupCodes(3, backupPresets.long);
  for (const c of codes) {
    assert.equal(c.replace(/-/g, '').length, 12);
    assert.equal(c.split('-').length, 3);
    assert.doesNotMatch(c, /[OILU]/);
  }
});

test('backupPresets.hex: 8 hex chars, 2 groups', () => {
  const codes = backupCodes(3, backupPresets.hex);
  for (const c of codes) {
    assert.match(c, /^[0-9A-F]{4}-[0-9A-F]{4}$/);
  }
});

test('backupPresets.short: 6 chars ungrouped', () => {
  const codes = backupCodes(3, backupPresets.short);
  for (const c of codes) {
    assert.equal(c.length, 6);
    assert.doesNotMatch(c, /-/);
    assert.doesNotMatch(c, /[OILU]/);
  }
});

test('backupPresets.strong: 24 unambiguous chars in 6 groups of 4', () => {
  const codes = backupCodes(20, backupPresets.strong);
  for (const c of codes) {
    assert.match(c, /^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}(-[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}){5}$/);
  }
  assert.equal(new Set(codes).size, codes.length);
});

test('backupPresets.strong: at least 112 bits of entropy per code', () => {
  const { length, alphabet } = backupPresets.strong;
  const bits = length * Math.log2([...alphabet].length);
  assert.ok(bits >= 112, `${bits} bits`);
});

test('backupPresets.strong: codes round-trip through hashBackupCodes / verifyHashedBackupCode', () => {
  const secret = 's'.repeat(32);
  const codes = backupCodes(10, backupPresets.strong);
  const hashed = hashBackupCodes(codes, secret);
  for (const [i, code] of codes.entries()) {
    assert.equal(verifyHashedBackupCode(code, hashed, secret), i);
    // Typed without dashes and in lower case.
    assert.equal(verifyHashedBackupCode(code.replace(/-/g, '').toLowerCase(), hashed, secret), i);
  }
  assert.equal(verifyHashedBackupCode(backupCodes(1, backupPresets.strong)[0], hashed, secret), null);
});

test('backupPresets.strong: enroll mints and hashes strong codes', () => {
  const secret = 's'.repeat(32);
  const bundle = enroll({
    label: 'alice@example.com',
    backupCodeOptions: backupPresets.strong,
    backupCodeSecret: secret,
  });
  assert.equal(bundle.backupCodes.length, 10);
  for (const [i, code] of bundle.backupCodes.entries()) {
    assert.equal(code.replace(/-/g, '').length, 24);
    assert.equal(verifyHashedBackupCode(code, bundle.backupCodeHashes ?? [], secret), i);
  }
});

test('backupPresets: spread + override composes cleanly', () => {
  const codes = backupCodes(3, { ...backupPresets.numeric, groups: 4 });
  for (const c of codes) {
    assert.equal(c.replace(/-/g, '').length, 8);
    assert.equal(c.split('-').length, 4);
  }
});

test('normalizeBackupCode: Crockford look-alikes read as their digit', () => {
  assert.equal(normalizeBackupCode('vvqxa-hgvbO'), 'VVQXAHGVB0');
  assert.equal(normalizeBackupCode('abcl Iab'), 'ABC11AB');
});

test('normalizeBackupCode: crockford:false keeps O, I and L', () => {
  assert.equal(normalizeBackupCode('OIL-x', { crockford: false }), 'OILX');
});

test('compareBackupCode / verifyBackupCode: a hand-typed O matches the stored 0', () => {
  assert.equal(compareBackupCode('VVQXA-HGVBO', 'VVQXA-HGVB0'), true);
  assert.equal(verifyBackupCode('vvqxa-hgvbo', ['AAAAA-AAAAA', 'VVQXA-HGVB0']), 1);
  assert.equal(compareBackupCode('OOOO', '0000', { crockford: false }), false);
});
