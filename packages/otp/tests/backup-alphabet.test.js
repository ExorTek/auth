import { test } from 'node:test';
import assert from 'node:assert/strict';

import { backupCodes } from '../src/index.js';
import { OtpError } from '../src/index.js';

const rejects = alphabet => () => backupCodes(1, { alphabet });

test('backupCodes: refuses an alphabet that repeats a character', () => {
  assert.throws(rejects('AAAAAAAA'), OtpError);
  assert.throws(rejects('ABCDEFGHA'), OtpError);
});

test('backupCodes: refuses separators and whitespace in the alphabet', () => {
  assert.throws(rejects('ABCD-FGHJ'), OtpError);
  assert.throws(rejects('ABCD FGHJ'), OtpError);
});

test('backupCodes: refuses lower-case letters (normalisation upper-cases input)', () => {
  assert.throws(rejects('abcdefgh'), OtpError);
});

test('backupCodes: accepts a distinct upper-case alphabet', () => {
  const [code] = backupCodes(1, { alphabet: 'ABCDEFGH', length: 8, groups: 1 });
  assert.match(code, /^[A-H]{8}$/);
});
