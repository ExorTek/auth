import { test } from 'node:test';
import assert from 'node:assert/strict';

import { generateSecret, hotp, verifyHotp, totp, verifyTotp, resynchronize } from '../src/index.js';

// Hex text made only of [a-f2-7] is valid base32 too, so auto-detect reads
// it as base32 and derives a different key.
const AMBIGUOUS_HEX = 'abcdef23abcdef23abcdef23abcdef23abcdef23';
const KEY = Buffer.from(AMBIGUOUS_HEX, 'hex');

test('hotp: encoding:"hex" forces the hex reading of an ambiguous secret', () => {
  assert.equal(hotp(AMBIGUOUS_HEX, 5, { encoding: 'hex' }), hotp(KEY, 5));
  assert.notEqual(hotp(AMBIGUOUS_HEX, 5), hotp(KEY, 5));
});

test('verifyHotp: encoding is forwarded', () => {
  const code = hotp(KEY, 7);
  assert.equal(verifyHotp(code, AMBIGUOUS_HEX, 7, { encoding: 'hex' }), 7);
  assert.equal(verifyHotp(code, AMBIGUOUS_HEX, 7), null);
});

test('totp / verifyTotp: encoding is forwarded', async () => {
  const timestamp = 1_700_000_000_000;
  const code = totp(KEY, { timestamp });
  assert.equal(totp(AMBIGUOUS_HEX, { timestamp, encoding: 'hex' }), code);
  assert.equal(await verifyTotp(code, AMBIGUOUS_HEX, { timestamp, encoding: 'hex' }), true);
});

test('resynchronize: encoding is forwarded', () => {
  const codes = [hotp(KEY, 12), hotp(KEY, 13)];
  assert.equal(resynchronize(AMBIGUOUS_HEX, codes, { encoding: 'hex', startCounter: 10 }), 14);
});

test('generateSecret({ encoding: "raw" }) returns the key bytes as a Buffer that totp() accepts', () => {
  for (let i = 0; i < 20; i++) {
    const raw = generateSecret({ encoding: 'raw' });
    assert.ok(Buffer.isBuffer(raw));
    assert.equal(raw.length, 20);
    assert.match(totp(raw), /^\d{6}$/);
  }
});

test('hex fallback of auto-detect emits a one-time warning', async () => {
  const warnings = [];
  const onWarning = w => warnings.push(w);
  process.on('warning', onWarning);
  try {
    // 0/1/8/9 force the hex branch.
    hotp('0123456789abcdef0123456789abcdef', 1);
    hotp('0123456789abcdef0123456789abcdef', 2);
    await new Promise(resolve => setImmediate(resolve));
  } finally {
    process.off('warning', onWarning);
  }
  assert.equal(warnings.filter(w => w.code === 'EXORTEK_OTP_HEX_AUTODETECT').length, 1);
});
