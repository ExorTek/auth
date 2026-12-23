import { test } from 'node:test';
import assert from 'node:assert/strict';

import { parseDuration, parseDurationSeconds, isAmbiguousBareMs } from '../src/duration.js';

test('bare number is milliseconds (Node standard)', () => {
  assert.equal(parseDuration(0), 0);
  assert.equal(parseDuration(1), 1);
  assert.equal(parseDuration(900), 900);
  assert.equal(parseDuration(60_000), 60_000);
});

test('duration strings — short forms', () => {
  assert.equal(parseDuration('500ms'), 500);
  assert.equal(parseDuration('30s'), 30_000);
  assert.equal(parseDuration('15m'), 900_000);
  assert.equal(parseDuration('2h'), 7_200_000);
  assert.equal(parseDuration('7d'), 604_800_000);
  assert.equal(parseDuration('1w'), 604_800_000);
  assert.equal(parseDuration('1y'), 31_536_000_000);
  assert.equal(parseDuration('2yr'), 63_072_000_000);
});

test('duration strings — long / plural forms', () => {
  assert.equal(parseDuration('1 hour'), 3_600_000);
  assert.equal(parseDuration('2 hours'), 7_200_000);
  assert.equal(parseDuration('30 minutes'), 1_800_000);
  assert.equal(parseDuration('1 day'), 86_400_000);
  assert.equal(parseDuration('2 weeks'), 1_209_600_000);
  assert.equal(parseDuration('500 milliseconds'), 500);
});

test('duration strings — whitespace tolerated', () => {
  assert.equal(parseDuration('  15m  '), 900_000);
  assert.equal(parseDuration('15 m'), 900_000);
});

test('duration strings — fractional values', () => {
  assert.equal(parseDuration('1.5h'), 5_400_000);
  assert.equal(parseDuration('0.5s'), 500);
});

test('unit-less string defaults to milliseconds (matches bare-number branch)', () => {
  assert.equal(parseDuration('900'), 900);
  assert.equal(parseDuration('60000'), 60_000);
});

test('rejects non-finite numbers', () => {
  assert.throws(() => parseDuration(NaN), /finite/);
  assert.throws(() => parseDuration(Infinity), /finite/);
});

test('rejects unknown units', () => {
  assert.throws(() => parseDuration('5xyz'), /unknown time unit/);
});

test('rejects malformed strings', () => {
  assert.throws(() => parseDuration('abc'), /could not parse/);
  assert.throws(() => parseDuration(''), /could not parse/);
});

test('rejects non-string non-number inputs', () => {
  assert.throws(() => parseDuration(null), TypeError);
  assert.throws(() => parseDuration({}), TypeError);
  assert.throws(() => parseDuration([]), TypeError);
});

test('parses with surrounding whitespace', () => {
  assert.equal(parseDuration('  15m '), 15 * 60_000);
  assert.equal(parseDuration('\t2h\n'), 2 * 3_600_000);
  assert.equal(parseDuration(' 500ms'), 500);
});

test('rejects a whitespace-flooded string without ReDoS (linear)', () => {
  // Old regex had two `\s*` runs around the optional unit → O(n^2) on
  // "1" + spaces + junk. Must throw quickly now, not hang.
  assert.throws(() => parseDuration('1' + ' '.repeat(500000) + '!'), /could not parse/);
});

test('rejects Object.prototype member names as units', () => {
  for (const unit of ['constructor', 'hasOwnProperty', 'toString', 'valueOf']) {
    assert.throws(() => parseDuration(`1${unit}`), /unknown time unit/, unit);
  }
});

test('isAmbiguousBareMs flags small unit-less values only', () => {
  for (const v of [1, 900, 999, -5, 3600, '900', ' 1 ', '0.5']) {
    assert.equal(isAmbiguousBareMs(v), v !== 3600, String(v));
  }
  for (const v of [0, 1000, 3_600_000, '1000', '3600s', '15m', '500ms', '0']) {
    assert.equal(isAmbiguousBareMs(v), false, String(v));
  }
  assert.equal(isAmbiguousBareMs(undefined), false);
  assert.equal(isAmbiguousBareMs(NaN), false);
});

test('parseDurationSeconds — bare numbers and numeric strings are seconds', () => {
  assert.equal(parseDurationSeconds(60), 60);
  assert.equal(parseDurationSeconds(0.5), 0.5);
  assert.equal(parseDurationSeconds('60'), 60);
  assert.equal(parseDurationSeconds(' -1.5 '), -1.5);
});

test('parseDurationSeconds — unit suffixes delegate and divide by 1000', () => {
  assert.equal(parseDurationSeconds('15m'), 900);
  assert.equal(parseDurationSeconds('2 hours'), 7200);
  assert.equal(parseDurationSeconds('500ms'), 0.5);
});

test('parseDurationSeconds — rejects bad input', () => {
  assert.throws(() => parseDurationSeconds(Infinity), /must be finite/);
  assert.throws(() => parseDurationSeconds(NaN), /must be finite/);
  assert.throws(() => parseDurationSeconds(null), TypeError);
  assert.throws(() => parseDurationSeconds({}), /expected string or number/);
  assert.throws(() => parseDurationSeconds('abc'), /could not parse/);
  assert.throws(() => parseDurationSeconds('5fortnights'), /unknown time unit/);
});

test('a value outside the Date range throws instead of returning Infinity or 1e30', () => {
  for (const input of ['9'.repeat(400), '99999999999999999999y', '99999999999d', 8.64e15 + 2, -(8.64e15 + 2), 1e300]) {
    assert.throws(() => parseDuration(input), /out of range/, String(input).slice(0, 30));
  }
  assert.equal(parseDuration(8.64e15), 8.64e15);
  assert.equal(parseDuration('100000000d'), 8.64e15);
});

test('parseDurationSeconds refuses a value outside the Date range', () => {
  for (const input of ['9'.repeat(400), '99999999999999999999y', 8.64e12 + 1, '8640000000001', 1e300]) {
    assert.throws(() => parseDurationSeconds(input), /out of range/, String(input).slice(0, 30));
  }
  assert.equal(parseDurationSeconds(8.64e12), 8.64e12);
  assert.equal(parseDurationSeconds('500ms'), 0.5);
});
