import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveDeviceLabel } from '../src/device-label.js';

// A label is derived from a client-supplied User-Agent, so a hostile one must
// stay cheap, and the label itself is attacker-controlled text.
const BUDGET_MS = 100;

test('deriveDeviceLabel stays fast on hostile and oversized user agents', () => {
  const inputs = [
    `Mozilla/5.0 (${'Android '.repeat(15_000)}`,
    `droid ${' ;'.repeat(50_000)}safari`,
    'x'.repeat(200_000),
    `Mozilla/5.0 rv:${' '.repeat(100_000)}gecko`,
  ];
  for (const ua of inputs) {
    const start = process.hrtime.bigint();
    deriveDeviceLabel(ua);
    const ms = Number(process.hrtime.bigint() - start) / 1e6;
    assert.ok(ms < BUDGET_MS, `${ms} ms for a ${ua.length}-char input`);
  }
});

test('the fallback label is a short slice, never the whole user agent', () => {
  const label = deriveDeviceLabel(`<script>${'a'.repeat(5000)}`);
  assert.ok(label.length <= 40);
});
