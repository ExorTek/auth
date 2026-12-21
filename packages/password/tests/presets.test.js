import { test } from 'node:test';
import assert from 'node:assert/strict';
import { presets } from '../src/presets.js';

// OWASP Password Storage Cheat Sheet equivalence sets: argon2id m=12 MiB
// needs t=3 and scrypt N=2^15 needs p=3 to match m=19 MiB / t=2 and
// N=2^17 / p=1.
test('presets.interactive: argon2id m=12 MiB uses t=3', () => {
  assert.equal(presets.interactive.argon2.memoryCost, 12 * 1024);
  assert.equal(presets.interactive.argon2.timeCost, 3);
});

test('presets.interactive: scrypt N=2^15 uses p=3', () => {
  assert.equal(presets.interactive.scrypt.N, 1 << 15);
  assert.equal(presets.interactive.scrypt.p, 3);
});
