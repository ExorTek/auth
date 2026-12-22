import { it } from 'node:test';
import assert from 'node:assert/strict';

it('the hotp subpath exports only the public functions', async () => {
  assert.deepEqual(Object.keys(await import('../src/hotp.js')), ['hotp', 'resynchronize', 'verifyHotp']);
});
