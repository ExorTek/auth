import { it } from 'node:test';
import assert from 'node:assert/strict';

it('the bcrypt subpath exports only the public names', async () => {
  assert.deepEqual(Object.keys(await import('../src/algorithms/bcrypt.js')), [
    'bcryptDefaults',
    'hash',
    'needsRehash',
    'verify',
    'verifyDetailed',
  ]);
});
