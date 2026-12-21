import { test } from 'node:test';
import assert from 'node:assert/strict';

import { EC_COORD_BYTES } from '../src/ecdsa.js';

test('EC_COORD_BYTES: known curves', () => {
  assert.equal(EC_COORD_BYTES['P-256'], 32);
  assert.equal(EC_COORD_BYTES['P-384'], 48);
  assert.equal(EC_COORD_BYTES['P-521'], 66);
  assert.equal(EC_COORD_BYTES.secp256k1, 32);
});
