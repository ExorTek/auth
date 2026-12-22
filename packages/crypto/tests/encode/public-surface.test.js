import { it } from 'node:test';
import assert from 'node:assert/strict';

import { base64 } from '../../src/encode/index.js';

it('encode.base64 holds only encode and decode', () => {
  assert.deepEqual(Object.keys(base64).sort(), ['decode', 'encode']);
});
