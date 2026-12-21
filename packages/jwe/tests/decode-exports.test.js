import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as decodeModule from '../src/decode.js';

test('decode module exports no underscore-prefixed internals', () => {
  const internals = Object.keys(decodeModule).filter(name => name.startsWith('_'));
  assert.deepEqual(internals, []);
});
