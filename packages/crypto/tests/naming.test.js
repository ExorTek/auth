import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import * as root from '../src/index.js';

describe('public naming', () => {
  // At the root, `base64url` returned a random string while
  // `@exortek/crypto/encode` uses the same name for the codec.
  it('the root does not flat-export the generators that share a codec name', () => {
    for (const name of ['hex', 'base64', 'base64url', 'crockford', 'base58']) {
      assert.equal(root[name], undefined, name);
      assert.equal(typeof root.random[name], 'function', `random.${name}`);
      assert.equal(typeof root.encode[name].decode, 'function', `encode.${name}`);
    }
  });

  it('hash.compare and binary.equal are one function', () => {
    assert.equal(root.compare, root.binary.equal);
  });
});
