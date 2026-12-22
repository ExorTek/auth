import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { PBKDF2_OWASP_ITERATIONS, isPowerOfTwo, scryptMaxmem } from '../src/kdf-params.js';

describe('shared/kdf-params', () => {
  it('pins the PBKDF2 iteration table', () => {
    assert.deepEqual({ ...PBKDF2_OWASP_ITERATIONS }, { sha256: 600_000, sha384: 600_000, sha512: 210_000 });
    assert.ok(Object.isFrozen(PBKDF2_OWASP_ITERATIONS));
  });

  it('isPowerOfTwo', () => {
    for (const n of [1, 2, 1024, 2 ** 40]) {
      assert.equal(isPowerOfTwo(n), true);
    }
    for (const n of [0, -2, 3, 1000, 1.5, NaN, Infinity, '2']) {
      assert.equal(isPowerOfTwo(n), false);
    }
  });

  it('scryptMaxmem covers the working set plus slack', () => {
    assert.equal(scryptMaxmem(2 ** 17, 8), 128 * 2 ** 17 * 8 + 16 * 1024 * 1024);
  });
});
