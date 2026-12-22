import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import * as mds from '../../src/mds.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';

describe('@exortek/passkey/mds exports', () => {
  test('exports the error class and codes it throws', () => {
    assert.equal(mds.PasskeyError, PasskeyError);
    assert.equal(mds.ErrorCode, ErrorCode);
  });
});
