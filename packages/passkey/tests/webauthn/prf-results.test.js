import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readClientExtensionResults } from '../../src/webauthn/extensions.js';

describe('PRF outputs that reach the server', () => {
  test('are not echoed under raw, and warn once', async () => {
    const warnings = [];
    const listener = warning => warnings.push(warning);
    process.on('warning', listener);
    try {
      const input = { prf: { enabled: true, results: { first: 'AQID' } }, credProps: { rk: true } };
      const out = readClientExtensionResults(input);
      readClientExtensionResults(input);
      await new Promise(resolve => setImmediate(resolve));

      assert.deepEqual([...out.prf.results.first], [1, 2, 3]);
      assert.deepEqual(out.raw, { prf: { enabled: true }, credProps: { rk: true } });
      assert.equal(input.prf.results.first, 'AQID', 'the caller’s object is not modified');
      assert.equal(warnings.filter(w => w.code === 'PASSKEY_PRF_RESULTS_ON_SERVER').length, 1);
    } finally {
      process.off('warning', listener);
    }
  });

  test('raw stays the client object when there are no results', () => {
    const input = { prf: { enabled: true } };
    assert.equal(readClientExtensionResults(input).raw, input);
  });
});
