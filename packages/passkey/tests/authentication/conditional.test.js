import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin } from '../../src/authentication/begin.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register } from '../_helpers/ceremony.js';

const base = () => ({ rpId: 'example.com', challengeSecret: 'a'.repeat(64), challengeStore: memoryIncrStore() });

describe('authentication.begin — conditional UI', () => {
  test('leaves allowCredentials empty so autofill can offer any passkey', async () => {
    const { options } = await begin({ ...base(), conditional: true, allowCredentials: [{ id: 'AQID' }] });
    assert.deepEqual(options.allowCredentials, []);
  });

  test('returns mediation beside the options, where navigator.credentials.get reads it', async () => {
    const result = await begin({ ...base(), conditional: true });
    assert.equal(result.mediation, 'conditional');
    // Kept for existing callers until the next major.
    assert.equal(result.options.mediation, 'conditional');
  });

  test('keeps allowCredentials otherwise', async () => {
    const { options } = await begin({ ...base(), allowCredentials: [{ id: 'AQID' }] });
    assert.equal(options.allowCredentials.length, 1);
    assert.equal(options.mediation, undefined);
    const result = await begin({ ...base() });
    assert.equal(result.mediation, undefined);
  });
});

describe('registration.finish — residentKey', () => {
  test('surfaces credProps.rk', async () => {
    for (const rk of [true, false]) {
      const extra = {};
      const { res } = await register(memoryIncrStore(), {
        clientExtensionResults: { credProps: { rk } },
        extra,
      });
      assert.equal(res.residentKey, rk);
    }
  });

  test('is undefined when the client did not report credProps', async () => {
    const { res } = await register(memoryIncrStore());
    assert.equal(res.residentKey, undefined);
  });
});
