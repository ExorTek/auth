import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { parseClientData } from '../../src/webauthn/client-data.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeClientDataJSON } from '../_helpers/webauthnFixture.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { ORIGIN, register as ceremonyRegister, login as ceremonyLogin } from '../_helpers/ceremony.js';

const TOP = 'https://partner.example.org';

const register = (store, { crossOrigin, topOrigin, extra = {} } = {}) =>
  ceremonyRegister(store, {
    crossOrigin,
    topOrigin,
    extra: { allowCrossOriginCeremony: true, expectedUserId: undefined, ...extra },
  });

const login = (store, reg, { crossOrigin, topOrigin, extra = {} } = {}) =>
  ceremonyLogin(store, {
    credential: { ...reg.res.credential },
    privateKey: reg.privateKey,
    credentialId: reg.res.credential.idBytes,
    counter: 3,
    crossOrigin,
    topOrigin,
    extra: { allowCrossOriginCeremony: true, ...extra },
  });

const code = c => err => err instanceof PasskeyError && err.code === c;

describe('parseClientData topOrigin', () => {
  const parse = o =>
    parseClientData(makeClientDataJSON({ type: 'webauthn.get', challengeBase64Url: 'AAAA', origin: ORIGIN, ...o }));

  test('is parsed when present', () => {
    assert.equal(parse({ crossOrigin: true, topOrigin: TOP }).topOrigin, TOP);
    assert.equal(parse({}).topOrigin, undefined);
  });

  test('must be a string', () => {
    assert.throws(() => parse({ topOrigin: 42 }), code(ErrorCode.CLIENT_DATA_INVALID));
  });
});

describe('cross-origin ceremonies and topOrigin', () => {
  for (const flow of ['registration', 'authentication']) {
    const run = async (opts, extra) => {
      const store = memoryIncrStore();
      if (flow === 'registration') {
        return (await register(store, { ...opts, extra })).res;
      }
      const reg = await register(store);
      return login(store, reg, { ...opts, extra });
    };

    test(`${flow}: a matching expectedTopOrigin is accepted and reported`, async () => {
      const res = await run({ crossOrigin: true, topOrigin: TOP }, { expectedTopOrigin: TOP });
      assert.deepEqual(res.clientData, { origin: ORIGIN, crossOrigin: true, topOrigin: TOP });
    });

    test(`${flow}: an array of expectedTopOrigin is any-of`, async () => {
      const res = await run({ crossOrigin: true, topOrigin: TOP }, { expectedTopOrigin: ['https://x.test', TOP] });
      assert.equal(res.clientData.topOrigin, TOP);
    });

    test(`${flow}: a different topOrigin is ORIGIN_MISMATCH`, async () => {
      await assert.rejects(
        run({ crossOrigin: true, topOrigin: 'https://evil.example' }, { expectedTopOrigin: TOP }),
        code(ErrorCode.ORIGIN_MISMATCH),
      );
    });

    test(`${flow}: a missing topOrigin is ORIGIN_MISMATCH`, async () => {
      await assert.rejects(run({ crossOrigin: true }, { expectedTopOrigin: TOP }), code(ErrorCode.ORIGIN_MISMATCH));
    });

    test(`${flow}: cross-origin without expectedTopOrigin is INVALID_ARGUMENT`, async () => {
      await assert.rejects(run({ crossOrigin: true, topOrigin: TOP }, {}), code(ErrorCode.INVALID_ARGUMENT));
    });

    test(`${flow}: allowAnyTopOrigin opts out of the check`, async () => {
      const res = await run({ crossOrigin: true, topOrigin: 'https://evil.example' }, { allowAnyTopOrigin: true });
      assert.equal(res.clientData.topOrigin, 'https://evil.example');
    });

    test(`${flow}: same-origin ceremonies need no expectedTopOrigin`, async () => {
      const res = await run({}, {});
      assert.deepEqual(res.clientData, { origin: ORIGIN, crossOrigin: false, topOrigin: undefined });
    });
  }
});
