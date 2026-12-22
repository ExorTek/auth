import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin, finish as regFinish } from '../../src/registration/index.js';
import { begin as authBegin, finish as authFinish } from '../../src/authentication/index.js';
import { parseClientData } from '../../src/webauthn/client-data.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeNoneResponse, makeAssertionResponse, makeClientDataJSON } from '../_helpers/webauthnFixture.js';

const RP_ID = 'example.com';
const ORIGIN = 'https://example.com';
const TOP = 'https://partner.example.org';
const SECRET = 'a'.repeat(64);

function memoryIncrStore() {
  const map = new Map();
  return {
    async incr(key, ttlMs) {
      const now = Date.now();
      const entry = map.get(key);
      if (!entry || entry.expiresAt <= now) {
        const fresh = { count: 1, expiresAt: now + ttlMs };
        map.set(key, fresh);
        return fresh;
      }
      entry.count += 1;
      return entry;
    },
  };
}

const common = store => ({
  expectedRpId: RP_ID,
  expectedOrigin: ORIGIN,
  challengeSecret: SECRET,
  challengeStore: store,
  allowCrossOriginCeremony: true,
});

async function register(store, { crossOrigin, topOrigin, extra = {} } = {}) {
  const begin = await regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const fixture = makeNoneResponse({
    rpId: RP_ID,
    challengeBase64Url: begin.options.challenge,
    origin: ORIGIN,
    crossOrigin,
    topOrigin,
  });
  const res = await regFinish({
    response: fixture.response,
    challengeToken: begin.challengeToken,
    ...common(store),
    ...extra,
  });
  return { res, privateKey: fixture.privateKey };
}

async function login(store, reg, { crossOrigin, topOrigin, extra = {} } = {}) {
  const begin = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: store });
  const assertion = makeAssertionResponse({
    rpId: RP_ID,
    challengeBase64Url: begin.options.challenge,
    origin: ORIGIN,
    privateKey: reg.privateKey,
    counter: 3,
    credentialId: reg.res.credential.idBytes,
    crossOrigin,
    topOrigin,
  });
  return authFinish({
    response: assertion,
    challengeToken: begin.challengeToken,
    ...common(store),
    credential: { ...reg.res.credential },
    ...extra,
  });
}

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
