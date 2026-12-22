import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin } from '../../src/authentication/begin.js';
import { finish } from '../../src/authentication/finish.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { makeClientDataJSON } from '../_helpers/webauthnFixture.js';

const SECRET = 'a'.repeat(64);

function countingStore() {
  const map = new Map();
  return {
    consumed: 0,
    async incr(key) {
      this.consumed += 1;
      const count = (map.get(key) ?? 0) + 1;
      map.set(key, count);
      return { count };
    },
  };
}

async function assertion() {
  const store = countingStore();
  const { options, challengeToken } = await begin({
    rpId: 'example.com',
    challengeSecret: SECRET,
    challengeStore: store,
  });
  const clientDataJSON = makeClientDataJSON({
    type: 'webauthn.get',
    challengeBase64Url: options.challenge,
    origin: 'https://example.com',
  });
  return {
    store,
    params: {
      response: {
        id: 'AQID',
        response: {
          clientDataJSON: Buffer.from(clientDataJSON).toString('base64url'),
          authenticatorData: 'AAAA',
          signature: 'AAAA',
        },
      },
      challengeToken,
      expectedRpId: 'example.com',
      expectedOrigin: 'https://example.com',
      challengeSecret: SECRET,
      challengeStore: store,
      credential: { id: 'AQID', counter: 0 },
    },
  };
}

const invalidArgument = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;

describe('authentication.finish — configuration is checked before the challenge is consumed', () => {
  for (const [name, override] of [
    ['missing expectedRpId', { expectedRpId: undefined }],
    ['missing expectedOrigin', { expectedOrigin: undefined }],
    ['non-string challengeToken', { challengeToken: {} }],
  ]) {
    test(name, async () => {
      const { store, params } = await assertion();
      await assert.rejects(finish({ ...params, ...override }), invalidArgument);
      assert.equal(store.consumed, 0);
    });
  }
});

describe('authentication.begin — timeoutMs is validated like registration.begin', () => {
  for (const timeoutMs of [0, -1, 1.5, '60000']) {
    test(`rejects ${JSON.stringify(timeoutMs)}`, async () => {
      await assert.rejects(
        begin({ rpId: 'example.com', challengeSecret: SECRET, challengeStore: countingStore(), timeoutMs }),
        invalidArgument,
      );
    });
  }
});
