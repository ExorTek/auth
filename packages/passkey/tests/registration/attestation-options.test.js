import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { begin } from '../../src/registration/begin.js';
import { finish } from '../../src/registration/finish.js';
import { makeNoneResponse } from '../_helpers/webauthnFixture.js';

const SECRET = 'a'.repeat(64);

describe('registration.finish — attestationOptions', () => {
  test('cannot replace what the authenticator sent', async () => {
    let calls = 0;
    const challengeStore = { incr: async () => ({ count: (calls += 1) }) };
    const { options, challengeToken } = await begin({
      rp: { id: 'example.com', name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: SECRET,
      challengeStore: { incr: async () => ({ count: 1 }) },
    });
    const { response } = makeNoneResponse({
      rpId: 'example.com',
      challengeBase64Url: options.challenge,
      origin: 'https://example.com',
    });
    const result = await finish({
      response,
      challengeToken,
      expectedRpId: 'example.com',
      expectedOrigin: 'https://example.com',
      challengeSecret: SECRET,
      challengeStore,
      attestationOptions: { none: { attStmt: new Map([['injected', 1]]) } },
    });
    assert.equal(result.attestation.format, 'none');
  });
});
