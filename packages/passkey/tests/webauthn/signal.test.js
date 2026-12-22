import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import * as signal from '../../src/webauthn/signal.js';
import { begin } from '../../src/registration/begin.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';

const rpId = 'example.com';
const invalid = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;

describe('signal — WebAuthn L3 Signal API payloads', () => {
  test('unknownCredential', () => {
    assert.deepEqual(signal.unknownCredential({ rpId, credentialId: 'AQID' }), { rpId, credentialId: 'AQID' });
  });

  test('allAcceptedCredentials encodes the user id like registration.begin', async () => {
    const { options } = await begin({
      rp: { id: rpId, name: 'Example' },
      user: { id: 'u_1', name: 'a', displayName: 'A' },
      challengeSecret: 'a'.repeat(64),
      challengeStore: { incr: async () => ({ count: 1 }) },
    });
    assert.deepEqual(
      signal.allAcceptedCredentials({ rpId, userId: 'u_1', credentialIds: ['AQID', new Uint8Array([4, 5, 6])] }),
      { rpId, userId: options.user.id, allAcceptedCredentialIds: ['AQID', 'BAUG'] },
    );
  });

  test('an empty accepted list is valid: it removes every passkey of the user', () => {
    assert.deepEqual(
      signal.allAcceptedCredentials({ rpId, userId: 'u_1', credentialIds: [] }).allAcceptedCredentialIds,
      [],
    );
  });

  test('currentUserDetails', () => {
    assert.deepEqual(signal.currentUserDetails({ rpId, userId: 'u_1', name: 'a@b.c', displayName: 'A' }), {
      rpId,
      userId: 'dV8x',
      name: 'a@b.c',
      displayName: 'A',
    });
  });

  test('rejects missing or malformed input', () => {
    assert.throws(() => signal.unknownCredential({ rpId, credentialId: 'not base64!' }), invalid);
    assert.throws(() => signal.unknownCredential({ credentialId: 'AQID' }), invalid);
    assert.throws(() => signal.allAcceptedCredentials({ rpId, userId: 'u_1' }), invalid);
    assert.throws(() => signal.currentUserDetails({ rpId, userId: '', name: 'a', displayName: 'A' }), invalid);
    assert.throws(() => signal.currentUserDetails(), invalid);
  });
});
