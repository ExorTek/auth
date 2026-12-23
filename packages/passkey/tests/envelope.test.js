/**
 * The PublicKeyCredential envelope is attacker JSON. Every malformed shape
 * must surface as a PasskeyError, never as a raw TypeError from building the
 * error message.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { finish as regFinish } from '../src/registration/index.js';
import { finish as authFinish } from '../src/authentication/index.js';
import { PasskeyError, ErrorCode } from '../src/errors.js';
import { memoryIncrStore } from './_helpers/challengeStore.js';
import { RP_ID, ORIGIN, SECRET } from './_helpers/ceremony.js';

const common = {
  challengeToken: 'x.y.z',
  expectedRpId: RP_ID,
  expectedOrigin: ORIGIN,
  challengeSecret: SECRET,
  challengeStore: memoryIncrStore(),
};

const invalidArgument = err => err instanceof PasskeyError && err.code === ErrorCode.INVALID_ARGUMENT;

for (const type of [{ toString: 1 }, Object.create(null), 5, 'webauthn']) {
  const label = JSON.stringify(type) ?? String(type);
  test(`registration.finish: response.type ${label} → INVALID_ARGUMENT`, async () => {
    const response = { id: 'AQID', rawId: 'AQID', type, response: { clientDataJSON: 'e30', attestationObject: 'oA' } };
    await assert.rejects(() => regFinish({ ...common, response }), invalidArgument);
  });

  test(`authentication.finish: response.type ${label} → INVALID_ARGUMENT`, async () => {
    const response = {
      id: 'AQID',
      rawId: 'AQID',
      type,
      response: { clientDataJSON: 'e30', authenticatorData: 'AA', signature: 'AA' },
    };
    await assert.rejects(
      () => authFinish({ ...common, response, credential: { id: 'AQID', counter: 0 } }),
      invalidArgument,
    );
  });
}
