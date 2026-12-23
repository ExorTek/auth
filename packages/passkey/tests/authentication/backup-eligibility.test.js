/**
 * Backup eligibility is fixed when a credential is created (WebAuthn L3
 * §6.1.3); an assertion whose BE flag differs from the stored value is not
 * from that credential's authenticator.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PasskeyError, ErrorCode } from '../../src/errors.js';
import { memoryIncrStore } from '../_helpers/challengeStore.js';
import { register, login } from '../_helpers/ceremony.js';

const UP_UV = 0x05;
const BE = 0x08;
const BS = 0x10;

async function attempt(storedBe, flags) {
  const store = memoryIncrStore();
  const { credential, privateKey } = await register(store);
  return login(store, {
    credential: {
      id: credential.id,
      publicKeyBase64Url: credential.publicKeyBase64Url,
      counter: 0,
      ...(storedBe === undefined ? {} : { backupEligible: storedBe }),
    },
    privateKey,
    credentialId: credential.idBytes,
    flags,
  });
}

test('stored backupEligible: false, assertion BE=1 → AUTH_DATA_INVALID', async () => {
  await assert.rejects(
    () => attempt(false, UP_UV | BE | BS),
    err => err instanceof PasskeyError && err.code === ErrorCode.AUTH_DATA_INVALID,
  );
});

test('stored backupEligible: true, assertion BE=0 → AUTH_DATA_INVALID', async () => {
  await assert.rejects(
    () => attempt(true, UP_UV),
    err => err instanceof PasskeyError && err.code === ErrorCode.AUTH_DATA_INVALID,
  );
});

test('stored backupEligible: true, assertion BE=1 → verified', async () => {
  const res = await attempt(true, UP_UV | BE | BS);
  assert.equal(res.verified, true);
});

test('no stored backupEligible (older rows) → not compared', async () => {
  const res = await attempt(undefined, UP_UV | BE);
  assert.equal(res.verified, true);
});
