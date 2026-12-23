/**
 * Both results say whether the user was present and verified, and carry the
 * client's authenticatorAttachment when it is one of the two defined values.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { memoryIncrStore } from './_helpers/challengeStore.js';
import { register, login } from './_helpers/ceremony.js';

async function loginWith({ flags, attachment, requireUserVerification }) {
  const store = memoryIncrStore();
  const { credential, privateKey } = await register(store);
  return login(store, {
    credential: { id: credential.id, publicKeyBase64Url: credential.publicKeyBase64Url, counter: 0 },
    privateKey,
    credentialId: credential.idBytes,
    flags,
    attachment,
    extra: { requireUserVerification },
  });
}

test('authentication result reports userVerified / userPresent', async () => {
  const uv = await loginWith({ flags: 0x05 });
  assert.equal(uv.userVerified, true);
  assert.equal(uv.userPresent, true);
  const noUv = await loginWith({ flags: 0x01, requireUserVerification: false });
  assert.equal(noUv.userVerified, false);
  assert.equal(noUv.userPresent, true);
});

test('registration result reports userVerified and authenticatorAttachment', async () => {
  const { res } = await register(memoryIncrStore(), { attachment: 'platform' });
  assert.equal(res.userVerified, true);
  assert.equal(res.authenticatorAttachment, 'platform');
});

for (const [sent, expected] of [
  ['platform', 'platform'],
  ['cross-platform', 'cross-platform'],
  ['internal', undefined],
  [{ x: 1 }, undefined],
  [undefined, undefined],
]) {
  test(`authenticatorAttachment ${JSON.stringify(sent)} → ${String(expected)}`, async () => {
    const res = await loginWith({ flags: 0x05, attachment: sent });
    assert.equal(res.authenticatorAttachment, expected);
  });
}

for (const [credProps, expected] of [
  [{}, undefined],
  [{ rk: false }, false],
  [{ rk: true }, true],
  [undefined, undefined],
]) {
  test(`registration residentKey for credProps ${JSON.stringify(credProps)} → ${String(expected)}`, async () => {
    const clientExtensionResults = credProps === undefined ? undefined : { credProps };
    const { res } = await register(memoryIncrStore(), { clientExtensionResults });
    assert.equal(res.residentKey, expected);
  });
}
