/**
 * With default options the browser is asked for exactly what finish
 * requires: user verification.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { begin as regBegin } from '../src/registration/index.js';
import { begin as authBegin } from '../src/authentication/index.js';
import { memoryIncrStore } from './_helpers/challengeStore.js';
import { RP_ID, SECRET } from './_helpers/ceremony.js';

const reg = extra =>
  regBegin({
    rp: { id: RP_ID, name: 'Example' },
    user: { id: 'u_1', name: 'alice', displayName: 'Alice' },
    challengeSecret: SECRET,
    challengeStore: memoryIncrStore(),
    ...extra,
  });

test('registration.begin asks for UV by default', async () => {
  const { options } = await reg({});
  assert.equal(options.authenticatorSelection.userVerification, 'required');
});

test('registration.begin keeps the caller selection and its own userVerification', async () => {
  const { options } = await reg({
    authenticatorSelection: { residentKey: 'required', userVerification: 'discouraged' },
  });
  assert.deepEqual(options.authenticatorSelection, { residentKey: 'required', userVerification: 'discouraged' });
});

test('conditional create asks for UV as preferred, matching its finish default', async () => {
  const { options } = await reg({ conditional: true });
  assert.equal(options.authenticatorSelection.userVerification, 'preferred');
});

test('authentication.begin asks for UV by default', async () => {
  const { options } = await authBegin({ rpId: RP_ID, challengeSecret: SECRET, challengeStore: memoryIncrStore() });
  assert.equal(options.userVerification, 'required');
});
