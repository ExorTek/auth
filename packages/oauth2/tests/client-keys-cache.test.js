/**
 * Inline client JWKS are imported once per client and key set, also when a
 * custom registry hands back a fresh descriptor on every lookup.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';

import { exportJWK } from '@exortek/jwk';

import { createClientKeyResolver } from '../src/server/security/client-keys.js';

const jwkOf = async () => ({
  ...(await exportJWK(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey)),
  kid: 'k1',
});

test('a fresh descriptor with the same jwks reuses the imported keys', async () => {
  const resolve = createClientKeyResolver();
  const jwk = await jwkOf();
  const fresh = () => ({ clientId: 'c', jwks: { keys: [{ ...jwk }] } });
  const first = await resolve(fresh());
  assert.equal(await resolve(fresh()), first);
});

test('a changed key set or another client is imported again', async () => {
  const resolve = createClientKeyResolver();
  const jwk = await jwkOf();
  const first = await resolve({ clientId: 'c', jwks: { keys: [jwk] } });
  assert.notEqual(await resolve({ clientId: 'c', jwks: { keys: [await jwkOf()] } }), first);
  assert.notEqual(await resolve({ clientId: 'd', jwks: { keys: [jwk] } }), first);
});
