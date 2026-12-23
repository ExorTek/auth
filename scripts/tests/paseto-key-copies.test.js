/**
 * `@exortek/oauth2` checks the PASETO keys an application hands it against its
 * own import of `@exortek/paseto`. When the application loads the other build
 * (CJS next to oauth2's ESM, as a TypeScript project compiled to CommonJS
 * does), those are two copies of the class; the keys must still be accepted.
 * Uses the built `dist/` (run `yarn build` first).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

import { pasetoIssuer } from '@exortek/oauth2/server';

const paseto = createRequire(import.meta.url)('@exortek/paseto');

test('pasetoIssuer accepts a key pair created by the CommonJS build of @exortek/paseto', async () => {
  const { secretKey, publicKey } = paseto.generateKeyPair();
  const issuer = pasetoIssuer({ secretKey, publicKey });
  const grant = { subject: 'u1', clientId: 'app', scope: 'read', resource: undefined };
  const { accessToken } = await issuer.issue(grant, { issuer: 'https://as.example' });
  const { active, claims } = await issuer.introspect(accessToken, { issuer: 'https://as.example' });
  assert.equal(active, true);
  assert.equal(claims.sub, 'u1');
  assert.equal(paseto.verify(accessToken, publicKey).sub, 'u1');
});
