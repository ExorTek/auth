/**
 * Construction-time checks on the JWT access-token issuer: a bad algorithm
 * or key fails at `jwtIssuer(...)`, not on the first token request.
 */
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';

import { jwtIssuer } from '../src/server/index.js';

// JWT ISSUER FAIL-FAST

test('jwtIssuer rejects a too-short HMAC secret at construction', () => {
  assert.throws(() => jwtIssuer({ signingKey: Buffer.alloc(5), alg: 'HS256' }), { name: 'OAuth2Error' });
});

test('jwtIssuer rejects alg none and unknown algorithms', () => {
  const key = Buffer.alloc(32, 1);
  assert.throws(() => jwtIssuer({ signingKey: key, alg: 'none' }), { name: 'OAuth2Error' });
  assert.throws(() => jwtIssuer({ signingKey: key, alg: 'HS1' }), { name: 'OAuth2Error' });
});

test('jwtIssuer rejects an HMAC alg paired with an asymmetric key', () => {
  const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.throws(() => jwtIssuer({ signingKey: kp.privateKey, alg: 'HS256' }), { name: 'OAuth2Error' });
});

test('jwtIssuer accepts a full-size HMAC secret and an EC key pair', () => {
  assert.doesNotThrow(() => jwtIssuer({ signingKey: Buffer.alloc(32, 7), alg: 'HS256' }));
  const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.doesNotThrow(() => jwtIssuer({ signingKey: kp.privateKey, verificationKey: kp.publicKey, alg: 'ES256' }));
});
