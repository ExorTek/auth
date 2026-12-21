import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';

import { ErrorCode } from '../src/index.js';
import { createIdTokenSigner } from '../src/server/issuers/id-token.js';

const { privateKey } = generateKeyPairSync('ed25519');

test('createIdTokenSigner refuses symmetric algorithms at construction', () => {
  for (const alg of ['HS256', 'HS384', 'HS512']) {
    assert.throws(
      () => createIdTokenSigner({ alg, signingKey: Buffer.alloc(64, 1) }),
      err => err.code === ErrorCode.INVALID_ARGUMENT && /asymmetric/.test(err.message),
      alg,
    );
  }
});

test('createIdTokenSigner refuses alg none and inherited names', () => {
  for (const alg of ['none', 'constructor', '__proto__']) {
    assert.throws(
      () => createIdTokenSigner({ alg, signingKey: privateKey }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
      alg,
    );
  }
});

test('createIdTokenSigner still builds for an asymmetric algorithm', () => {
  const signer = createIdTokenSigner({ alg: 'EdDSA', signingKey: privateKey });
  assert.equal(signer.alg, 'EdDSA');
});
