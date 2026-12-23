import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { importCredentialKey } from '../../src/authentication/stored-credential.js';
import { ErrorCode } from '../../src/errors.js';
import { cborEncode, coseRs256 } from '../_helpers/webauthnFixture.js';

// A credential row stored before the exponent cap existed must fail fast on
// every login instead of folding an attacker-sized exponent again.
describe('authentication.finish — stored RSA key limits', () => {
  test('a stored key with an 80 KiB exponent is refused within 20 ms', () => {
    const n = new Uint8Array(
      Buffer.from(
        generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }).n,
        'base64url',
      ),
    );
    const e = new Uint8Array(60_000).fill(0xff);
    const publicKeyBase64Url = Buffer.from(cborEncode(coseRs256(n, e))).toString('base64url');
    assert.ok(publicKeyBase64Url.length > 80_000);
    const start = performance.now();
    assert.throws(() => importCredentialKey({ publicKeyBase64Url }), { code: ErrorCode.PUBLIC_KEY_UNSUPPORTED });
    assert.ok(performance.now() - start < 20, 'the stored key must be refused before the exponent is folded');
  });
});
