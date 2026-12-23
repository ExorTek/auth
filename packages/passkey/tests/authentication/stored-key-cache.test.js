import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { importCredentialKey } from '../../src/authentication/stored-credential.js';
import { ErrorCode } from '../../src/errors.js';
import { cborEncode, coseEs256 } from '../_helpers/webauthnFixture.js';

function storedEs256() {
  const jwk = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
  const cose = coseEs256(
    new Uint8Array(Buffer.from(/** @type {string} */ (jwk.x), 'base64url')),
    new Uint8Array(Buffer.from(/** @type {string} */ (jwk.y), 'base64url')),
  );
  return Buffer.from(cborEncode(cose)).toString('base64url');
}

// Logins with the same stored row reuse the imported key instead of decoding
// the CBOR and building a KeyObject again.
describe('authentication.finish — stored key import cache', () => {
  test('two imports of the same publicKeyBase64Url build the key once', () => {
    const publicKeyBase64Url = storedEs256();
    const first = importCredentialKey({ publicKeyBase64Url });
    const second = importCredentialKey({ publicKeyBase64Url, algorithm: -7 });
    assert.equal(first.algorithm, -7);
    assert.equal(second.algorithm, -7);
    assert.equal(second.publicKey, first.publicKey);
  });

  test('a different stored key is imported on its own', () => {
    const a = importCredentialKey({ publicKeyBase64Url: storedEs256() });
    const b = importCredentialKey({ publicKeyBase64Url: storedEs256() });
    assert.notEqual(a.publicKey, b.publicKey);
  });

  test('a cached key still refuses a stored algorithm that disagrees', () => {
    const publicKeyBase64Url = storedEs256();
    importCredentialKey({ publicKeyBase64Url });
    assert.throws(() => importCredentialKey({ publicKeyBase64Url, algorithm: -257 }), {
      code: ErrorCode.UNSUPPORTED_ALGORITHM,
    });
  });

  test('the returned record is not shared between callers', () => {
    const publicKeyBase64Url = storedEs256();
    const first = importCredentialKey({ publicKeyBase64Url });
    first.algorithm = -257;
    assert.equal(importCredentialKey({ publicKeyBase64Url }).algorithm, -7);
  });
});
