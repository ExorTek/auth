import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { importCoseKey, algorithmForId, assertKeyMatchesAlgorithm, verifyCoseSignature } from '../../src/cose/key.js';
import { PasskeyError, ErrorCode } from '../../src/errors.js';

const bytes = b64u => new Uint8Array(Buffer.from(b64u, 'base64url'));
const data = new TextEncoder().encode('signed data');

/** COSE Key Map for a fresh key pair under `alg`. */
function keyPair(alg, curve) {
  if (curve === 'P-256') {
    const kp = generateKeyPairSync('ec', { namedCurve: curve });
    const jwk = kp.publicKey.export({ format: 'jwk' });
    const cose = new Map([
      [1, 2],
      [3, alg],
      [-1, 1],
      [-2, bytes(jwk.x)],
      [-3, bytes(jwk.y)],
    ]);
    return { ...kp, cose };
  }
  const kp = generateKeyPairSync(curve.toLowerCase());
  const jwk = kp.publicKey.export({ format: 'jwk' });
  const cose = new Map([
    [1, 1],
    [3, alg],
    [-1, curve === 'Ed25519' ? 6 : 7],
    [-2, bytes(jwk.x)],
  ]);
  return { ...kp, cose };
}

describe('COSE — fully-specified algorithms (RFC 9864)', () => {
  for (const [alg, name, curve, digest] of [
    [-9, 'ESP256', 'P-256', 'sha256'],
    [-19, 'Ed25519', 'Ed25519', null],
    [-53, 'Ed448', 'Ed448', null],
  ]) {
    test(`${name} (${alg}) imports and verifies`, () => {
      const { cose, privateKey } = keyPair(alg, curve);
      const imported = importCoseKey(cose);
      assert.equal(imported.name, name);
      assertKeyMatchesAlgorithm(imported.publicKey, alg);
      const signature = sign(digest, data, privateKey);
      assert.equal(verifyCoseSignature(imported.publicKey, algorithmForId(alg), data, signature), true);
    });
  }

  test('a curve other than the one the algorithm names is refused', () => {
    const unsupported = err => err instanceof PasskeyError && err.code === ErrorCode.PUBLIC_KEY_UNSUPPORTED;
    const { cose } = keyPair(-19, 'Ed448');
    assert.throws(() => importCoseKey(cose), unsupported);
    const ed25519 = importCoseKey(keyPair(-19, 'Ed25519').cose).publicKey;
    assert.throws(
      () => assertKeyMatchesAlgorithm(ed25519, -53),
      err => err.code === ErrorCode.UNSUPPORTED_ALGORITHM,
    );
  });
});

describe('assertKeyMatchesAlgorithm — RSA padding', () => {
  const mismatch = err => err instanceof PasskeyError && err.code === ErrorCode.UNSUPPORTED_ALGORITHM;
  const { publicKey: rsa } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const { publicKey: pss } = generateKeyPairSync('rsa-pss', { modulusLength: 2048 });

  test('RS256 / RS384 / RS512 take an rsa key only', () => {
    for (const alg of [-257, -258, -259]) {
      assertKeyMatchesAlgorithm(rsa, alg);
      assert.throws(() => assertKeyMatchesAlgorithm(pss, alg), mismatch);
    }
  });

  test('PS256 / PS384 / PS512 take an rsa or an rsa-pss key', () => {
    for (const alg of [-37, -38, -39]) {
      assertKeyMatchesAlgorithm(rsa, alg);
      assertKeyMatchesAlgorithm(pss, alg);
    }
  });
});
