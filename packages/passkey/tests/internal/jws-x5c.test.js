import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { verifyJwsSignature } from '../../src/internal/jws-x5c.js';

const INPUT = new TextEncoder().encode('header.payload');
const ec = namedCurve => generateKeyPairSync('ec', { namedCurve });
const signWith = (key, dsaEncoding) => sign('sha256', INPUT, { key, dsaEncoding });

describe('verifyJwsSignature — leaf key type must match alg', () => {
  test('accepts RS256 with an RSA key and ES256 with a P-256 key', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const p256 = ec('P-256');
    assert.equal(verifyJwsSignature('RS256', rsa.publicKey, INPUT, sign('sha256', INPUT, rsa.privateKey)), true);
    assert.equal(verifyJwsSignature('ES256', p256.publicKey, INPUT, signWith(p256.privateKey, 'ieee-p1363')), true);
  });

  test('rejects an ECDSA signature presented as RS256', () => {
    const { publicKey, privateKey } = ec('P-256');
    assert.equal(verifyJwsSignature('RS256', publicKey, INPUT, signWith(privateKey, 'der')), false);
  });

  test('rejects an RSA key presented as ES256', () => {
    // 512 bits so the signature is the 64 bytes ES256 expects.
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 512 });
    const signature = sign('sha256', INPUT, privateKey);
    assert.equal(signature.length, 64);
    assert.equal(verifyJwsSignature('ES256', publicKey, INPUT, signature), false);
  });

  for (const curve of ['secp256k1', 'P-384']) {
    test(`rejects a ${curve} key presented as ES256`, () => {
      const { publicKey, privateKey } = ec(curve);
      assert.equal(verifyJwsSignature('ES256', publicKey, INPUT, signWith(privateKey, 'ieee-p1363')), false);
    });
  }
});
