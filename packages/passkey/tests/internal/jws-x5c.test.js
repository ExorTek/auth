import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { parseCompactJwsWithX5c, verifyJwsSignature } from '../../src/internal/jws-x5c.js';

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

describe('parseCompactJwsWithX5c — header.x5c shape is checked before any allocation', () => {
  const b64u = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const jws = x5c => `${b64u({ alg: 'RS256', x5c })}.${b64u({})}.AA`;
  const parse = x5c => parseCompactJwsWithX5c(jws(x5c), { code: 'TEST_CODE', label: 'test', algs: ['RS256'] });

  const malformed = [
    ['an array-like object with a huge length', [{ length: 1e8 }]],
    ['a number', [5]],
    ['null', [null]],
    ['a nested array', [[1, 2]]],
    ['a serialized Buffer', [{ type: 'Buffer', data: [1] }]],
    ['an empty string', ['']],
    ['an oversized string', ['A'.repeat(100_000)]],
    ['a string that is not base64', ['not base64!']],
    ['more than five entries', ['MA==', 'MA==', 'MA==', 'MA==', 'MA==', 'MA==']],
  ];
  for (const [name, x5c] of malformed) {
    test(`refuses ${name} with the caller's code, without allocating`, () => {
      const before = process.memoryUsage().arrayBuffers;
      const start = performance.now();
      assert.throws(
        () => parse(x5c),
        // Refused by the shape check, not later by the certificate parser.
        err => err.code === 'TEST_CODE' && /header\.x5c/.test(err.message) && !/valid certificate/.test(err.message),
      );
      assert.ok(performance.now() - start < 20, 'the element must be refused before Buffer.from runs');
      assert.ok(process.memoryUsage().arrayBuffers - before < 64 * 1024 * 1024);
    });
  }
});
