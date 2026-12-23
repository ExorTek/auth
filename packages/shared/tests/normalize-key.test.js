import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createSecretKey, KeyObject } from 'node:crypto';

import { createKeyNormalizer, weakRsaModulus } from '../src/normalize-key.js';

class TestError extends Error {
  constructor(code, message, options) {
    super(message, options);
    this.code = code;
    this.name = 'TestError';
  }
}
const ErrorCode = { INVALID_KEY: 'INVALID_KEY' };

const TABLE = {
  HS256: { family: 'HMAC', kty: 'oct', hmacMinBytes: 32 },
  RS256: { family: 'RSA', kty: 'RSA' },
  ES256: { family: 'ECDSA', kty: 'EC', curve: 'P-256' },
  EdDSA: { family: 'EdDSA', kty: 'OKP' },
};
const lookupAlg = alg => {
  if (!(alg in TABLE)) throw new TestError('UNSUPPORTED', `unknown ${alg}`);
  return TABLE[alg];
};

const N = createKeyNormalizer({ ErrorClass: TestError, ErrorCode, lookupAlg });

describe('createKeyNormalizer', () => {
  test('KeyObject secret passthrough for HMAC', async () => {
    const secret = createSecretKey(Buffer.alloc(32));
    const out = await N.normalizeKey(secret, 'HS256', 'sign');
    assert.equal(out, secret);
  });

  test('Buffer HMAC secret → KeyObject', async () => {
    const out = await N.normalizeKey(Buffer.alloc(32), 'HS256', 'sign');
    assert.ok(out instanceof KeyObject);
    assert.equal(out.type, 'secret');
  });

  test('Uint8Array HMAC secret → KeyObject', async () => {
    const out = await N.normalizeKey(new Uint8Array(32), 'HS256', 'verify');
    assert.ok(out instanceof KeyObject);
  });

  test('Buffer under hmacMinBytes throws INVALID_KEY', async () => {
    await assert.rejects(
      N.normalizeKey(Buffer.alloc(16), 'HS256', 'sign'),
      err => err.code === 'INVALID_KEY' && /at least 32 bytes/.test(err.message),
    );
  });

  test('a PEM or DER public/private key as Buffer is refused for HMAC algs', async () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const inputs = [
      Buffer.from(rsa.publicKey.export({ type: 'spki', format: 'pem' })),
      rsa.publicKey.export({ type: 'spki', format: 'der' }),
      rsa.publicKey.export({ type: 'pkcs1', format: 'der' }),
      ec.publicKey.export({ type: 'spki', format: 'der' }),
      ec.privateKey.export({ type: 'pkcs8', format: 'der' }),
      new Uint8Array(rsa.publicKey.export({ type: 'spki', format: 'der' })),
    ];
    for (const key of inputs) {
      await assert.rejects(
        N.normalizeKey(key, 'HS256', 'verify'),
        err => err.code === 'INVALID_KEY' && /shared secret/.test(err.message),
      );
    }
  });

  test('a random binary secret is still accepted for HMAC algs', async () => {
    const out = await N.normalizeKey(
      Buffer.from(Array.from({ length: 64 }, (_, i) => (i * 37 + 11) & 255)),
      'HS256',
      'verify',
    );
    assert.equal(out.type, 'secret');
  });

  test('Buffer for asymmetric alg throws', async () => {
    await assert.rejects(
      N.normalizeKey(Buffer.alloc(32), 'RS256', 'sign'),
      err => err.code === 'INVALID_KEY' && /HMAC-only/.test(err.message),
    );
  });

  test('JWK oct → HMAC KeyObject', async () => {
    const jwk = { kty: 'oct', k: Buffer.alloc(32).toString('base64url') };
    const out = await N.normalizeKey(jwk, 'HS256', 'sign');
    assert.equal(out.type, 'secret');
  });

  test('JWK kty mismatch rejects', async () => {
    await assert.rejects(
      N.normalizeKey({ kty: 'RSA' }, 'HS256', 'sign'),
      err => err.code === 'INVALID_KEY' && /kty=oct/.test(err.message),
    );
  });

  test('JWK EC curve mismatch rejects', async () => {
    await assert.rejects(
      N.normalizeKey({ kty: 'EC', crv: 'P-384' }, 'ES256', 'verify'),
      err => err.code === 'INVALID_KEY' && /crv=P-256/.test(err.message),
    );
  });

  test('JWK sign without "d" rejects', async () => {
    await assert.rejects(
      N.normalizeKey({ kty: 'EC', crv: 'P-256', x: 'AA', y: 'AA' }, 'ES256', 'sign'),
      err => err.code === 'INVALID_KEY' && /private JWK/.test(err.message),
    );
  });

  test('RSA KeyObject under 2048 bits rejects', async () => {
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
    await assert.rejects(
      N.normalizeKey(privateKey, 'RS256', 'sign'),
      err => err.code === 'INVALID_KEY' && /2048 bits/.test(err.message),
    );
  });

  test('unknown shape rejects', async () => {
    await assert.rejects(
      N.normalizeKey(42, 'HS256', 'sign'),
      err => err.code === 'INVALID_KEY' && /expected KeyObject/.test(err.message),
    );
  });

  test('normalizeCore returns null for unknown shape (for wrapper packages)', async () => {
    const out = await N.normalizeCore('a PEM string', 'HS256', 'sign');
    assert.equal(out, null);
  });
});

test('createImportCache: reuses an import per input + tag, never caches failures', async () => {
  const { createImportCache } = await import('../src/normalize-key.js');
  const cache = createImportCache({ maxStrings: 2 });
  const jwk = {};
  let builds = 0;
  const build = () => ({ id: ++builds });
  const first = cache.object(jwk, 'ES256:verify', build);
  assert.equal(cache.object(jwk, 'ES256:verify', build), first);
  assert.notEqual(cache.object(jwk, 'ES256:sign', build), first);

  assert.throws(() =>
    cache.string('pem', 't', () => {
      throw new Error('bad');
    }),
  );
  assert.equal(cache.string('pem', 't', build).id, builds);

  cache.string('a', 't', build);
  cache.string('b', 't', build);
  const before = builds;
  cache.string('pem', 't', build); // evicted by the 2-entry bound
  assert.equal(builds, before + 1);
});

describe('JOSE-16: ECDSA curve on KeyObject / PEM keys', () => {
  const CURVES = { 'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1', secp256k1: 'secp256k1' };
  const ECTABLE = {
    ES256: { family: 'ECDSA', kty: 'EC', curve: 'P-256' },
    ES384: { family: 'ECDSA', kty: 'EC', curve: 'P-384' },
    ES512: { family: 'ECDSA', kty: 'EC', curve: 'P-521' },
    ES256K: { family: 'ECDSA', kty: 'EC', curve: 'secp256k1' },
  };
  const NN = createKeyNormalizer({
    ErrorClass: TestError,
    ErrorCode,
    lookupAlg: alg => ECTABLE[alg],
  });

  for (const [alg, meta] of Object.entries(ECTABLE)) {
    for (const [crv, namedCurve] of Object.entries(CURVES)) {
      const ok = crv === meta.curve;
      test(`${alg} + ${crv} KeyObject ${ok ? 'accepted' : 'rejected'}`, async () => {
        const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve });
        for (const [key, dir] of [
          [privateKey, 'sign'],
          [publicKey, 'verify'],
        ]) {
          const run = NN.normalizeKey(key, alg, dir);
          if (ok) {
            assert.ok((await run) instanceof KeyObject);
          } else {
            await assert.rejects(run, err => err.code === 'INVALID_KEY' && /curve/.test(err.message));
          }
        }
      });
    }
  }
});

describe('JOSE-15: EdDSA JWK curve', () => {
  test('an X25519 OKP JWK is refused for EdDSA with INVALID_KEY', async () => {
    const jwk = generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' });
    await assert.rejects(
      N.normalizeKey(jwk, 'EdDSA', 'verify'),
      err => err.code === 'INVALID_KEY' && /crv/.test(err.message),
    );
  });
  test('Ed25519 and Ed448 JWKs are accepted', async () => {
    for (const type of ['ed25519', 'ed448']) {
      const jwk = generateKeyPairSync(type).publicKey.export({ format: 'jwk' });
      assert.ok((await N.normalizeKey(jwk, 'EdDSA', 'verify')) instanceof KeyObject);
    }
  });
});

describe('JOSE-08: import cache follows in-place JWK mutation', () => {
  test('rotating the secret in place stops the old one verifying', async () => {
    const a = createSecretKey(Buffer.alloc(32, 1)).export({ format: 'jwk' });
    const b = createSecretKey(Buffer.alloc(32, 2)).export({ format: 'jwk' });
    const jwk = { ...a };
    const first = await N.normalizeKey(jwk, 'HS256', 'verify');
    jwk.k = b.k;
    const second = await N.normalizeKey(jwk, 'HS256', 'verify');
    assert.notEqual(second, first);
    assert.ok(second.export().equals(Buffer.alloc(32, 2)));
  });
  test('an unchanged JWK still hits the cache', async () => {
    const jwk = createSecretKey(Buffer.alloc(32, 3)).export({ format: 'jwk' });
    jwk.kty = 'oct';
    assert.equal(await N.normalizeKey(jwk, 'HS256', 'verify'), await N.normalizeKey(jwk, 'HS256', 'verify'));
  });
});

test('weakRsaModulus: flags RSA keys under 2048 bits only', () => {
  assert.equal(weakRsaModulus(generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey), 1024);
  assert.equal(weakRsaModulus(generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey), undefined);
  assert.equal(weakRsaModulus(generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey), undefined);
});

test('derSequenceSpansBuffer: every real DER key passes, a hex-string secret does not', async () => {
  const { derSequenceSpansBuffer } = await import('../src/normalize-key.js');
  const keys = [];
  for (const [type, opts] of [
    ['rsa', { modulusLength: 2048 }],
    ['ec', { namedCurve: 'P-256' }],
    ['ec', { namedCurve: 'P-521' }],
    ['ed25519', {}],
    ['x25519', {}],
  ]) {
    const kp = generateKeyPairSync(type, opts);
    keys.push(kp.publicKey.export({ format: 'der', type: 'spki' }));
    keys.push(kp.privateKey.export({ format: 'der', type: 'pkcs8' }));
    if (type === 'rsa') {
      keys.push(kp.publicKey.export({ format: 'der', type: 'pkcs1' }));
      keys.push(kp.privateKey.export({ format: 'der', type: 'pkcs1' }));
    }
    if (type === 'ec') {
      keys.push(kp.privateKey.export({ format: 'der', type: 'sec1' }));
    }
  }
  for (const der of keys) {
    assert.equal(derSequenceSpansBuffer(der), true);
  }
  assert.equal(derSequenceSpansBuffer(Buffer.from(`0${'a'.repeat(63)}`)), false);
  assert.equal(derSequenceSpansBuffer(Buffer.from([0x30, 0x05, 1, 2])), false);
});

test('HMAC Buffer secret: one import per Buffer, re-imported when its bytes change, DER keys still refused', async () => {
  const secret = Buffer.from(`0${'f'.repeat(63)}`); // starts with 0x30, as hex secrets often do
  const a = await N.normalizeKey(secret, 'HS256', 'verify');
  const b = await N.normalizeKey(secret, 'HS256', 'verify');
  assert.equal(a, b);
  secret[1] = 0x65;
  const c = await N.normalizeKey(secret, 'HS256', 'verify');
  assert.notEqual(c, a);
  assert.equal(c.export().equals(secret), true);
  const der = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'der', type: 'spki' });
  const padded = Buffer.concat([der, Buffer.alloc(Math.max(0, 32 - der.length))]);
  await assert.rejects(
    () => N.normalizeKey(der.length >= 32 ? der : padded, 'HS256', 'verify'),
    /not a PEM or DER key/,
  );
});

test('public JWK: structurally equal objects share one import; JWK metadata is checked on every call', async () => {
  const jwk = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
  const a = await N.normalizeKey({ ...jwk }, 'ES256', 'verify');
  const b = await N.normalizeKey(JSON.parse(JSON.stringify(jwk)), 'ES256', 'verify');
  assert.equal(a, b);
  await assert.rejects(() => N.normalizeKey({ ...jwk, use: 'enc' }, 'ES256', 'verify'), /not a signature key/);
  const same = { ...jwk };
  await N.normalizeKey(same, 'ES256', 'verify');
  same.use = 'enc';
  await assert.rejects(() => N.normalizeKey(same, 'ES256', 'verify'), /not a signature key/);
});

test('private JWK: never shared between objects', async () => {
  const jwk = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' });
  const a = await N.normalizeKey({ ...jwk }, 'ES256', 'sign');
  const b = await N.normalizeKey({ ...jwk }, 'ES256', 'sign');
  assert.notEqual(a, b);
});
