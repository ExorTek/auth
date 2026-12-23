import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createLocalKeySet } from '../src/local.js';
import { JwksError, ErrorCode } from '../src/errors.js';

describe('createLocalKeySet', () => {
  test('creates a key set with ES256 + EdDSA', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }, { alg: 'EdDSA' }]);
    assert.equal(ks.size, 2);
    assert.equal(ks.kids.length, 2);
  });

  test('toJSON returns only public keys (no d parameter)', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'pub-test' }]);
    const jwks = ks.toJSON();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].kid, 'pub-test');
    assert.equal(jwks.keys[0].d, undefined);
  });

  test('getSigningKey filters by alg', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }, { alg: 'EdDSA' }]);
    const es = ks.getSigningKey('ES256');
    assert.equal(es.alg, 'ES256');
    const ed = ks.getSigningKey('EdDSA');
    assert.equal(ed.alg, 'EdDSA');
    assert.equal(ks.getSigningKey('RS256'), null);
  });

  test('getSigningKey without alg returns newest active key', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }, { alg: 'EdDSA' }]);
    const newest = ks.getSigningKey();
    assert.equal(newest.alg, 'EdDSA');
  });

  test('rejects empty specs', async () => {
    await assert.rejects(() => createLocalKeySet([]), /non-empty array/);
  });

  test('rejects unsupported algorithm', async () => {
    await assert.rejects(() => createLocalKeySet([{ alg: 'INVALID' }]), /unsupported algorithm/);
  });

  test('explicit kid is used', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'my-kid' }]);
    assert.equal(ks.kids[0], 'my-kid');
  });
});

describe('rotate', () => {
  test('retires old key and creates new one', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'old' }]);
    const rotated = await ks.rotate({ alg: 'ES256' });
    assert.notEqual(rotated.kid, 'old');
    assert.equal(ks.size, 2);
    const sigKey = ks.getSigningKey('ES256');
    assert.equal(sigKey.kid, rotated.kid);
  });

  test('retired key stays in toJSON during grace period', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'old' }]);
    await ks.rotate({ alg: 'ES256' });
    const jwks = ks.toJSON();
    assert.equal(jwks.keys.length, 2);
    const kids = jwks.keys.map(k => k.kid);
    assert.ok(kids.includes('old'));
  });

  test('retired key is swept after grace period', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'old' }], { gracePeriod: 1 });
    await ks.rotate({ alg: 'ES256' });
    await new Promise(r => setTimeout(r, 10));
    assert.equal(ks.size, 1);
    const jwks = ks.toJSON();
    assert.equal(jwks.keys.length, 1);
    assert.notEqual(jwks.keys[0].kid, 'old');
  });

  test('resolve still works on retired key within grace', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'old' }], { gracePeriod: '1h' });
    await ks.rotate({ alg: 'ES256' });
    const key = await ks.resolve({ kid: 'old' });
    assert.equal(key.type, 'public');
  });

  test('explicit kid on rotate', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }]);
    const rotated = await ks.rotate({ alg: 'ES256', kid: 'new-kid' });
    assert.equal(rotated.kid, 'new-kid');
  });

  test('the old key keeps signing while the replacement is generated', async () => {
    const ks = await createLocalKeySet([{ alg: 'RS256', kid: 'old' }]);
    const pending = ks.rotate({ alg: 'RS256' });
    assert.equal(ks.getSigningKey('RS256')?.kid, 'old');
    const rotated = await pending;
    assert.equal(ks.getSigningKey('RS256')?.kid, rotated.kid);
  });

  test('rotate refuses a kid that is already in the set', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'fixed' }]);
    await assert.rejects(
      () => ks.rotate({ alg: 'ES256', kid: 'fixed' }),
      err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    assert.deepEqual(ks.kids, ['fixed']);
    assert.equal(ks.getSigningKey('ES256')?.kid, 'fixed');
  });

  test('a rotate that fails leaves the old key signing', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'old' }]);
    await assert.rejects(() => ks.rotate({ alg: 'ES256', curve: 'P-999' }), /unsupported curve/);
    assert.equal(ks.getSigningKey('ES256')?.kid, 'old');
    assert.deepEqual(ks.kids, ['old']);
  });
});

describe('addKey', () => {
  test('adds an existing key pair', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'k1' }]);
    const sigKey = ks.getSigningKey('ES256');
    const ks2 = await createLocalKeySet([{ alg: 'EdDSA' }]);
    ks2.addKey({ ...sigKey.privateJwk, kid: 'imported', alg: 'ES256' });
    assert.equal(ks2.size, 2);
    assert.ok(ks2.kids.includes('imported'));
  });

  test('throws on duplicate kid', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'dup' }]);
    const sigKey = ks.getSigningKey('ES256');
    assert.throws(() => ks.addKey({ ...sigKey.privateJwk, kid: 'dup', alg: 'ES256' }), /already exists/);
  });

  test('throws without kid', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }]);
    assert.throws(() => ks.addKey({ alg: 'ES256' }), /kid/);
  });

  test('throws without alg', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }]);
    assert.throws(() => ks.addKey({ kid: 'x' }), /alg/);
  });
});

describe('resolve', () => {
  test('resolves by kid', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    const key = await ks.resolve({ kid: 'r1' });
    assert.equal(key.type, 'public');
  });

  test('imports a key once and reuses it', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    assert.equal(await ks.resolve({ kid: 'r1' }), await ks.resolve({ kid: 'r1' }));
  });

  test('throws KID_NOT_FOUND for unknown kid', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    const err = await ks.resolve({ kid: 'unknown' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });

  test('a missing key reports KEY_NOT_FOUND, like the jws / jwt / jwe packages', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    await assert.rejects(ks.resolve({ kid: 'unknown' }), { code: 'KEY_NOT_FOUND', status: 401 });
    assert.equal(ErrorCode.KEY_NOT_FOUND, 'KEY_NOT_FOUND');
    assert.equal(ErrorCode.KID_NOT_FOUND, 'KEY_NOT_FOUND');
  });

  test('throws on alg mismatch', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    const err = await ks.resolve({ kid: 'r1', alg: 'RS256' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.ALG_MISMATCH);
    assert.ok(err.message.includes('alg mismatch'));
  });
});

describe('handler', () => {
  test('returns JSON with correct headers', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'h1' }]);
    const handler = ks.handler();
    let status, headers, body;
    const res = {
      writeHead(s, h) {
        status = s;
        headers = h;
      },
      end(b) {
        body = b;
      },
    };
    handler({}, res);
    assert.equal(status, 200);
    assert.equal(headers['content-type'], 'application/json; charset=utf-8');
    assert.equal(headers['cache-control'], 'public, max-age=300');
    const parsed = JSON.parse(body);
    assert.equal(parsed.keys.length, 1);
    assert.equal(parsed.keys[0].kid, 'h1');
  });

  test('custom cacheControl option', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }]);
    const handler = ks.handler({ cacheControl: 'no-cache' });
    let headers;
    handler(
      {},
      {
        writeHead(_, h) {
          headers = h;
        },
        end() {},
      },
    );
    assert.equal(headers['cache-control'], 'no-cache');
  });

  test('unwraps Fastify reply.raw', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'h2' }]);
    const handler = ks.handler();
    let status, headers, body;
    const reply = {
      raw: {
        writeHead(s, h) {
          status = s;
          headers = h;
        },
        end(b) {
          body = b;
        },
      },
    };
    handler({}, reply);
    assert.equal(status, 200);
    assert.equal(headers['content-type'], 'application/json; charset=utf-8');
    const parsed = JSON.parse(body);
    assert.equal(parsed.keys[0].kid, 'h2');
  });
});

describe('kids and size consistency', () => {
  test('both sweep retired keys', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'x' }], { gracePeriod: 1 });
    await ks.rotate({ alg: 'ES256' });
    await new Promise(r => setTimeout(r, 10));
    assert.equal(ks.size, 1);
    assert.equal(ks.kids.length, 1);
    assert.notEqual(ks.kids[0], 'x');
  });
});

describe('ES256K and rotate use', () => {
  test('generates a secp256k1 ES256K key and keeps it through rotation', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256K' }]);
    assert.equal(ks.getSigningKey('ES256K').publicJwk.crv, 'secp256k1');
    const rotated = await ks.rotate({ alg: 'ES256K' });
    assert.equal(rotated.publicJwk.crv, 'secp256k1');
  });

  test('rotate keeps the `use` of the key it replaces', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', use: 'enc' }]);
    const rotated = await ks.rotate({ alg: 'ES256' });
    assert.equal(rotated.publicJwk.use, 'enc');
    assert.equal(rotated.privateJwk.use, 'enc');
  });
});

describe('createLocalKeySet — gracePeriod is type-checked', () => {
  test('a gracePeriod that is not a non-negative duration is INVALID_ARGUMENT', async () => {
    for (const gracePeriod of ['one day', NaN, -1, '-1h', {}]) {
      await assert.rejects(
        createLocalKeySet([{ alg: 'ES256' }], { gracePeriod }),
        err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
        String(gracePeriod),
      );
    }
    assert.equal((await createLocalKeySet([{ alg: 'ES256' }], { gracePeriod: '1h' })).size, 1);
  });
});

describe('createLocalKeySet — curves and key use follow one table', () => {
  const isInvalidArgument = err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT;

  test('a curve the alg does not use is refused at creation and at rotate', async () => {
    await assert.rejects(createLocalKeySet([{ alg: 'ES256', curve: 'P-384' }]), isInvalidArgument);
    await assert.rejects(createLocalKeySet([{ alg: 'EdDSA', curve: 'X25519' }]), isInvalidArgument);
    const ks = await createLocalKeySet([{ alg: 'ES384' }]);
    assert.equal(ks.getSigningKey('ES384').publicJwk.crv, 'P-384');
    await assert.rejects(ks.rotate({ alg: 'ES384', curve: 'P-256' }), isInvalidArgument);
  });

  test('an Ed448 key generated for EdDSA can be added to another set', async () => {
    const source = await createLocalKeySet([{ alg: 'EdDSA', curve: 'Ed448', kid: 'ed448' }]);
    const { privateJwk } = source.getSigningKey('EdDSA');
    assert.equal(privateJwk.crv, 'Ed448');
    const target = await createLocalKeySet([{ alg: 'ES256' }]);
    target.addKey(privateJwk);
    assert.equal((await target.resolve({ kid: 'ed448', alg: 'EdDSA' })).asymmetricKeyType, 'ed448');
  });

  test('addKey still refuses a curve the alg does not use', async () => {
    const source = await createLocalKeySet([{ alg: 'ES384', kid: 'p384' }]);
    const { privateJwk } = source.getSigningKey('ES384');
    const target = await createLocalKeySet([{ alg: 'ES256' }]);
    assert.throws(() => target.addKey({ ...privateJwk, alg: 'ES256' }), isInvalidArgument);
  });

  test('resolve() refuses a key that is not for signature verification', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', use: 'enc', kid: 'enc' }]);
    await assert.rejects(
      ks.resolve({ kid: 'enc', alg: 'ES256' }),
      err => err instanceof JwksError && err.code === ErrorCode.KEY_NOT_FOUND && /verification/.test(err.message),
    );
  });
});
