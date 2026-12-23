import { describe, test, mock, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';

import { thumbprint } from '@exortek/jwk/thumbprint';
import { createLocalKeySet } from '../src/local.js';
import { createRemoteJWKS } from '../src/remote.js';
import { ErrorCode, JwksError } from '../src/errors.js';

describe('default kid is the RFC 7638 thumbprint', () => {
  test('createLocalKeySet', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }, { alg: 'EdDSA' }]);
    for (const jwk of ks.toJSON().keys) {
      assert.equal(jwk.kid, await thumbprint(jwk));
    }
  });

  test('rotate', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256' }]);
    const entry = await ks.rotate({ alg: 'ES256' });
    assert.equal(entry.kid, await thumbprint(entry.publicJwk));
    assert.equal(entry.privateJwk.kid, entry.kid);
  });

  test('an explicit kid still wins', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'mine' }]);
    assert.deepEqual(ks.kids, ['mine']);
  });
});

describe('addKey validates eagerly', () => {
  async function fresh() {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'a' }]);
    return { ks, key: ks.getSigningKey('ES256').privateJwk };
  }

  test('garbage coordinates are rejected at add time', async () => {
    const { ks, key } = await fresh();
    assert.throws(
      () => ks.addKey({ ...key, kid: 'bad', x: 'AAAA' }),
      err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    assert.deepEqual(ks.kids, ['a']);
  });

  test('a public-only JWK is rejected', async () => {
    const { ks, key } = await fresh();
    const { d: _d, ...pub } = key;
    assert.throws(
      () => ks.addKey({ ...pub, kid: 'pub' }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  test('use: enc is rejected for a signing set', async () => {
    const { ks, key } = await fresh();
    assert.throws(
      () => ks.addKey({ ...key, kid: 'enc', use: 'enc' }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  test('a valid key is still accepted and resolves', async () => {
    const { ks, key } = await fresh();
    ks.addKey({ ...key, kid: 'ok' });
    assert.ok(await ks.resolve({ kid: 'ok', alg: 'ES256' }));
  });

  test('an alg that does not fit the key is rejected', async () => {
    const { ks, key } = await fresh();
    assert.throws(
      () => ks.addKey({ ...key, kid: 'x', alg: 'EdDSA' }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('ALG_MISMATCH', () => {
  afterEach(() => mock.restoreAll());

  test('local resolve', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    const err = await ks.resolve({ kid: 'r1', alg: 'RS256' }).catch(e => e);
    assert.equal(err.code, ErrorCode.ALG_MISMATCH);
    assert.equal(err.status, 401);
  });

  test('a missing kid stays KID_NOT_FOUND', async () => {
    const ks = await createLocalKeySet([{ alg: 'ES256', kid: 'r1' }]);
    const err = await ks.resolve({ kid: 'nope', alg: 'ES256' }).catch(e => e);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });
});

describe('remote errors never carry the URL query', () => {
  afterEach(() => mock.restoreAll());
  // A URI with credentials is refused at creation, so only the query is left to leak.
  const URI = 'https://example.com/jwks.json?token=secret';

  function leaked(err) {
    return /secret|pw@|user:/.test(err.message);
  }

  test('non-2xx, bad JSON, not a JWK Set, fetch failure, unknown kid', async () => {
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'ES256' };
    const respond = (status, body) => ({
      ok: status < 300,
      status,
      headers: new Map(),
      text: async () => body,
    });
    const cases = [
      respond(500, ''),
      respond(200, 'not json'),
      respond(200, '{}'),
      respond(200, JSON.stringify({ keys: [jwk] })),
    ];
    for (const res of cases) {
      mock.method(globalThis, 'fetch', async () => res);
      const resolver = createRemoteJWKS(URI);
      const err = await resolver({ kid: 'unknown', alg: 'ES256' }).catch(e => e);
      assert.ok(err instanceof JwksError);
      assert.ok(!leaked(err), err.message);
      mock.restoreAll();
    }
    mock.method(globalThis, 'fetch', async () => {
      throw new Error(`down: ${URI}`);
    });
    const err = await createRemoteJWKS(URI)({ kid: 'k' }).catch(e => e);
    assert.ok(!leaked(err), err.message);
  });
});

describe('hostile alg names are not a table hit', () => {
  test('createLocalKeySet / rotate / addKey refuse inherited names', async () => {
    for (const alg of ['constructor', '__proto__', 'toString']) {
      await assert.rejects(createLocalKeySet([{ alg }]), err => err.code === ErrorCode.INVALID_ARGUMENT, alg);
    }
    const ks = await createLocalKeySet([{ alg: 'ES256' }]);
    await assert.rejects(ks.rotate({ alg: 'constructor' }), err => err.code === ErrorCode.INVALID_ARGUMENT);
    const key = ks.getSigningKey('ES256').privateJwk;
    assert.throws(
      () => ks.addKey({ ...key, kid: 'z', alg: 'constructor' }),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});
