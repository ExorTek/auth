import { describe, test, mock, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createRemoteJWKS } from '../src/remote.js';
import { JwksError, ErrorCode } from '../src/errors.js';

const SAMPLE_EC_JWK = {
  kty: 'EC',
  crv: 'P-256',
  kid: 'k1',
  use: 'sig',
  alg: 'ES256',
  x: '5YS4Mvk2pzkk0nTsQYZlSSLui9rRmoidouWxW0uvrU8',
  y: 'IcN0gCXagiHkKeGooEGoF6eeOZiSgqsGUzrmDkFGOLU',
};

function fakeJwksResponse(keys = [SAMPLE_EC_JWK]) {
  return { keys };
}

function okResponse(body) {
  const json = JSON.stringify(body);
  return {
    ok: true,
    status: 200,
    headers: new Map([['content-length', String(json.length)]]),
    text: async () => json,
  };
}

function mockFetch(impl) {
  return mock.method(globalThis, 'fetch', impl);
}

describe('createRemoteJWKS — validation', () => {
  test('rejects empty uri', () => {
    assert.throws(() => createRemoteJWKS(''), /uri/);
  });

  test('rejects an unparsable uri with JwksError INVALID_ARGUMENT', () => {
    assert.throws(
      () => createRemoteJWKS('::not a url'),
      err => {
        assert.ok(err instanceof JwksError);
        assert.equal(err.code, ErrorCode.INVALID_ARGUMENT);
        assert.ok(err.cause instanceof TypeError);
        return true;
      },
    );
  });

  test('rejects non-http/https protocol', () => {
    assert.throws(() => createRemoteJWKS('file:///etc/passwd'), /http or https/);
  });

  test('rejects http without allowInsecure', () => {
    assert.throws(() => createRemoteJWKS('http://example.com/jwks'), /https/);
  });

  test('allows http with allowInsecure', () => {
    const resolver = createRemoteJWKS('http://example.com/jwks', { allowInsecure: true });
    assert.ok(typeof resolver === 'function');
  });

  test('allows https by default', () => {
    const resolver = createRemoteJWKS('https://example.com/jwks');
    assert.ok(typeof resolver === 'function');
  });
});

describe('resolver — fetch and cache', () => {
  afterEach(() => mock.restoreAll());

  test('initial resolve fetches and returns key', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const key = await resolver({ kid: 'k1', alg: 'ES256' });
    assert.equal(key.type, 'public');
    assert.equal(fn.mock.callCount(), 1);
  });

  test('second resolve uses cache (no second fetch)', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    await resolver({ kid: 'k1' });
    await resolver({ kid: 'k1' });
    assert.equal(fn.mock.callCount(), 1);
  });

  test('cache:false triggers refetch on every resolve', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      cache: false,
      cooldownMs: 0,
    });
    await resolver({ kid: 'k1' });
    await resolver({ kid: 'k1' });
    assert.equal(fn.mock.callCount(), 2);
  });

  test('stale cache triggers refetch', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      cacheTtl: 1,
      cooldownMs: 0,
    });
    await resolver({ kid: 'k1' });
    await new Promise(r => setTimeout(r, 10));
    await resolver({ kid: 'k1' });
    assert.equal(fn.mock.callCount(), 2);
  });
});

describe('resolver — kid-miss refetch', () => {
  afterEach(() => mock.restoreAll());

  test('refetches on unknown kid when cooldown allows', async () => {
    let keys = [SAMPLE_EC_JWK];
    const fn = mockFetch(async () => okResponse({ keys }));

    const resolver = createRemoteJWKS('https://example.com/jwks', { cooldownMs: 0 });

    await resolver({ kid: 'k1' });
    assert.equal(fn.mock.callCount(), 1);

    keys = [SAMPLE_EC_JWK, { ...SAMPLE_EC_JWK, kid: 'k2' }];

    const key2 = await resolver({ kid: 'k2' });
    assert.equal(key2.type, 'public');
    assert.equal(fn.mock.callCount(), 2);
  });

  test('a key found by a kid-miss refetch still gets the alg check', async () => {
    let keys = [SAMPLE_EC_JWK];
    mockFetch(async () => okResponse({ keys }));
    const resolver = createRemoteJWKS('https://example.com/jwks', { cooldownMs: 0 });
    await resolver({ kid: 'k1' });

    keys = [SAMPLE_EC_JWK, { ...SAMPLE_EC_JWK, kid: 'k3', alg: 'ES256' }];
    await assert.rejects(resolver({ kid: 'k3', alg: 'RS256' }), /alg mismatch/);
  });

  test('cooldown prevents rapid refetches', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));

    const resolver = createRemoteJWKS('https://example.com/jwks', { cooldownMs: 60_000 });

    await resolver({ kid: 'k1' });
    assert.equal(fn.mock.callCount(), 1);

    const err = await resolver({ kid: 'unknown' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
    assert.equal(fn.mock.callCount(), 1);
  });
});

describe('resolver — error handling', () => {
  afterEach(() => mock.restoreAll());

  test('throws KID_NOT_FOUND for missing kid header', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({}).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });

  test('throws FETCH_FAILED on non-ok response', async () => {
    mockFetch(async () => ({
      ok: false,
      status: 500,
      headers: new Map(),
      text: async () => 'Internal Server Error',
    }));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
  });

  test('throws FETCH_FAILED on redirect response', async () => {
    mockFetch(async () => ({
      ok: false,
      status: 302,
      headers: new Map([['location', 'http://169.254.169.254/latest/meta-data/']]),
    }));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
    assert.match(err.message, /redirect/i);
  });

  test('throws FETCH_FAILED on oversized response', async () => {
    mockFetch(async () => ({
      ok: true,
      status: 200,
      headers: new Map([['content-length', '2000000']]),
    }));
    const resolver = createRemoteJWKS('https://example.com/jwks', { maxResponseSize: 1_000_000 });
    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
    assert.match(err.message, /maxResponseSize/i);
  });

  test('stops reading a response with no content-length once the cap is crossed', async () => {
    // A chunked reply advertises no length, so the header gate cannot see it.
    // The body must be capped while it streams, not after it is buffered.
    const CHUNK = new Uint8Array(32 * 1024);
    let chunksDelivered = 0;
    let cancelled = false;

    mockFetch(async () => ({
      ok: true,
      status: 200,
      headers: new Map(),
      body: {
        getReader: () => ({
          read: async () => {
            chunksDelivered++;
            return { done: false, value: CHUNK };
          },
          cancel: async () => {
            cancelled = true;
          },
        }),
      },
      text: async () => {
        throw new Error('text() must not be used — it would buffer the whole body');
      },
    }));

    const resolver = createRemoteJWKS('https://example.com/jwks', { maxResponseSize: 64 * 1024 });
    const err = await resolver({ kid: 'k1' }).catch(e => e);

    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
    assert.match(err.message, /maxResponseSize/i);
    // 64 KiB cap over 32 KiB chunks: two fit, the third crosses it and stops.
    assert.equal(chunksDelivered, 3, 'must stop at the first chunk past the cap');
    assert.ok(cancelled, 'the remainder of the stream must be cancelled');
  });

  test('the timeout also covers a body that arrives too slowly', async () => {
    // Headers come back at once, then the body never finishes. Clearing the
    // timer at the headers would leave this read hanging forever.
    mockFetch(async (_url, init) => ({
      ok: true,
      status: 200,
      headers: new Map(),
      body: {
        getReader: () => ({
          read: () =>
            new Promise((_resolve, reject) => {
              init.signal.addEventListener('abort', () => reject(init.signal.reason));
            }),
          cancel: async () => {},
        }),
      },
    }));

    const resolver = createRemoteJWKS('https://example.com/jwks', { timeout: 50 });
    const err = await resolver({ kid: 'k1' }).catch(e => e);

    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
    assert.match(err.message, /timed out/);
  });

  test('throws FETCH_FAILED on invalid response body', async () => {
    mockFetch(async () => okResponse({ notKeys: [] }));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
  });

  test('fetch failure preserves old cache', async () => {
    let shouldFail = false;
    const fn = mockFetch(async () => {
      if (shouldFail) throw new Error('network down');
      return okResponse(fakeJwksResponse());
    });

    const resolver = createRemoteJWKS('https://example.com/jwks', {
      cacheTtl: 1,
      cooldownMs: 0,
    });

    await resolver({ kid: 'k1' });
    assert.equal(fn.mock.callCount(), 1);

    await new Promise(r => setTimeout(r, 10));
    shouldFail = true;

    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof Error);
    assert.equal(fn.mock.callCount(), 2);

    shouldFail = false;
    const key = await resolver({ kid: 'k1' });
    assert.equal(key.type, 'public');
    assert.equal(fn.mock.callCount(), 3);
  });

  test('cooldown applies after failed fetch too', async () => {
    let shouldFail = true;
    const fn = mockFetch(async () => {
      if (shouldFail) throw new Error('network down');
      return okResponse(fakeJwksResponse());
    });

    const resolver = createRemoteJWKS('https://example.com/jwks', { cooldownMs: 60_000 });

    await resolver({ kid: 'k1' }).catch(() => {});
    assert.equal(fn.mock.callCount(), 1);

    shouldFail = false;
    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
    assert.equal(fn.mock.callCount(), 1);
  });
});

describe('resolver — alg cross-check', () => {
  afterEach(() => mock.restoreAll());

  test('throws on alg mismatch', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1', alg: 'RS256' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.ALG_MISMATCH);
    assert.ok(err.message.includes('alg mismatch'));
  });

  test('passes when alg matches', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const key = await resolver({ kid: 'k1', alg: 'ES256' });
    assert.equal(key.type, 'public');
  });

  test('passes when alg is not provided', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const key = await resolver({ kid: 'k1' });
    assert.equal(key.type, 'public');
  });
});

describe('resolver — coalescing', () => {
  afterEach(() => mock.restoreAll());

  test('concurrent calls coalesce into single fetch', async () => {
    let callCount = 0;
    mockFetch(async () => {
      callCount++;
      await new Promise(r => setTimeout(r, 50));
      return okResponse(fakeJwksResponse());
    });

    const resolver = createRemoteJWKS('https://example.com/jwks');

    const [k1, k2] = await Promise.all([resolver({ kid: 'k1' }), resolver({ kid: 'k1' })]);

    assert.equal(k1.type, 'public');
    assert.equal(k2.type, 'public');
    assert.equal(callCount, 1);
  });
});

describe('staleWhileError', () => {
  afterEach(() => mock.restoreAll());

  test('serves stale cache when refetch fails', async () => {
    let shouldFail = false;
    mockFetch(async () => {
      if (shouldFail) throw new Error('network down');
      return okResponse(fakeJwksResponse());
    });

    const resolver = createRemoteJWKS('https://example.com/jwks', {
      staleWhileError: true,
      cacheTtl: 1,
      cooldownMs: 0,
    });

    await resolver({ kid: 'k1' });
    await new Promise(r => setTimeout(r, 10));
    shouldFail = true;

    const key = await resolver({ kid: 'k1' });
    assert.equal(key.type, 'public');
  });

  test('still throws when no cache exists', async () => {
    mockFetch(async () => {
      throw new Error('network down');
    });

    const resolver = createRemoteJWKS('https://example.com/jwks', {
      staleWhileError: true,
    });

    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof Error);
  });
});

describe('stale cache is not served after a failed refetch', () => {
  afterEach(() => mock.restoreAll());

  test('staleWhileError:false rejects every call inside the cooldown', async () => {
    let down = false;
    mockFetch(async () => {
      if (down) return { ok: false, status: 503, headers: new Map(), text: async () => '' };
      return okResponse(fakeJwksResponse());
    });
    const resolver2 = createRemoteJWKS('https://example.com/jwks', { cacheTtl: 5, cooldownMs: 40 });
    await resolver2({ kid: 'k1' });
    await new Promise(r => setTimeout(r, 60));
    down = true;
    const first = await resolver2({ kid: 'k1' }).catch(e => e);
    assert.ok(first instanceof JwksError);
    assert.equal(first.code, ErrorCode.FETCH_FAILED);
    for (let i = 0; i < 3; i++) {
      const again = await resolver2({ kid: 'k1' }).catch(e => e);
      assert.ok(again instanceof JwksError, 'stale key must not be served within the cooldown');
      assert.equal(again.code, ErrorCode.FETCH_FAILED);
    }
  });

  test('recovers once the endpoint is back', async () => {
    let down = false;
    mockFetch(async () => {
      if (down) throw new Error('network down');
      return okResponse(fakeJwksResponse());
    });
    const resolver = createRemoteJWKS('https://example.com/jwks', { cacheTtl: 5, cooldownMs: 20 });
    await resolver({ kid: 'k1' });
    await new Promise(r => setTimeout(r, 30));
    down = true;
    await resolver({ kid: 'k1' }).catch(() => {});
    down = false;
    await new Promise(r => setTimeout(r, 30));
    const key = await resolver({ kid: 'k1' });
    assert.equal(key.type, 'public');
  });

  test('staleWhileError:true serves stale inside the cooldown', async () => {
    let down = false;
    mockFetch(async () => {
      if (down) throw new Error('network down');
      return okResponse(fakeJwksResponse());
    });
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      staleWhileError: true,
      cacheTtl: 5,
      cooldownMs: 60_000,
    });
    await resolver({ kid: 'k1' });
    await new Promise(r => setTimeout(r, 20));
    down = true;
    const key = await resolver({ kid: 'k1' });
    assert.equal(key.type, 'public');
  });

  test('maxStale bounds staleWhileError:true', async () => {
    let down = false;
    mockFetch(async () => {
      if (down) throw new Error('network down');
      return okResponse(fakeJwksResponse());
    });
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      staleWhileError: true,
      cacheTtl: 5,
      maxStale: 60,
      cooldownMs: 0,
    });
    await resolver({ kid: 'k1' });
    await new Promise(r => setTimeout(r, 20));
    down = true;
    assert.equal((await resolver({ kid: 'k1' })).type, 'public');
    await new Promise(r => setTimeout(r, 80));
    const err = await resolver({ kid: 'k1' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
  });

  test('maxStale must be a non-negative duration', () => {
    for (const maxStale of [-1, Number.NaN, 'soon', {}]) {
      assert.throws(
        () => createRemoteJWKS('https://example.com/jwks', { maxStale }),
        err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
  });
});

describe('onInvalidKey callback', () => {
  afterEach(() => mock.restoreAll());

  test('called on kid not found', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const calls = [];
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      cooldownMs: 60_000,
      onInvalidKey: (header, err) => calls.push({ header, err }),
    });

    await resolver({ kid: 'k1' });
    await resolver({ kid: 'missing' }).catch(() => {});

    assert.equal(calls.length, 1);
    assert.equal(calls[0].header.kid, 'missing');
    assert.ok(calls[0].err instanceof JwksError);
  });

  test('called on alg mismatch', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const calls = [];
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      onInvalidKey: (header, err) => calls.push({ header, err }),
    });

    await resolver({ kid: 'k1', alg: 'RS256' }).catch(() => {});

    assert.equal(calls.length, 1);
    assert.ok(calls[0].err.message.includes('alg mismatch'));
  });
});

describe('reload and cachedKids', () => {
  afterEach(() => mock.restoreAll());

  test('reload clears cache and refetches', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks', { cooldownMs: 0 });
    await resolver({ kid: 'k1' });
    assert.deepEqual(resolver.cachedKids(), ['k1']);

    await resolver.reload();
    assert.equal(fn.mock.callCount(), 2);
    assert.deepEqual(resolver.cachedKids(), ['k1']);
  });

  test('cachedKids returns empty before first fetch', () => {
    const resolver = createRemoteJWKS('https://example.com/jwks');
    assert.deepEqual(resolver.cachedKids(), []);
  });
});

describe('LRU eviction', () => {
  afterEach(() => mock.restoreAll());

  test('recently accessed key survives eviction', async () => {
    const keys = [
      { ...SAMPLE_EC_JWK, kid: 'k1' },
      { ...SAMPLE_EC_JWK, kid: 'k2' },
      { ...SAMPLE_EC_JWK, kid: 'k3' },
    ];
    mockFetch(async () => okResponse({ keys }));

    const resolver = createRemoteJWKS('https://example.com/jwks', { maxCacheKeys: 2 });

    await resolver({ kid: 'k1' });
    await resolver({ kid: 'k2' });
    await resolver({ kid: 'k1' });
    await resolver({ kid: 'k3' });

    const key1 = await resolver({ kid: 'k1' });
    assert.equal(key1.type, 'public');
  });
});

describe('createRemoteJWKS — host policy', () => {
  test('refuses a URI whose host the policy rejects', () => {
    assert.throws(
      () =>
        createRemoteJWKS('https://internal.svc.local/jwks', {
          allowHost: hostname => hostname.endsWith('.example.com'),
        }),
      err => err instanceof JwksError && /not allowed/i.test(err.message),
    );
  });

  test('accepts a URI the policy allows, and passes the parsed URL through', () => {
    const seen = [];
    const resolver = createRemoteJWKS('https://idp.example.com/jwks', {
      allowHost: (hostname, url) => {
        seen.push([hostname, url.protocol]);
        return true;
      },
    });
    assert.equal(typeof resolver, 'function');
    assert.deepEqual(seen, [['idp.example.com', 'https:']]);
  });

  test('rejects a non-function policy', () => {
    assert.throws(
      () => createRemoteJWKS('https://idp.example.com/jwks', { allowHost: 'nope' }),
      err => err instanceof JwksError,
    );
  });
});

describe('resolver — keys without kid and duplicate kids', () => {
  afterEach(() => mock.restoreAll());

  const { kid: _kid, ...KIDLESS_EC } = SAMPLE_EC_JWK;
  const OTHER_EC = {
    ...generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey.export({ format: 'jwk' }),
    kid: 'k2',
    use: 'sig',
    alg: 'ES384',
  };

  test('a kid-less token resolves the single compatible key', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([KIDLESS_EC])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const key = await resolver({ alg: 'ES256' });
    assert.equal(key.type, 'public');
  });

  test('a kid-less token is rejected when two keys are compatible', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([KIDLESS_EC, { ...SAMPLE_EC_JWK, kid: 'k9' }])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ alg: 'ES256' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });

  test('a kid-less token without alg never selects a key', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([KIDLESS_EC])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({}).catch(e => e);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });

  test('a kid-less token skips keys whose alg differs', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([KIDLESS_EC, OTHER_EC])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const key = await resolver({ alg: 'ES384' });
    assert.equal(key.asymmetricKeyDetails?.namedCurve ?? key.asymmetricKeyType, 'secp384r1');
  });

  test('duplicate kids are both kept and disambiguated by alg', async () => {
    const dup384 = { ...OTHER_EC, kid: 'k1' };
    mockFetch(async () => okResponse(fakeJwksResponse([SAMPLE_EC_JWK, dup384])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const k256 = await resolver({ kid: 'k1', alg: 'ES256' });
    const k384 = await resolver({ kid: 'k1', alg: 'ES384' });
    assert.notEqual(k256, k384);
  });

  test('duplicate kids with the same alg are ambiguous and rejected', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([SAMPLE_EC_JWK, { ...SAMPLE_EC_JWK }])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1', alg: 'ES256' }).catch(e => e);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });
});

describe('resolver — use and key_ops', () => {
  afterEach(() => mock.restoreAll());

  test('an encryption key never verifies signatures', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([{ ...SAMPLE_EC_JWK, use: 'enc', alg: undefined }])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1', alg: 'ES256' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });

  test('key_ops without verify is refused', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([{ ...SAMPLE_EC_JWK, use: undefined, key_ops: ['encrypt'] }])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const err = await resolver({ kid: 'k1', alg: 'ES256' }).catch(e => e);
    assert.equal(err.code, ErrorCode.KID_NOT_FOUND);
  });

  test('key_ops with verify is accepted', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([{ ...SAMPLE_EC_JWK, use: undefined, key_ops: ['verify'] }])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    assert.equal((await resolver({ kid: 'k1', alg: 'ES256' })).type, 'public');
  });

  test('a key without use or key_ops is still accepted', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([{ ...SAMPLE_EC_JWK, use: undefined }])));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    assert.equal((await resolver({ kid: 'k1', alg: 'ES256' })).type, 'public');
  });
});

describe('createRemoteJWKS — credentials and failure causes', () => {
  afterEach(() => mock.restoreAll());

  test('refuses a URI that carries a username or password', () => {
    for (const uri of [
      'https://user:pass@example.com/jwks',
      'https://user@example.com/jwks',
      'https://:pw@example.com/jwks',
    ]) {
      assert.throws(
        () => createRemoteJWKS(uri),
        err => {
          assert.ok(err instanceof JwksError);
          assert.equal(err.code, ErrorCode.INVALID_ARGUMENT);
          assert.match(err.message, /options\.headers/);
          assert.doesNotMatch(err.message, /pass/);
          return true;
        },
        uri,
      );
    }
  });

  test('a network failure keeps the query string out of the message and the original error as cause', async () => {
    const original = Object.assign(new TypeError('fetch failed: https://example.com/jwks?token=abc'), {
      cause: { code: 'ECONNREFUSED' },
    });
    mockFetch(async () => {
      throw original;
    });
    const resolver = createRemoteJWKS('https://example.com/jwks?token=abc');
    const err = await resolver({ kid: 'k1', alg: 'ES256' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.FETCH_FAILED);
    assert.doesNotMatch(err.message, /token=abc/);
    assert.match(err.message, /ECONNREFUSED/);
    assert.equal(err.cause, original);
  });
});

describe('createRemoteJWKS — numeric options are type-checked', () => {
  const BAD = ['1mb', '5000', NaN, -1, 1.5, Infinity, null, true];

  for (const name of ['maxResponseSize', 'timeout', 'cooldownMs', 'maxCacheKeys']) {
    test(`${name} must be a safe integer in range`, () => {
      for (const value of BAD) {
        assert.throws(
          () => createRemoteJWKS('https://example.com/jwks', { [name]: value }),
          err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
          `${name}=${String(value)}`,
        );
      }
      // 0 is a valid cooldown / cache size; a 0 ms timeout or a 0-byte cap
      // could never fetch anything and is refused.
      if (name === 'cooldownMs' || name === 'maxCacheKeys') {
        assert.equal(typeof createRemoteJWKS('https://example.com/jwks', { [name]: 0 }), 'function');
      }
    });
  }

  for (const name of ['cacheTtl', 'maxStale']) {
    test(`${name} must be a duration`, () => {
      for (const value of ['ten minutes', NaN, -1, '-5m', null, true, {}]) {
        assert.throws(
          () => createRemoteJWKS('https://example.com/jwks', { [name]: value }),
          err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
          `${name}=${String(value)}`,
        );
      }
      assert.equal(typeof createRemoteJWKS('https://example.com/jwks', { [name]: '5m' }), 'function');
      assert.equal(typeof createRemoteJWKS('https://example.com/jwks', { [name]: 60_000 }), 'function');
    });
  }
});

describe('createRemoteJWKS — allowHost is awaited and checked before every fetch', () => {
  afterEach(() => mock.restoreAll());

  test('an async allowHost that resolves to false blocks the fetch', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://internal.example/jwks', { allowHost: async () => false });
    await assert.rejects(
      resolver({ kid: 'k1', alg: 'ES256' }),
      err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT && /not allowed/.test(err.message),
    );
    assert.equal(fn.mock.callCount(), 0);
  });

  test('an async allowHost that resolves to true lets the fetch through', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://idp.example/jwks', { allowHost: async () => true });
    assert.equal((await resolver({ kid: 'k1', alg: 'ES256' })).type, 'public');
  });

  test('only true passes: a truthy non-boolean is refused', () => {
    for (const value of [1, 'yes', {}]) {
      assert.throws(
        () => createRemoteJWKS('https://idp.example/jwks', { allowHost: () => value }),
        err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
        String(value),
      );
    }
  });

  test('the decision is re-checked before a later fetch', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    let allowed = true;
    const resolver = createRemoteJWKS('https://idp.example/jwks', { allowHost: () => allowed, cooldownMs: 0 });
    await resolver({ kid: 'k1', alg: 'ES256' });
    allowed = false;
    await assert.rejects(resolver.reload(), err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT);
    assert.equal(fn.mock.callCount(), 1);
  });

  test('an allowHost that throws refuses the fetch with a JwksError', async () => {
    const fn = mockFetch(async () => okResponse(fakeJwksResponse()));
    const boom = new Error('dns down');
    const resolver = createRemoteJWKS('https://idp.example/jwks', {
      allowHost: async () => {
        throw boom;
      },
    });
    const err = await resolver({ kid: 'k1', alg: 'ES256' }).catch(e => e);
    assert.ok(err instanceof JwksError);
    assert.equal(err.code, ErrorCode.INVALID_ARGUMENT);
    assert.equal(err.cause, boom);
    assert.equal(fn.mock.callCount(), 0);
  });
});

describe('resolver.reload — the working key set survives a failed reload', () => {
  afterEach(() => mock.restoreAll());

  const down = () => ({ ok: false, status: 503, headers: new Map(), text: async () => '' });

  test('with staleWhileError the old keys keep resolving after reload() fails', async () => {
    let healthy = true;
    mockFetch(async () => (healthy ? okResponse(fakeJwksResponse()) : down()));
    const resolver = createRemoteJWKS('https://example.com/jwks', { staleWhileError: true });
    await resolver({ kid: 'k1', alg: 'ES256' });
    healthy = false;
    await assert.rejects(resolver.reload(), { code: ErrorCode.FETCH_FAILED });
    assert.deepEqual(resolver.cachedKids(), ['k1']);
    assert.equal((await resolver({ kid: 'k1', alg: 'ES256' })).type, 'public');
  });

  test('without staleWhileError a failed reload() is reported by the next resolve', async () => {
    let healthy = true;
    mockFetch(async () => (healthy ? okResponse(fakeJwksResponse()) : down()));
    const resolver = createRemoteJWKS('https://example.com/jwks');
    await resolver({ kid: 'k1', alg: 'ES256' });
    healthy = false;
    await assert.rejects(resolver.reload(), { code: ErrorCode.FETCH_FAILED });
    await assert.rejects(resolver({ kid: 'k1', alg: 'ES256' }), { code: ErrorCode.FETCH_FAILED });
  });

  test('once the endpoint is back, the next resolve after the cooldown fetches again', async () => {
    let healthy = true;
    const fn = mockFetch(async () => (healthy ? okResponse(fakeJwksResponse()) : down()));
    const resolver = createRemoteJWKS('https://example.com/jwks', { cooldownMs: 0 });
    await resolver({ kid: 'k1', alg: 'ES256' });
    healthy = false;
    await assert.rejects(resolver.reload());
    healthy = true;
    assert.equal((await resolver({ kid: 'k1', alg: 'ES256' })).type, 'public');
    assert.equal(fn.mock.callCount(), 3);
  });

  test('reload() during an in-flight fetch waits for it, then fetches again', async () => {
    /** @type {(v: unknown) => void} */
    let release = () => {};
    let calls = 0;
    mockFetch(async () => {
      calls += 1;
      if (calls === 1) {
        await new Promise(r => {
          release = r;
        });
      }
      return okResponse(fakeJwksResponse());
    });
    const resolver = createRemoteJWKS('https://example.com/jwks');
    const first = resolver({ kid: 'k1', alg: 'ES256' });
    await new Promise(r => setImmediate(r));
    const reloading = resolver.reload();
    release(undefined);
    await first;
    await reloading;
    assert.equal(calls, 2);
  });
});

describe('resolver — a key that validates but cannot be imported', () => {
  afterEach(() => mock.restoreAll());

  // Right lengths, but not a point on P-256: validate() passes, import fails.
  const OFF_CURVE = {
    kty: 'EC',
    crv: 'P-256',
    kid: 'bad',
    alg: 'ES256',
    x: Buffer.alloc(32, 1).toString('base64url'),
    y: Buffer.alloc(32, 2).toString('base64url'),
  };

  test('raises KEY_NOT_FOUND with the import error as cause, calls onInvalidKey and drops the kid', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse([SAMPLE_EC_JWK, OFF_CURVE])));
    const seen = [];
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      onInvalidKey: (header, err) => seen.push([header.kid, err.code]),
    });
    const err = await resolver({ kid: 'bad', alg: 'ES256' }).catch(e => e);
    assert.ok(err instanceof JwksError, String(err));
    assert.equal(err.code, ErrorCode.KEY_NOT_FOUND);
    assert.ok(err.cause instanceof Error);
    assert.deepEqual(seen, [['bad', ErrorCode.KEY_NOT_FOUND]]);
    assert.deepEqual(resolver.cachedKids(), ['k1']);
    assert.equal((await resolver({ kid: 'k1', alg: 'ES256' })).type, 'public');
  });

  test('an onInvalidKey that throws does not replace the JwksError', async () => {
    mockFetch(async () => okResponse(fakeJwksResponse()));
    const resolver = createRemoteJWKS('https://example.com/jwks', {
      cooldownMs: 60_000,
      onInvalidKey: () => {
        throw new TypeError('logger broke');
      },
    });
    await resolver({ kid: 'k1', alg: 'ES256' });
    const err = await resolver({ kid: 'missing', alg: 'ES256' }).catch(e => e);
    assert.ok(err instanceof JwksError, String(err));
    assert.equal(err.code, ErrorCode.KEY_NOT_FOUND);
  });
});

test('a zero or out-of-range timeout or maxResponseSize is INVALID_ARGUMENT at creation', () => {
  for (const options of [{ timeout: 0 }, { timeout: 2 ** 31 }, { maxResponseSize: 0 }]) {
    assert.throws(
      () => createRemoteJWKS('https://example.com/jwks', options),
      err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
      JSON.stringify(options),
    );
  }
});

describe('createRemoteJWKS — custom fetch option', () => {
  afterEach(() => mock.restoreAll());

  test('uses the provided fetch instead of global fetch', async () => {
    const globalSpy = mockFetch(async () => {
      throw new Error('global fetch must not be called when options.fetch is provided');
    });
    const customCalls = [];
    const customFetch = async (url, init) => {
      customCalls.push({ url, init });
      return okResponse(fakeJwksResponse());
    };

    const resolver = createRemoteJWKS('https://example.com/jwks', { fetch: customFetch });
    const key = await resolver({ kid: 'k1', alg: 'ES256' });

    assert.equal(key.type, 'public');
    assert.equal(globalSpy.mock.callCount(), 0);
    assert.equal(customCalls.length, 1);
    assert.equal(customCalls[0].url, 'https://example.com/jwks');
    assert.equal(customCalls[0].init.redirect, 'manual');
  });

  test('rejects non-function fetch option with INVALID_ARGUMENT', () => {
    for (const bad of ['fetch', 123, null, {}, true]) {
      assert.throws(
        () => createRemoteJWKS('https://example.com/jwks', { fetch: bad }),
        err => err instanceof JwksError && err.code === ErrorCode.INVALID_ARGUMENT,
        String(bad),
      );
    }
  });
});
