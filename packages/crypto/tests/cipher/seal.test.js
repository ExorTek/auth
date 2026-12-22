import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { seal, unseal } from '../../src/index.js';
import { CryptoError, ErrorCode } from '../../src/errors.js';

const SECRET = 'shhh-do-not-share-i-am-32-bytes+';

describe('seal / unseal', () => {
  it('round-trips a JSON object', () => {
    const token = seal({ userId: 42, purpose: 'pw-reset' }, SECRET, { ttl: '1h' });
    const { payload, expiresAt } = unseal(token, SECRET);
    assert.deepEqual(payload, { userId: 42, purpose: 'pw-reset' });
    assert.ok(expiresAt > Date.now());
  });

  it('round-trips a string payload', () => {
    const token = seal('hello', SECRET, { ttlSeconds: 60 });
    assert.equal(unseal(token, SECRET).payload, 'hello');
  });

  it('round-trips null / boolean / number', () => {
    for (const value of [null, true, false, 0, 42]) {
      const token = seal(value, SECRET, { ttlSeconds: 60 });
      assert.equal(unseal(token, SECRET).payload, value);
    }
  });

  it('output is base64url', () => {
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60 });
    assert.match(token, /^[A-Za-z0-9_-]+$/);
  });

  it('is non-deterministic (random IV)', () => {
    const t1 = seal({ a: 1 }, SECRET, { ttlSeconds: 60 });
    const t2 = seal({ a: 1 }, SECRET, { ttlSeconds: 60 });
    assert.notEqual(t1, t2);
  });

  it('accepts ttlSeconds and ttlMs', () => {
    const now = 1_000_000_000_000;
    for (const [options, ms] of [
      [{ ttlSeconds: 900 }, 900_000],
      [{ ttlMs: 900 }, 900],
    ]) {
      const token = seal({ a: 1 }, SECRET, { ...options, now });
      assert.equal(unseal(token, SECRET, { now }).expiresAt - now, ms);
    }
  });

  it('accepts long-form duration strings', () => {
    const now = 1_000_000_000_000;
    for (const [ttl, ms] of [
      ['15 minutes', 900_000],
      ['2 hours', 7_200_000],
      ['1y', 31_536_000_000],
    ]) {
      const token = seal({}, SECRET, { ttl, now });
      assert.equal(unseal(token, SECRET, { now }).expiresAt - now, ms);
    }
  });

  it('accepts duration strings ms/s/m/h/d/w', () => {
    const now = 1_000_000_000_000;
    const cases = [
      ['500ms', 500],
      ['30s', 30_000],
      ['15m', 900_000],
      ['1h', 3_600_000],
      ['7d', 7 * 86_400_000],
      ['2w', 2 * 604_800_000],
    ];
    for (const [ttl, ms] of cases) {
      const token = seal({}, SECRET, { ttl, now });
      assert.equal(unseal(token, SECRET, { now }).expiresAt - now, ms);
    }
  });

  it('accepts Buffer secret', () => {
    const secret = Buffer.alloc(32, 0xa5);
    const token = seal({ x: 1 }, secret, { ttlSeconds: 60 });
    assert.deepEqual(unseal(token, secret).payload, { x: 1 });
  });
});

describe('unseal — failure modes', () => {
  it('TOKEN_TAMPERED for wrong secret', () => {
    const token = seal({ a: 1 }, 'r'.repeat(32), { ttlSeconds: 60 });
    assert.throws(
      () => unseal(token, 'w'.repeat(32)),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_TAMPERED,
    );
  });

  it('TOKEN_TAMPERED for a flipped byte', () => {
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60 });
    const bytes = Buffer.from(token, 'base64url');
    bytes[bytes.length - 3] ^= 0xff;
    const tampered = bytes.toString('base64url');
    assert.throws(
      () => unseal(tampered, SECRET),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_TAMPERED,
    );
  });

  it('TOKEN_MALFORMED for a truncated token', () => {
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60 });
    assert.throws(
      () => unseal(token.slice(0, 10), SECRET),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_MALFORMED,
    );
  });

  it('TOKEN_MALFORMED for a wrong version byte', () => {
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60 });
    const bytes = Buffer.from(token, 'base64url');
    bytes[0] = 0xff;
    assert.throws(
      () => unseal(bytes.toString('base64url'), SECRET),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_MALFORMED,
    );
  });

  it('TOKEN_MALFORMED for a non-string token', () => {
    for (const bad of [null, undefined, 42, {}, Buffer.from('x')]) {
      assert.throws(
        () => unseal(bad, SECRET),
        err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_MALFORMED,
      );
    }
  });

  it('TOKEN_EXPIRED after the ttl elapses', () => {
    const t0 = 1_000_000_000_000;
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60, now: t0 });
    assert.throws(
      () => unseal(token, SECRET, { now: t0 + 60_001 }),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_EXPIRED,
    );
  });

  it('clockSkew grace window keeps a slightly-expired token valid', () => {
    const t0 = 1_000_000_000_000;
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60, now: t0 });
    // 5s past expiry, 10s skew allowed → still valid.
    assert.deepEqual(unseal(token, SECRET, { now: t0 + 65_000, clockSkew: 10 }).payload, { a: 1 });
  });

  it('expiry is authenticated — cannot be extended by editing bytes', () => {
    const t0 = 1_000_000_000_000;
    const token = seal({ a: 1 }, SECRET, { ttlSeconds: 60, now: t0 });
    const bytes = Buffer.from(token, 'base64url');
    // Overwrite the expiresAt field (bytes 13..20) with a value 1 hour later.
    bytes.writeBigUInt64BE(BigInt(t0 + 3_600_000), 13);
    assert.throws(
      () => unseal(bytes.toString('base64url'), SECRET, { now: t0 + 120_000 }),
      // Tampering the expiry breaks GCM auth, not just expiry check.
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_TAMPERED,
    );
  });
});

describe('seal — argument validation', () => {
  it('rejects missing options.ttl', () => {
    assert.throws(
      () => seal({}, SECRET),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    assert.throws(
      () => seal({}, SECRET, {}),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  it('rejects malformed duration strings', () => {
    for (const bad of ['', '15x', '-1h', 'abc', '1.5h', '0s', '900', ' 900 ']) {
      assert.throws(
        () => seal({}, SECRET, { ttl: bad }),
        err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
  });

  it('rejects a bare-number ttl and names the explicit options', () => {
    for (const bad of [900, 60_000, 0, -1]) {
      assert.throws(
        () => seal({}, SECRET, { ttl: bad }),
        err => err.code === ErrorCode.INVALID_ARGUMENT && /ttlSeconds/.test(err.message) && /ttlMs/.test(err.message),
      );
    }
  });

  it('rejects non-positive and non-integer ttlSeconds / ttlMs', () => {
    for (const bad of [0, -1, 1.5, NaN, Infinity, '60']) {
      for (const key of ['ttlSeconds', 'ttlMs']) {
        assert.throws(
          () => seal({}, SECRET, { [key]: bad }),
          err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
        );
      }
    }
  });

  it('rejects more than one of ttl / ttlSeconds / ttlMs', () => {
    assert.throws(
      () => seal({}, SECRET, { ttl: '1h', ttlSeconds: 60 }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
    assert.throws(
      () => seal({}, SECRET, { ttlSeconds: 60, ttlMs: 60_000 }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  it('rejects undefined payload (JSON.stringify → undefined)', () => {
    assert.throws(
      () => seal(undefined, SECRET, { ttlSeconds: 60 }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  it('rejects cyclic payload', () => {
    const a = { name: 'a' };
    a.self = a;
    assert.throws(
      () => seal(a, SECRET, { ttlSeconds: 60 }),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('unseal — secret rotation', () => {
  const OLD = 'old-secret-32-bytes-of-material!';
  const NEW = 'new-secret-32-bytes-of-material.';

  it('accepts an array of secrets and picks the one that matches', () => {
    const token = seal({ id: 7 }, OLD, { ttlSeconds: 60 });
    assert.deepEqual(unseal(token, [NEW, OLD]).payload, { id: 7 });
    assert.deepEqual(unseal(token, [OLD, NEW]).payload, { id: 7 });
  });

  it('falls through past secrets that fail auth and returns the payload of the matching one', () => {
    const tokenNew = seal({ v: 'new' }, NEW, { ttlSeconds: 60 });
    const tokenOld = seal({ v: 'old' }, OLD, { ttlSeconds: 60 });
    const secrets = [NEW, OLD];
    assert.equal(unseal(tokenNew, secrets).payload.v, 'new');
    assert.equal(unseal(tokenOld, secrets).payload.v, 'old');
  });

  it('TOKEN_TAMPERED when no secret in the array matches', () => {
    const token = seal({ a: 1 }, 'issuer-secret-not-in-the-list!!!', { ttlSeconds: 60 });
    assert.throws(
      () => unseal(token, [NEW, OLD]),
      err =>
        err instanceof CryptoError &&
        err.code === ErrorCode.TOKEN_TAMPERED &&
        /all 2 provided secrets/.test(err.message),
    );
  });

  it('rejects an empty secret array', () => {
    const token = seal({ a: 1 }, OLD, { ttlSeconds: 60 });
    assert.throws(
      () => unseal(token, []),
      err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });

  it('single-secret array behaves identically to a bare secret', () => {
    const token = seal({ ok: true }, OLD, { ttlSeconds: 60 });
    assert.deepEqual(unseal(token, [OLD]).payload, unseal(token, OLD).payload);
  });

  it('expiry check still fires when a rotated secret matched', () => {
    const now = 1_000_000_000_000;
    const token = seal({ a: 1 }, OLD, { ttlSeconds: 60, now });
    assert.throws(
      () => unseal(token, [NEW, OLD], { now: now + 120_000 }),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_EXPIRED,
    );
  });
});

describe('unseal — one canonical spelling per token', () => {
  it('rejects padded, whitespace-wrapped or junk-bearing variants', () => {
    const secret = 'a'.repeat(32);
    const token = seal({ a: 1 }, secret, { ttlSeconds: 60 });
    for (const variant of [`${token}=`, `${token}\n`, ` ${token}`, `${token.slice(0, 10)}!${token.slice(10)}`]) {
      assert.throws(
        () => unseal(variant, secret),
        err => err.code === ErrorCode.TOKEN_MALFORMED,
        JSON.stringify(variant),
      );
    }
    assert.deepEqual(unseal(token, secret).payload, { a: 1 });
  });
});

describe('seal — secret strength', () => {
  it('rejects an empty or short secret on seal and unseal', () => {
    for (const weak of ['', 'short', Buffer.alloc(0), Buffer.alloc(31)]) {
      assert.throws(
        () => seal({ a: 1 }, weak, { ttlSeconds: 60 }),
        err => err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
    const token = seal({ a: 1 }, 'k'.repeat(32), { ttlSeconds: 60 });
    assert.throws(
      () => unseal(token, ['k'.repeat(32), 'weak']),
      err => err.code === ErrorCode.INVALID_ARGUMENT,
    );
  });
});

describe('unseal — clockSkew', () => {
  it('rejects a non-finite or negative clockSkew instead of disabling expiry', () => {
    const secret = 'k'.repeat(32);
    const token = seal({ a: 1 }, secret, { ttlSeconds: 1, now: 0 });
    for (const clockSkew of [NaN, Infinity, -1]) {
      assert.throws(
        () => unseal(token, secret, { clockSkew }),
        err => err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
    assert.throws(
      () => unseal(token, secret, { clockSkew: 5 }),
      err => err.code === ErrorCode.TOKEN_EXPIRED,
    );
  });
});

describe('unseal — now', () => {
  it('rejects a non-finite or non-numeric now instead of disabling expiry', () => {
    const secret = 'k'.repeat(32);
    const token = seal({ a: 1 }, secret, { ttlSeconds: 1, now: 0 });
    for (const now of [NaN, -Infinity, Infinity, '9999999999999', {}]) {
      assert.throws(
        () => unseal(token, secret, { now }),
        err => err.code === ErrorCode.INVALID_ARGUMENT,
        String(now),
      );
    }
    assert.throws(
      () => unseal(token, secret, { now: 5_000 }),
      err => err.code === ErrorCode.TOKEN_EXPIRED,
    );
  });
});

describe('seal context', () => {
  it('round-trips with the same context', () => {
    const token = seal({ userId: 42 }, SECRET, { ttl: '1h', context: 'pw-reset' });
    assert.deepEqual(unseal(token, SECRET, { context: 'pw-reset' }).payload, { userId: 42 });
  });

  it('a token sealed for one flow does not open in another under the same secret', () => {
    const token = seal({ userId: 42 }, SECRET, { ttl: '1h', context: 'verify-email' });
    for (const options of [{ context: 'pw-reset' }, {}, undefined]) {
      assert.throws(
        () => unseal(token, SECRET, options),
        err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_TAMPERED,
      );
    }
  });

  it('a token sealed without a context does not open under one', () => {
    const token = seal({ userId: 42 }, SECRET, { ttl: '1h' });
    assert.throws(
      () => unseal(token, SECRET, { context: 'pw-reset' }),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_TAMPERED,
    );
    assert.deepEqual(unseal(token, SECRET).payload, { userId: 42 });
  });

  it('works for Buffer secrets and secret rotation lists', () => {
    const buf = Buffer.alloc(32, 7);
    const token = seal('x', buf, { ttl: '1h', context: 'a' });
    assert.equal(unseal(token, [SECRET, buf], { context: 'a' }).payload, 'x');
  });

  it('does not serve a cached key across contexts that concatenate alike', () => {
    const a = seal('x', SECRET, { ttl: '1h', context: 'a:b' });
    assert.throws(() => unseal(a, SECRET, { context: 'a' }));
    assert.equal(unseal(a, SECRET, { context: 'a:b' }).payload, 'x');
  });

  it('rejects an empty, oversized or non-string context', () => {
    for (const context of ['', 'x'.repeat(129), 5, {}]) {
      assert.throws(
        () => seal('x', SECRET, { ttl: '1h', context }),
        err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
      const token = seal('x', SECRET, { ttl: '1h' });
      assert.throws(
        () => unseal(token, SECRET, { context }),
        err => err instanceof CryptoError && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
  });
});

describe('seal — Buffer secrets and the derived-key cache', () => {
  it('follows the current bytes of a Buffer that was mutated in place', () => {
    const secret = Buffer.alloc(32, 1);
    const token = seal({ v: 1 }, secret, { ttlSeconds: 60 });
    assert.deepEqual(unseal(token, secret).payload, { v: 1 });
    secret.fill(2);
    assert.throws(
      () => unseal(token, secret),
      err => err instanceof CryptoError && err.code === ErrorCode.TOKEN_TAMPERED,
    );
    assert.deepEqual(unseal(token, Buffer.alloc(32, 1)).payload, { v: 1 });
  });

  it('keeps a Buffer secret and a string secret with the same text interchangeable', () => {
    const token = seal({ v: 1 }, SECRET, { ttlSeconds: 60 });
    assert.deepEqual(unseal(token, Buffer.from(SECRET)).payload, { v: 1 });
    assert.deepEqual(unseal(token, new Uint8Array(Buffer.from(SECRET))).payload, { v: 1 });
  });
});
