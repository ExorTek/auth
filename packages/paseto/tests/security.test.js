/**
 * Negative-path / abuse tests — the guarantees that make PASETO a safer
 * default than JWT.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  encrypt,
  decrypt,
  sign,
  verify,
  decode,
  generateKey,
  generateKeyPair,
  keys,
  PasetoError,
  ErrorCode,
} from '../src/index.js';

test('expired token is rejected with TOKEN_EXPIRED', () => {
  const key = generateKey();
  const token = encrypt({ exp: new Date(Date.now() - 1000).toISOString() }, key);
  assert.throws(
    () => decrypt(token, key),
    err => err instanceof PasetoError && err.code === ErrorCode.TOKEN_EXPIRED,
  );
});

test('clockTolerance lets a just-expired token through', () => {
  const key = generateKey();
  const token = encrypt({ a: 1, exp: new Date(Date.now() - 2000).toISOString() }, key);
  assert.equal(decrypt(token, key, { clockTolerance: '10s' }).a, 1);
});

test('not-yet-valid token is rejected with NOT_YET_VALID', () => {
  const key = generateKey();
  const token = encrypt({ a: 1 }, key, { notBefore: '1h', expiresIn: '2h' });
  assert.throws(
    () => decrypt(token, key),
    err => err instanceof PasetoError && err.code === ErrorCode.NOT_YET_VALID,
  );
});

test('issuer / subject / audience mismatches raise the jwt error codes', () => {
  const key = generateKey();
  const token = encrypt({ x: 1 }, key, { issuer: 'a', subject: 's', audience: 'aud1', expiresIn: '1h' });
  assert.equal(decrypt(token, key, { issuer: 'a', subject: 's', audience: 'aud1' }).x, 1);
  for (const [bad, code] of [
    [{ issuer: 'b' }, 'INVALID_ISSUER'],
    [{ subject: 't' }, 'INVALID_SUBJECT'],
    [{ audience: 'aud2' }, 'INVALID_AUDIENCE'],
  ]) {
    assert.throws(() => decrypt(token, key, bad), { code, status: 401 });
  }
});

test('a v4.local token cannot be decrypted with the wrong key', () => {
  const token = encrypt({ a: 1 }, generateKey());
  assert.throws(
    () => decrypt(token, generateKey()),
    err => err.code === ErrorCode.DECRYPTION_FAILED,
  );
});

test('a tampered v4.public body fails verification', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const token = sign({ a: 1 }, secretKey);
  const i = 15;
  const tampered = token.slice(0, i) + (token[i] === 'A' ? 'B' : 'A') + token.slice(i + 1);
  assert.throws(
    () => verify(tampered, publicKey),
    err => err instanceof PasetoError && err.code === ErrorCode.SIGNATURE_INVALID,
  );
});

test('purpose confusion: a v4.public token is not a v4.local token', () => {
  const key = generateKey();
  const { secretKey } = generateKeyPair();
  const pub = sign({ a: 1 }, secretKey);
  assert.throws(
    () => decrypt(pub, key),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_TOKEN,
  );
});

test('malformed tokens (too few / too many segments) are rejected', () => {
  const key = generateKey();
  const valid = encrypt({ a: 1 }, key);
  for (const bad of ['v4.local', 'v4.local.', `${valid}.a.b`, 'not-a-token']) {
    assert.throws(
      () => decrypt(bad, key),
      err => err instanceof PasetoError && err.code === ErrorCode.INVALID_TOKEN,
    );
  }
});

test('an over-large token is rejected before any crypto (TOKEN_TOO_LARGE)', () => {
  const key = generateKey();
  const huge = `v4.local.${'A'.repeat(9000)}`;
  assert.throws(
    () => decrypt(huge, key),
    err => err instanceof PasetoError && err.code === ErrorCode.TOKEN_TOO_LARGE,
  );
  // A tighter maxTokenSize is honoured…
  const token = encrypt({ a: 1 }, key, { expiresIn: '1h' });
  assert.throws(
    () => decrypt(token, key, { maxTokenSize: 8 }),
    err => err.code === ErrorCode.TOKEN_TOO_LARGE,
  );
  // …and the default lets a normal token through.
  assert.equal(decrypt(token, key).a, 1);
});

test('a v4.local token is rejected by verify()', () => {
  const { publicKey } = generateKeyPair();
  const local = encrypt({ a: 1 }, generateKey());
  assert.throws(
    () => verify(local, publicKey),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_TOKEN,
  );
});

// KEY PURPOSE (algorithm lucidity)

test('a public key can never be used as a v4.local key', () => {
  const { publicKey } = generateKeyPair();
  assert.throws(() => encrypt({ sub: 'forged' }, publicKey), { code: 'INVALID_KEY_PURPOSE' });
  // The raw bytes alone are refused too — they must be wrapped explicitly.
  assert.throws(() => encrypt({ sub: 'forged' }, publicKey.export()), { code: 'INVALID_KEY_PURPOSE' });
});

test('each operation only takes its own key purpose', () => {
  const local = generateKey();
  const { secretKey, publicKey } = generateKeyPair();
  assert.throws(() => sign({}, local), { code: 'INVALID_KEY_PURPOSE' });
  assert.throws(() => sign({}, publicKey), { code: 'INVALID_KEY_PURPOSE' });
  assert.throws(() => verify(sign({}, secretKey), secretKey), { code: 'INVALID_KEY_PURPOSE' });
  assert.throws(() => decrypt(encrypt({}, local), secretKey), { code: 'INVALID_KEY_PURPOSE' });
  assert.throws(() => encrypt({}, { version: 'v4', purpose: 'local' }), { code: 'INVALID_KEY_PURPOSE' });
});

test('keys.local / keys.public wrap existing raw material', () => {
  const raw = generateKey().export();
  const token = encrypt({ ok: 1 }, keys.local(raw), { expiresIn: '1h' });
  assert.equal(decrypt(token, keys.local(raw)).ok, 1);
  const { secretKey, publicKey } = generateKeyPair();
  assert.equal(verify(sign({ ok: 2 }, secretKey, { expiresIn: '1h' }), keys.public(publicKey.export())).ok, 2);
});

test('a trailing "." (empty footer) is not a second spelling of the token', () => {
  const key = generateKey();
  const { secretKey, publicKey } = generateKeyPair();
  assert.throws(() => decrypt(`${encrypt({ a: 1 }, key)}.`, key), { code: 'INVALID_TOKEN' });
  assert.throws(() => verify(`${sign({ a: 1 }, secretKey)}.`, publicKey), { code: 'INVALID_TOKEN' });
});

test('decode rejects the empty footer segment that decrypt and verify reject', () => {
  const key = generateKey();
  const { secretKey } = generateKeyPair();
  assert.throws(() => decode(`${encrypt({ a: 1 }, key)}.`), { code: 'INVALID_TOKEN' });
  assert.throws(() => decode(`${sign({ a: 1 }, secretKey)}.`), { code: 'INVALID_TOKEN' });
});

test('claim requirements reject a payload that is not a claims object', () => {
  const { secretKey, publicKey } = generateKeyPair();
  const token = sign('user@x', secretKey);
  assert.throws(() => verify(token, publicKey, { issuer: 'https://as', audience: 'api' }), {
    code: 'CLAIM_MISMATCH',
  });
  assert.equal(verify(token, publicKey), 'user@x');
});

test('small bare-number durations are refused as ambiguous', () => {
  const key = generateKey();
  for (const opt of ['expiresIn', 'notBefore']) {
    assert.throws(
      () => encrypt({ a: 1 }, key, { [opt]: 900 }),
      err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
      opt,
    );
  }
  const token = encrypt({ a: 1 }, key, { expiresIn: '1h' });
  assert.throws(
    () => decrypt(token, key, { clockTolerance: 30 }),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  assert.ok(decrypt(token, key, { clockTolerance: '30s' }));
});

// JOSE-17: claim options are authoritative, time claims are strict ISO 8601

test('options override claims already present on the payload', () => {
  const key = generateKey();
  const token = encrypt({ iss: 'evil', aud: 'evil', sub: 'evil' }, key, {
    issuer: 'api',
    audience: 'web',
    subject: 'u1',
    expiresIn: '1h',
  });
  const data = decrypt(token, key);
  assert.equal(data.iss, 'api');
  assert.equal(data.aud, 'web');
  assert.equal(data.sub, 'u1');
  assert.ok(Date.parse(data.exp) < Date.now() + 2 * 3600 * 1000);
});

test('payload claims without a matching option are kept', () => {
  const key = generateKey();
  const data = decrypt(encrypt({ iss: 'mine' }, key, { expiresIn: '1h' }), key);
  assert.equal(data.iss, 'mine');
});

for (const bad of ['Jan 1 2099', '2099', '2099-01-01', '2099-01-01T00:00:00', '12/31/2099']) {
  test(`non-RFC 3339 exp ${JSON.stringify(bad)} is rejected`, () => {
    const key = generateKey();
    const token = encrypt({ exp: bad }, key, { iat: false });
    assert.throws(
      () => decrypt(token, key),
      err => err instanceof PasetoError && err.code === ErrorCode.INVALID_TOKEN,
    );
  });
}

test('RFC 3339 offsets are accepted', () => {
  const key = generateKey();
  const token = encrypt({ exp: '2099-01-01T00:00:00+01:00' }, key, { iat: false });
  assert.equal(decrypt(token, key).exp, '2099-01-01T00:00:00+01:00');
});

test('requireExp rejects a token without exp', () => {
  const key = generateKey();
  const token = encrypt({ a: 1 }, key);
  assert.equal(decrypt(token, key, { requireExp: false }).a, 1);
  assert.throws(
    () => decrypt(token, key, { requireExp: true }),
    err => err instanceof PasetoError && err.code === ErrorCode.CLAIM_MISMATCH,
  );
  assert.equal(decrypt(encrypt({ a: 1 }, key, { expiresIn: '1h' }), key, { requireExp: true }).a, 1);
});

test('maxAge rejects old and future-dated iat, and a missing iat', () => {
  const key = generateKey();
  const old = encrypt({ iat: new Date(Date.now() - 3600_000).toISOString() }, key, { iat: false });
  const future = encrypt({ iat: new Date(Date.now() + 3600_000).toISOString() }, key, { iat: false });
  const none = encrypt({ a: 1 }, key, { iat: false });
  const fresh = encrypt({ a: 1 }, key, { expiresIn: '1h' });
  for (const t of [old, future, none]) {
    assert.throws(
      () => decrypt(t, key, { maxAge: '10m', requireExp: false }),
      err => err instanceof PasetoError && err.code === ErrorCode.CLAIM_MISMATCH,
    );
  }
  assert.equal(decrypt(fresh, key, { maxAge: '10m' }).a, 1);
});

test('signature and nbf failures use the jwt code names, old enum members alias them', () => {
  assert.equal(ErrorCode.INVALID_SIGNATURE, 'INVALID_SIGNATURE');
  assert.equal(ErrorCode.SIGNATURE_INVALID, 'INVALID_SIGNATURE');
  assert.equal(ErrorCode.TOKEN_NOT_YET_VALID, 'TOKEN_NOT_YET_VALID');
  assert.equal(ErrorCode.NOT_YET_VALID, 'TOKEN_NOT_YET_VALID');
  const key = generateKey();
  const early = encrypt({ a: 1 }, key, { notBefore: '1h', expiresIn: '2h' });
  assert.throws(() => decrypt(early, key), { code: 'TOKEN_NOT_YET_VALID', status: 401 });
  const { secretKey } = generateKeyPair();
  const token = sign({ a: 1 }, secretKey);
  assert.throws(() => verify(token, generateKeyPair().publicKey), { code: 'INVALID_SIGNATURE', status: 401 });
});

test('requireExp and maxAge refuse a payload that is not a claims object', () => {
  const key = generateKey();
  const { secretKey, publicKey } = generateKeyPair();
  for (const payload of ['user@x', '[1,2]']) {
    const local = encrypt(payload, key);
    const pub = sign(payload, secretKey);
    for (const opts of [{ requireExp: true }, { maxAge: '1h' }]) {
      for (const run of [() => decrypt(local, key, opts), () => verify(pub, publicKey, opts)]) {
        assert.throws(run, err => {
          assert.ok(err instanceof PasetoError);
          assert.equal(err.code, ErrorCode.CLAIM_MISMATCH);
          assert.match(err.message, /claims were required but the payload is not a claims object/);
          return true;
        });
      }
    }
  }
});

test('maxTokenSize must be a non-negative safe integer', () => {
  const key = generateKey();
  const { secretKey, publicKey } = generateKeyPair();
  const local = encrypt({ a: 1 }, key, { expiresIn: '1h' });
  const pub = sign({ a: 1 }, secretKey, { expiresIn: '1h' });
  for (const maxTokenSize of ['8kb', '8192', NaN, -1, 1.5, Infinity, null]) {
    for (const run of [
      () => decrypt(local, key, { maxTokenSize }),
      () => verify(pub, publicKey, { maxTokenSize }),
      () => decode(local, { maxTokenSize }),
    ]) {
      assert.throws(
        run,
        err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
        String(maxTokenSize),
      );
    }
  }
  assert.equal(decrypt(local, key, { maxTokenSize: 4096 }).a, 1);
});

test('a non-positive expiresIn is refused', () => {
  const key = generateKey();
  const { secretKey } = generateKeyPair();
  for (const expiresIn of ['-1h', '0s', '-1s', 0]) {
    assert.throws(
      () => encrypt({ a: 1 }, key, { expiresIn }),
      err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
      String(expiresIn),
    );
    assert.throws(
      () => sign({ a: 1 }, secretKey, { expiresIn }),
      err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
      String(expiresIn),
    );
  }
});

test('payload.exp together with expiresIn is refused', () => {
  const key = generateKey();
  assert.throws(
    () => encrypt({ exp: '2099-01-01T00:00:00Z' }, key, { expiresIn: '1h' }),
    err => err instanceof PasetoError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  assert.equal(decrypt(encrypt({ exp: '2099-01-01T00:00:00Z' }, key), key).exp, '2099-01-01T00:00:00Z');
});
