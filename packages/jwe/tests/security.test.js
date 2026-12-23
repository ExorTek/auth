import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync } from 'node:crypto';

import { encrypt, decrypt, JweError, ErrorCode } from '../src/index.js';

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

const isCode = code => err => err instanceof JweError && err.code === code;

/** Flip the first character of a compact segment to a different base64url char. */
function tamperSegment(token, index) {
  const parts = token.split('.');
  const seg = parts[index];
  const first = seg[0];
  parts[index] = (first === 'A' ? 'B' : 'A') + seg.slice(1);
  return parts.join('.');
}

// ALLOWLIST ENFORCEMENT

test('decrypt requires an alg allowlist', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(() => decrypt(token, key, { enc: ['A256GCM'] }), isCode(ErrorCode.MISSING_ALG_ALLOWLIST));
  await assert.rejects(
    () => decrypt(token, key, { alg: [], enc: ['A256GCM'] }),
    isCode(ErrorCode.MISSING_ALG_ALLOWLIST),
  );
});

test('decrypt requires an enc allowlist', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(() => decrypt(token, key, { alg: ['dir'] }), isCode(ErrorCode.MISSING_ENC_ALLOWLIST));
});

test('alg outside the allowlist is rejected', async () => {
  const kek = randomBytes(32);
  const token = await encrypt({ a: 1 }, kek, { alg: 'A256KW', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(token, kek, { alg: ['dir'], enc: ['A256GCM'] }),
    isCode(ErrorCode.ALGORITHM_MISMATCH),
  );
});

test('enc outside the allowlist is rejected', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(token, key, { alg: ['dir'], enc: ['A128GCM'] }),
    isCode(ErrorCode.ENCRYPTION_MISMATCH),
  );
});

// RSA1_5 NEVER SUPPORTED

test('RSA1_5 is not a usable algorithm', async () => {
  await assert.rejects(
    () => encrypt({ a: 1 }, rsa.publicKey, { alg: 'RSA1_5', enc: 'A256GCM' }),
    isCode(ErrorCode.UNSUPPORTED_ALGORITHM),
  );
});

// INTEGRITY

test('tampered ciphertext fails authentication (GCM)', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(tamperSegment(token, 3), key, { alg: ['dir'], enc: ['A256GCM'] }),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

test('tampered tag fails authentication (GCM)', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(tamperSegment(token, 4), key, { alg: ['dir'], enc: ['A256GCM'] }),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

test('tampered ciphertext fails authentication (CBC-HMAC)', async () => {
  const key = randomBytes(64);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256CBC-HS512' });
  await assert.rejects(
    () => decrypt(tamperSegment(token, 3), key, { alg: ['dir'], enc: ['A256CBC-HS512'] }),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

test('wrong RSA private key fails to unwrap', async () => {
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const token = await encrypt({ a: 1 }, rsa.publicKey, { alg: 'RSA-OAEP-256', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(token, other.privateKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] }),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

// KEY VALIDATION

test('dir key of the wrong length is rejected', async () => {
  await assert.rejects(
    () => encrypt({ a: 1 }, randomBytes(16), { alg: 'dir', enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

test('RSA algorithm with a non-RSA key is rejected (alg confusion)', async () => {
  await assert.rejects(
    () => encrypt({ a: 1 }, ec.publicKey, { alg: 'RSA-OAEP', enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

test('decrypt with a public key where a private key is required', async () => {
  const token = await encrypt({ a: 1 }, rsa.publicKey, { alg: 'RSA-OAEP-256', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(token, rsa.publicKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

// SIZE GUARD

test('oversized token is rejected before any crypto', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'], maxTokenSize: 8 }),
    isCode(ErrorCode.TOKEN_TOO_LARGE),
  );
});

// EXPIRY

test('expired token is rejected, clockTolerance grants leeway', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', expiresIn: '-5s' });
  await assert.rejects(() => decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'] }), isCode(ErrorCode.TOKEN_EXPIRED));
  const { payload } = await decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'], clockTolerance: 60 });
  assert.equal(payload.a, 1);
});

// CRIT

test('unknown critical header is rejected unless declared known', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { crit: ['exp2'], exp2: 1 } });
  await assert.rejects(
    () => decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'] }),
    isCode(ErrorCode.CRIT_UNSUPPORTED),
  );
  const { payload } = await decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'], knownCriticalHeaders: ['exp2'] });
  assert.equal(payload.a, 1);
});

test('a JWE with zip is rejected instead of returning deflated bytes', async () => {
  const { randomBytes } = await import('node:crypto');
  const { encrypt, decrypt } = await import('../src/index.js');
  const { contentEncrypt } = await import('../src/internal/content.js');
  const { lookup } = await import('../src/internal/encryptions.js');
  const key = randomBytes(32);
  // encrypt refuses to emit a zip it would not apply, so build the token by hand
  await assert.rejects(
    encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { zip: 'DEF' } }),
    err => err.code === 'INVALID_HEADER',
  );
  const encHeader = Buffer.from(JSON.stringify({ alg: 'dir', enc: 'A256GCM', zip: 'DEF' })).toString('base64url');
  const { iv, ciphertext, tag } = contentEncrypt(
    lookup('A256GCM'),
    key,
    Buffer.from('{"a":1}'),
    Buffer.from(encHeader),
  );
  const token = [encHeader, '', iv, ciphertext, tag].map(p => (typeof p === 'string' ? p : p.toString('base64url')));
  await assert.rejects(
    decrypt(token.join('.'), key, { alg: ['dir'], enc: ['A256GCM'] }),
    err => err.code === 'INVALID_HEADER',
  );
});

test('a small bare-number expiresIn is refused as ambiguous', async () => {
  const key = randomBytes(32);
  for (const expiresIn of [900, 1, 999, '900']) {
    await assert.rejects(
      () => encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', expiresIn }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      String(expiresIn),
    );
  }
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', expiresIn: '1h' });
  assert.ok(token);
});

test('clockTolerance accepts a duration string and still enforces exp', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  const expired = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', expiresIn: '-1h' });
  await assert.rejects(
    () => decrypt(expired, key, { ...opts, clockTolerance: '30s' }),
    isCode(ErrorCode.TOKEN_EXPIRED),
  );
  await assert.rejects(() => decrypt(expired, key, { ...opts, clockTolerance: '30' }), isCode(ErrorCode.TOKEN_EXPIRED));
  const recent = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', expiresIn: '-5s' });
  const { payload } = await decrypt(recent, key, { ...opts, clockTolerance: '30s' });
  assert.equal(payload.a, 1);
});

test('invalid clockTolerance is rejected instead of disabling expiry', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', expiresIn: '-1h' });
  for (const clockTolerance of [Number.NaN, -1, Infinity, 'soon', {}, null]) {
    await assert.rejects(
      () => decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'], clockTolerance }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      String(clockTolerance),
    );
  }
});

test('a non-numeric exp claim is rejected, not skipped', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  for (const exp of ['1', null, Number.NaN, {}, true]) {
    const token = await encrypt(JSON.stringify({ exp }), key, { alg: 'dir', enc: 'A256GCM' });
    await assert.rejects(() => decrypt(token, key, opts), isCode(ErrorCode.INVALID_PAYLOAD), JSON.stringify(exp));
  }
});

test('compact size limit counts UTF-8 bytes, not characters', async () => {
  const key = randomBytes(32);
  const token = 'é'.repeat(100);
  await assert.rejects(
    () => decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'], maxTokenSize: 150 }),
    isCode(ErrorCode.TOKEN_TOO_LARGE),
  );
});

// time claims: exp is exclusive, nbf is enforced

test('a token is expired at the second of exp (RFC 7519 §4.1.4)', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  const now = Math.floor(Date.now() / 1000);
  const token = await encrypt({ exp: now }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(decrypt(token, key, opts), isCode(ErrorCode.TOKEN_EXPIRED));
  const ahead = await encrypt({ exp: now + 60 }, key, { alg: 'dir', enc: 'A256GCM' });
  assert.equal((await decrypt(ahead, key, opts)).payload.exp, now + 60);
});

test('a payload whose nbf is in the future is TOKEN_NOT_YET_VALID', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  const now = Math.floor(Date.now() / 1000);
  const future = await encrypt({ nbf: now + 3600 }, key, { alg: 'dir', enc: 'A256GCM' });
  await assert.rejects(decrypt(future, key, opts), isCode(ErrorCode.TOKEN_NOT_YET_VALID));
  assert.equal(new JweError(ErrorCode.TOKEN_NOT_YET_VALID, 'x').status, 401);
  // inside the tolerance it passes
  const soon = await encrypt({ nbf: now + 10 }, key, { alg: 'dir', enc: 'A256GCM' });
  assert.equal((await decrypt(soon, key, { ...opts, clockTolerance: 30 })).payload.nbf, now + 10);
  const current = await encrypt({ nbf: now }, key, { alg: 'dir', enc: 'A256GCM' });
  assert.equal((await decrypt(current, key, opts)).payload.nbf, now);
  for (const nbf of ['1', null, {}]) {
    const token = await encrypt(JSON.stringify({ nbf }), key, { alg: 'dir', enc: 'A256GCM' });
    await assert.rejects(decrypt(token, key, opts), isCode(ErrorCode.INVALID_PAYLOAD), JSON.stringify(nbf));
  }
});
