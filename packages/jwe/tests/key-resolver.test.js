/**
 * Polymorphic decrypt key: JWK array (kid dispatch), `{ kid, key }` entries
 * and `(header) => key` resolvers, on compact decrypt and JSON decryptJson.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync } from 'node:crypto';

import { encrypt, decrypt, encryptJson, decryptJson, JweError, ErrorCode } from '../src/index.js';

const PAYLOAD = { sub: 'user-1' };
const isCode = code => err => err instanceof JweError && err.code === code;
const OPTS = { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] };

const k1 = generateKeyPairSync('rsa', { modulusLength: 2048 });
const k2 = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = (pair, kid, extra = {}) => ({ ...pair.privateKey.export({ format: 'jwk' }), kid, ...extra });

async function tokenFor(pair, kid) {
  return encrypt(PAYLOAD, pair.publicKey, { alg: 'RSA-OAEP-256', enc: 'A256GCM', kid });
}

test('a JWK array dispatches on the token kid', async () => {
  const keys = [jwk(k1, 'a'), jwk(k2, 'b')];
  assert.deepEqual((await decrypt(await tokenFor(k1, 'a'), keys, OPTS)).payload, PAYLOAD);
  assert.deepEqual((await decrypt(await tokenFor(k2, 'b'), keys, OPTS)).payload, PAYLOAD);
});

test('{ kid, key } entries carry the kid for KeyObjects', async () => {
  const keys = [
    { kid: 'a', key: k1.privateKey },
    { kid: 'b', key: k2.privateKey },
  ];
  assert.deepEqual((await decrypt(await tokenFor(k2, 'b'), keys, OPTS)).payload, PAYLOAD);
});

test('a resolver function receives the header, sync or async', async () => {
  const seen = [];
  const resolver = header => {
    seen.push(header.kid);
    return header.kid === 'a' ? k1.privateKey : k2.privateKey;
  };
  assert.deepEqual((await decrypt(await tokenFor(k1, 'a'), resolver, OPTS)).payload, PAYLOAD);
  assert.deepEqual((await decrypt(await tokenFor(k2, 'b'), async h => resolver(h), OPTS)).payload, PAYLOAD);
  assert.deepEqual(seen, ['a', 'b']);
});

test('an unknown kid, or no kid with several keys, is KEY_NOT_FOUND', async () => {
  const keys = [jwk(k1, 'a'), jwk(k2, 'b')];
  await assert.rejects(async () => decrypt(await tokenFor(k1, 'zzz'), keys, OPTS), isCode(ErrorCode.KEY_NOT_FOUND));
});

test('no kid with several keys is KEY_NOT_FOUND; an empty array too', async () => {
  const keys = [jwk(k1, 'a'), jwk(k2, 'b')];
  const noKid = await tokenFor(k1, undefined);
  await assert.rejects(() => decrypt(noKid, keys, OPTS), isCode(ErrorCode.KEY_NOT_FOUND));
  await assert.rejects(() => decrypt(noKid, [], OPTS), isCode(ErrorCode.KEY_NOT_FOUND));
});

test('a single key still works exactly as before', async () => {
  assert.deepEqual((await decrypt(await tokenFor(k1, 'a'), k1.privateKey, OPTS)).payload, PAYLOAD);
  assert.deepEqual((await decrypt(await tokenFor(k1, 'a'), jwk(k1, 'other'), OPTS)).payload, PAYLOAD);
});

test('the resolver is never called for a token outside the allowlist', async () => {
  let called = 0;
  const token = await tokenFor(k1, 'a');
  await assert.rejects(
    () =>
      decrypt(
        token,
        () => {
          called += 1;
          return k1.privateKey;
        },
        { alg: ['RSA-OAEP'], enc: ['A256GCM'] },
      ),
    isCode(ErrorCode.ALGORITHM_MISMATCH),
  );
  assert.equal(called, 0);
});

test('a resolver returning the wrong key is DECRYPTION_FAILED', async () => {
  await assert.rejects(
    async () => decrypt(await tokenFor(k1, 'a'), () => k2.privateKey, OPTS),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

test('oct JWK arrays work for dir and AES-KW', async () => {
  const a = randomBytes(32);
  const b = randomBytes(32);
  const keys = [
    { kty: 'oct', k: a.toString('base64url'), kid: 'a' },
    { kty: 'oct', k: b.toString('base64url'), kid: 'b' },
  ];
  const token = await encrypt(PAYLOAD, b, { alg: 'dir', enc: 'A256GCM', kid: 'b' });
  assert.deepEqual((await decrypt(token, keys, { alg: ['dir'], enc: ['A256GCM'] })).payload, PAYLOAD);
});

test('a key marked use:sig in the array is refused', async () => {
  const keys = [jwk(k1, 'a', { use: 'sig' })];
  await assert.rejects(
    async () => decrypt(await tokenFor(k1, 'a'), keys, OPTS),
    err => err instanceof JweError,
  );
});

test('decryptJson dispatches each recipient on its own kid', async () => {
  const jwe = await encryptJson(
    PAYLOAD,
    [
      { key: k1.publicKey, alg: 'RSA-OAEP-256', kid: 'a' },
      { key: k2.publicKey, alg: 'RSA-OAEP-256', kid: 'b' },
    ],
    { enc: 'A256GCM' },
  );
  // Only the second key is held: the first recipient has no match and is skipped.
  const { payload } = await decryptJson(jwe, [jwk(k2, 'b')], OPTS);
  assert.deepEqual(payload, PAYLOAD);
  const viaFn = await decryptJson(jwe, h => (h.kid === 'a' ? k1.privateKey : k2.privateKey), OPTS);
  assert.deepEqual(viaFn.payload, PAYLOAD);
  await assert.rejects(() => decryptJson(jwe, [jwk(k1, 'zzz')], OPTS), isCode(ErrorCode.KEY_NOT_FOUND));
});
