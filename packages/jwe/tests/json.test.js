import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync } from 'node:crypto';

import { encryptJson, decryptJson, JweError, ErrorCode } from '../src/index.js';

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const PAYLOAD = { sub: 'user-1', ok: true };

const isCode = code => err => err instanceof JweError && err.code === code;

test('General JSON single recipient round-trips', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256', kid: 'r1' }], { enc: 'A256GCM' });
  assert.equal(jwe.recipients.length, 1);
  assert.equal(jwe.recipients[0].header.kid, 'r1');
  const { payload } = await decryptJson(jwe, rsa.privateKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] });
  assert.deepEqual(payload, PAYLOAD);
});

test('General JSON multi-recipient: either private key decrypts', async () => {
  const jwe = await encryptJson(
    PAYLOAD,
    [
      { key: rsa.publicKey, alg: 'RSA-OAEP-256' },
      { key: ec.publicKey, alg: 'ECDH-ES+A256KW' },
    ],
    { enc: 'A256GCM' },
  );
  assert.equal(jwe.recipients.length, 2);
  const opts = { alg: ['RSA-OAEP-256', 'ECDH-ES+A256KW'], enc: ['A256GCM'] };

  const viaRsa = await decryptJson(jwe, rsa.privateKey, opts);
  const viaEc = await decryptJson(jwe, ec.privateKey, opts);
  assert.deepEqual(viaRsa.payload, PAYLOAD);
  assert.deepEqual(viaEc.payload, PAYLOAD);
});

test('Flattened JSON input decrypts', async () => {
  const general = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256' }], { enc: 'A256GCM' });
  const flattened = {
    protected: general.protected,
    header: general.recipients[0].header,
    encrypted_key: general.recipients[0].encrypted_key,
    iv: general.iv,
    ciphertext: general.ciphertext,
    tag: general.tag,
  };
  const { payload } = await decryptJson(flattened, rsa.privateKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] });
  assert.deepEqual(payload, PAYLOAD);
});

test('additional authenticated data is bound into the tag', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256' }], {
    enc: 'A256GCM',
    aad: 'context-42',
  });
  assert.equal(Buffer.from(jwe.aad, 'base64url').toString('utf8'), 'context-42');
  const { payload } = await decryptJson(jwe, rsa.privateKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] });
  assert.deepEqual(payload, PAYLOAD);

  jwe.aad = Buffer.from('tampered').toString('base64url');
  await assert.rejects(
    () => decryptJson(jwe, rsa.privateKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] }),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

test('dir works as the sole recipient but not alongside others', async () => {
  const key = randomBytes(32);
  const jwe = await encryptJson(PAYLOAD, [{ key, alg: 'dir' }], { enc: 'A256GCM' });
  const { payload } = await decryptJson(jwe, key, { alg: ['dir'], enc: ['A256GCM'] });
  assert.deepEqual(payload, PAYLOAD);

  await assert.rejects(
    () =>
      encryptJson(
        PAYLOAD,
        [
          { key, alg: 'dir' },
          { key: rsa.publicKey, alg: 'RSA-OAEP-256' },
        ],
        { enc: 'A256GCM' },
      ),
    isCode(ErrorCode.INVALID_ARGUMENT),
  );
});

test('decryptJson enforces the allowlist', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256' }], { enc: 'A256GCM' });
  await assert.rejects(
    () => decryptJson(jwe, rsa.privateKey, { enc: ['A256GCM'] }),
    isCode(ErrorCode.MISSING_ALG_ALLOWLIST),
  );
  await assert.rejects(
    () => decryptJson(jwe, rsa.privateKey, { alg: ['dir'], enc: ['A256GCM'] }),
    isCode(ErrorCode.ALGORITHM_MISMATCH),
  );
});

test('decryptJson: recipient count and size are bounded before any unwrap', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256' }], { enc: 'A256GCM' });
  const opts = { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] };
  const flood = { ...jwe, recipients: Array.from({ length: 9 }, () => jwe.recipients[0]) };
  await assert.rejects(decryptJson(flood, rsa.privateKey, opts), isCode(ErrorCode.INVALID_TOKEN));
  await assert.rejects(
    decryptJson({ ...jwe, ciphertext: 'A'.repeat(70_000) }, rsa.privateKey, opts),
    isCode(ErrorCode.TOKEN_TOO_LARGE),
  );
});

test('decryptJson: an unprotected header may not shadow a protected value', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256', kid: 'r1' }], {
    enc: 'A256GCM',
    header: { typ: 'secure+jwe' },
  });
  const opts = { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] };
  const shadowed = {
    ...jwe,
    recipients: [{ ...jwe.recipients[0], header: { ...jwe.recipients[0].header, typ: 'evil' } }],
  };
  await assert.rejects(decryptJson(shadowed, rsa.privateKey, opts), isCode(ErrorCode.INVALID_HEADER));
  await assert.rejects(
    decryptJson({ ...jwe, unprotected: { crit: ['x'], x: 1 } }, rsa.privateKey, opts),
    isCode(ErrorCode.INVALID_HEADER),
  );

  const ok = await decryptJson(jwe, rsa.privateKey, opts);
  assert.equal(ok.protectedHeader.typ, 'secure+jwe');
  assert.equal(ok.protectedHeader.kid, undefined, 'unprotected members are not reported as protected');
  assert.equal(ok.unprotectedHeader.kid, 'r1');
  assert.equal(ok.header.kid, 'r1');
});

test('encryptJson refuses a header set both shared and per recipient', async () => {
  await assert.rejects(
    encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256', kid: 'r1' }], {
      enc: 'A256GCM',
      header: { kid: 'shared' },
    }),
    isCode(ErrorCode.INVALID_ARGUMENT),
  );
});

test('decryptJson rethrows a non-JweError resolver failure instead of KEY_NOT_FOUND', async () => {
  const jwe = await encryptJson(
    PAYLOAD,
    [
      { key: rsa.publicKey, alg: 'RSA-OAEP-256' },
      { key: ec.publicKey, alg: 'ECDH-ES+A256KW' },
    ],
    { enc: 'A256GCM' },
  );
  const outage = new Error('key store down');
  await assert.rejects(
    decryptJson(
      jwe,
      async () => {
        throw outage;
      },
      { alg: ['RSA-OAEP-256', 'ECDH-ES+A256KW'], enc: ['A256GCM'] },
    ),
    err => err === outage,
  );
});

test('decryptJson still tries the next recipient when the resolver reports a missing key', async () => {
  const jwe = await encryptJson(
    PAYLOAD,
    [
      { key: rsa.publicKey, alg: 'RSA-OAEP-256' },
      { key: ec.publicKey, alg: 'ECDH-ES+A256KW' },
    ],
    { enc: 'A256GCM' },
  );
  const { payload } = await decryptJson(jwe, async header => (header.alg === 'RSA-OAEP-256' ? null : ec.privateKey), {
    alg: ['RSA-OAEP-256', 'ECDH-ES+A256KW'],
    enc: ['A256GCM'],
  });
  assert.deepEqual(payload, PAYLOAD);
});

test('encryptJson: a wrong-typed aad is INVALID_ARGUMENT', async () => {
  const key = randomBytes(32);
  await assert.rejects(
    encryptJson(PAYLOAD, [{ key, alg: 'A256KW' }], { enc: 'A256GCM', aad: 5 }),
    err => err instanceof JweError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('decryptJson: an unexpected non-JweError inside the recipient loop is rethrown, not masked', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256' }], { enc: 'A256GCM' });
  const boom = new RangeError('boom');
  const recipient = jwe.recipients[0];
  const encryptedKey = recipient.encrypted_key;
  // the size guard serialises the object once; fail on the later read inside the loop
  let reads = 0;
  Object.defineProperty(recipient, 'encrypted_key', {
    get() {
      reads += 1;
      if (reads > 1) {
        throw boom;
      }
      return encryptedKey;
    },
  });
  await assert.rejects(
    () => decryptJson(jwe, rsa.privateKey, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] }),
    err => err === boom,
  );
});

test('decryptJson: maxRecipients is tunable in both directions', async () => {
  const jwe = await encryptJson(PAYLOAD, [{ key: rsa.publicKey, alg: 'RSA-OAEP-256' }], { enc: 'A256GCM' });
  const opts = { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] };
  const three = { ...jwe, recipients: Array.from({ length: 3 }, () => jwe.recipients[0]) };
  await assert.rejects(
    decryptJson(three, rsa.privateKey, { ...opts, maxRecipients: 2 }),
    isCode(ErrorCode.INVALID_TOKEN),
  );
  const nine = { ...jwe, recipients: Array.from({ length: 9 }, () => jwe.recipients[0]) };
  const { payload } = await decryptJson(nine, rsa.privateKey, { ...opts, maxRecipients: 9 });
  assert.deepEqual(payload, PAYLOAD);
});

test('decryptJson: an aad member with characters outside base64url is INVALID_TOKEN', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['A256KW'], enc: ['A256GCM'] };
  const jwe = await encryptJson(PAYLOAD, [{ key, alg: 'A256KW' }], { enc: 'A256GCM', aad: 'tenant-42' });
  // U+0100 + c has the same low byte as c: an ASCII conversion would fold it back.
  const last = jwe.aad.charCodeAt(jwe.aad.length - 1);
  const folded = jwe.aad.slice(0, -1) + String.fromCharCode(0x100 + last);
  await assert.rejects(decryptJson({ ...jwe, aad: folded }, key, opts), isCode(ErrorCode.INVALID_TOKEN));
  for (const aad of [5, null, 'a b', '!!!', {}]) {
    await assert.rejects(decryptJson({ ...jwe, aad }, key, opts), isCode(ErrorCode.INVALID_TOKEN), String(aad));
  }
});

test('decryptJson returns the authenticated aad bytes', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['A256KW'], enc: ['A256GCM'] };
  const jwe = await encryptJson(PAYLOAD, [{ key, alg: 'A256KW' }], { enc: 'A256GCM', aad: 'tenant-42' });
  const result = await decryptJson(jwe, key, opts);
  assert.deepEqual(result.aad, Buffer.from('tenant-42'));
  const plain = await encryptJson(PAYLOAD, [{ key, alg: 'A256KW' }], { enc: 'A256GCM' });
  assert.equal((await decryptJson(plain, key, opts)).aad, undefined);
});

test('decryptJson moves on when a resolver reports an unknown key with KEY_NOT_FOUND', async () => {
  const jwe = await encryptJson(
    PAYLOAD,
    [
      { key: rsa.publicKey, alg: 'RSA-OAEP-256', kid: 'elsewhere' },
      { key: ec.publicKey, alg: 'ECDH-ES+A256KW', kid: 'mine' },
    ],
    { enc: 'A256GCM' },
  );
  const opts = { alg: ['RSA-OAEP-256', 'ECDH-ES+A256KW'], enc: ['A256GCM'] };
  // What a JWKS resolver throws for a kid outside its set: another package's error class.
  class OtherError extends Error {}
  const byCode = async header => {
    if (header.kid !== 'mine') {
      throw Object.assign(new OtherError(`no key with kid="${header.kid}"`), { code: 'KEY_NOT_FOUND' });
    }
    return ec.privateKey;
  };
  const byFlag = async header => {
    if (header.kid !== 'mine') {
      throw Object.assign(new Error('unknown kid'), { keyNotFound: true });
    }
    return ec.privateKey;
  };
  assert.deepEqual((await decryptJson(jwe, byCode, opts)).payload, PAYLOAD);
  assert.deepEqual((await decryptJson(jwe, byFlag, opts)).payload, PAYLOAD);
  // Nobody knows the key: the last "not found" surfaces as KEY_NOT_FOUND.
  await assert.rejects(
    decryptJson(
      jwe,
      async () => {
        throw Object.assign(new OtherError('gone'), { code: 'KEY_NOT_FOUND' });
      },
      opts,
    ),
    isCode(ErrorCode.KEY_NOT_FOUND),
  );
});

test('decryptJson: at most 4 recipients by default', async () => {
  const key = randomBytes(32);
  const one = await encryptJson(PAYLOAD, [{ key, alg: 'A256KW' }], { enc: 'A256GCM' });
  const opts = { alg: ['A256KW'], enc: ['A256GCM'] };
  const four = { ...one, recipients: Array.from({ length: 4 }, () => one.recipients[0]) };
  assert.deepEqual((await decryptJson(four, key, opts)).payload, PAYLOAD);
  const five = { ...one, recipients: Array.from({ length: 5 }, () => one.recipients[0]) };
  await assert.rejects(decryptJson(five, key, opts), isCode(ErrorCode.INVALID_TOKEN));
});

test('decryptJson: the size guard counts every member, headers included', async () => {
  const key = randomBytes(32);
  const jwe = await encryptJson(PAYLOAD, [{ key, alg: 'A256KW' }], { enc: 'A256GCM' });
  const opts = { alg: ['A256KW'], enc: ['A256GCM'] };
  for (const big of [
    { ...jwe, ciphertext: 'A'.repeat(70_000) },
    { ...jwe, aad: 'A'.repeat(70_000) },
    { ...jwe, unprotected: { x: 'A'.repeat(70_000) } },
    { ...jwe, recipients: [{ ...jwe.recipients[0], header: { ...jwe.recipients[0].header, x: 'A'.repeat(70_000) } }] },
  ]) {
    await assert.rejects(decryptJson(big, key, opts), isCode(ErrorCode.TOKEN_TOO_LARGE));
  }
  // the members are measured, not the whole object re-serialised
  const big = { ...jwe, ciphertext: 'A'.repeat(70_000) };
  const realStringify = JSON.stringify;
  let wholeObject = 0;
  JSON.stringify = (...args) => {
    if (args[0] === big) {
      wholeObject += 1;
    }
    return realStringify(...args);
  };
  try {
    await decryptJson(big, key, opts).catch(() => {});
  } finally {
    JSON.stringify = realStringify;
  }
  assert.equal(wholeObject, 0);
});

test('decryptJson skips a recipient whose kid differs from the kid of a single JWK', async () => {
  const mine = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...mine.privateKey.export({ format: 'jwk' }), kid: 'mine' };
  const jwe = await encryptJson(
    PAYLOAD,
    [
      { key: rsa.publicKey, alg: 'RSA-OAEP-256', kid: 'other' },
      { key: mine.publicKey, alg: 'RSA-OAEP-256', kid: 'mine' },
    ],
    { enc: 'A256GCM' },
  );
  const skipped = jwe.recipients[0];
  const encryptedKey = skipped.encrypted_key;
  let reads = 0;
  Object.defineProperty(skipped, 'encrypted_key', {
    enumerable: true,
    get() {
      reads += 1;
      return encryptedKey;
    },
  });
  const result = await decryptJson(jwe, jwk, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] });
  assert.deepEqual(result.payload, PAYLOAD);
  assert.equal(result.kid, 'mine');
  assert.ok(reads <= 1, `the other recipient was unwrapped (${reads} reads)`);
  // no recipient carries the JWK's kid: KEY_NOT_FOUND without any unwrap
  const onlyOther = { ...jwe, recipients: [jwe.recipients[0]] };
  await assert.rejects(
    decryptJson(onlyOther, jwk, { alg: ['RSA-OAEP-256'], enc: ['A256GCM'] }),
    isCode(ErrorCode.KEY_NOT_FOUND),
  );
});
