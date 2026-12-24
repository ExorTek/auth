import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, generateKeyPairSync, createHash, createCipheriv, diffieHellman } from 'node:crypto';

import { encrypt, encryptJson, decrypt, decryptJson, JweError, ErrorCode } from '../src/index.js';
import { contentEncrypt } from '../src/internal/content.js';
import { lookup as lookupEnc } from '../src/internal/encryptions.js';

const isCode = code => err => err instanceof JweError && err.code === code;
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 });
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const b64u = buf => Buffer.from(buf).toString('base64url');

// Build a `dir`/A256GCM token around an arbitrary protected header.
function forgeDir(header, key) {
  const encProtected = b64u(JSON.stringify(header));
  const { iv, ciphertext, tag } = contentEncrypt(
    lookupEnc('A256GCM'),
    key,
    Buffer.from('{"a":1}'),
    Buffer.from(encProtected, 'ascii'),
  );
  return [encProtected, '', b64u(iv), b64u(ciphertext), b64u(tag)].join('.');
}

// RSA-OAEP minimum modulus on decrypt

test('RSA-OAEP decrypt refuses a sub-2048-bit private key', async () => {
  const token = await encrypt({ a: 1 }, rsa.publicKey, { alg: 'RSA-OAEP', enc: 'A256GCM' });
  await assert.rejects(
    () => decrypt(token, rsa1024.privateKey, { alg: ['RSA-OAEP'], enc: ['A256GCM'] }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

// JWK use / key_ops / alg

test('JWK with use:"sig" is refused for encryption and decryption', async () => {
  const pub = { ...rsa.publicKey.export({ format: 'jwk' }), use: 'sig' };
  await assert.rejects(
    () => encrypt({ a: 1 }, pub, { alg: 'RSA-OAEP', enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_KEY),
  );
  const token = await encrypt({ a: 1 }, rsa.publicKey, { alg: 'RSA-OAEP', enc: 'A256GCM' });
  const priv = { ...rsa.privateKey.export({ format: 'jwk' }), use: 'sig' };
  await assert.rejects(
    () => decrypt(token, priv, { alg: ['RSA-OAEP'], enc: ['A256GCM'] }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

test('JWK alg that differs from the JWE alg is refused', async () => {
  const pub = { ...rsa.publicKey.export({ format: 'jwk' }), alg: 'RS256' };
  await assert.rejects(
    () => encrypt({ a: 1 }, pub, { alg: 'RSA-OAEP', enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

test('JWK key_ops without the needed operation is refused; matching ones work', async () => {
  const pubJwk = rsa.publicKey.export({ format: 'jwk' });
  await assert.rejects(
    () => encrypt({ a: 1 }, { ...pubJwk, key_ops: ['verify'] }, { alg: 'RSA-OAEP', enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_KEY),
  );
  const token = await encrypt(
    { a: 1 },
    { ...pubJwk, use: 'enc', alg: 'RSA-OAEP', key_ops: ['wrapKey'] },
    {
      alg: 'RSA-OAEP',
      enc: 'A256GCM',
    },
  );
  const privJwk = { ...rsa.privateKey.export({ format: 'jwk' }), key_ops: ['unwrapKey'] };
  const out = await decrypt(token, privJwk, { alg: ['RSA-OAEP'], enc: ['A256GCM'] });
  assert.deepEqual(out.payload, { a: 1 });
});

// bare ECDH-ES encrypted key must be empty

test('bare ECDH-ES refuses a non-empty Encrypted Key segment', async () => {
  const token = await encrypt({ a: 1 }, ec.publicKey, { alg: 'ECDH-ES', enc: 'A256GCM' });
  const parts = token.split('.');
  parts[1] = b64u('junk');
  await assert.rejects(
    () => decrypt(parts.join('.'), ec.privateKey, { alg: ['ECDH-ES'], enc: ['A256GCM'] }),
    isCode(ErrorCode.DECRYPTION_FAILED),
  );
});

// crit

test('crit: options.crit on encrypt / encryptJson writes the protected header like header.crit', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { x: 1 }, crit: ['x'] });
  const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
  assert.deepEqual(header.crit, ['x']);
  await assert.rejects(decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'] }), { code: ErrorCode.CRIT_UNSUPPORTED });
  const ok = await decrypt(token, key, { alg: ['dir'], enc: ['A256GCM'], knownCriticalHeaders: ['x'], raw: true });
  assert.ok(ok);

  const json = await encryptJson({ a: 1 }, [{ key, alg: 'dir' }], { enc: 'A256GCM', header: { x: 1 }, crit: ['x'] });
  assert.deepEqual(JSON.parse(Buffer.from(json.protected, 'base64url').toString()).crit, ['x']);
});

test('crit: options.crit together with header.crit is refused', async () => {
  const key = randomBytes(32);
  await assert.rejects(encrypt('p', key, { alg: 'dir', enc: 'A256GCM', header: { x: 1, crit: ['x'] }, crit: ['x'] }), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
  await assert.rejects(encrypt('p', key, { alg: 'dir', enc: 'A256GCM', crit: ['missing'] }), {
    code: ErrorCode.INVALID_HEADER,
  });
});

test('crit: empty, duplicate and spec-defined names are refused on decrypt', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  for (const crit of [[], ['x', 'x'], ['enc'], ['crit'], 'x', [1]]) {
    const token = forgeDir({ alg: 'dir', enc: 'A256GCM', x: 1, crit }, key);
    await assert.rejects(
      () => decrypt(token, key, { ...opts, knownCriticalHeaders: ['x', 'enc'] }),
      isCode(ErrorCode.INVALID_HEADER),
      JSON.stringify(crit),
    );
  }
});

test('crit: encrypt refuses the same shapes', async () => {
  const key = randomBytes(32);
  for (const crit of [[], ['x', 'x'], ['enc'], ['missing']]) {
    await assert.rejects(
      () => encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { x: 1, crit } }),
      isCode(ErrorCode.INVALID_HEADER),
      JSON.stringify(crit),
    );
  }
});

test('crit: a known extension still round-trips', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { x: 1, crit: ['x'] } });
  await assert.rejects(() => decrypt(token, key, opts), isCode(ErrorCode.CRIT_UNSUPPORTED));
  await assert.rejects(
    () => decrypt(token, key, { ...opts, knownCriticalHeaders: ['y'] }),
    isCode(ErrorCode.CRIT_UNSUPPORTED),
  );
  const out = await decrypt(token, key, { ...opts, knownCriticalHeaders: ['x'] });
  assert.deepEqual(out.payload, { a: 1 });
  const fromGen = await decrypt(token, key, {
    ...opts,
    knownCriticalHeaders: (function* () {
      yield 'x';
    })(),
  });
  assert.deepEqual(fromGen.payload, { a: 1 });

  // RFC 7516 §4.1.13 / RFC 7515 §4.1.11: a listed name absent from the header is still INVALID_HEADER
  const missingMember = forgeDir({ alg: 'dir', enc: 'A256GCM', crit: ['x'] }, key);
  await assert.rejects(
    () => decrypt(missingMember, key, { ...opts, knownCriticalHeaders: ['x'] }),
    isCode(ErrorCode.INVALID_HEADER),
  );
});

test('crit: decryptJson refuses unknown crit by default and accepts knownCriticalHeaders iterables', async () => {
  const jwe = await encryptJson(
    { a: 1 },
    [
      { key: rsa.publicKey, alg: 'RSA-OAEP-256' },
      { key: ec.publicKey, alg: 'ECDH-ES+A256KW' },
    ],
    { enc: 'A256GCM', header: { x: 1, crit: ['x'] } },
  );
  const opts = { alg: ['RSA-OAEP-256', 'ECDH-ES+A256KW'], enc: ['A256GCM'] };
  await assert.rejects(() => decryptJson(jwe, ec.privateKey, opts), isCode(ErrorCode.CRIT_UNSUPPORTED));
  for (const knownCriticalHeaders of ['x', 5, [1], {}]) {
    await assert.rejects(
      () => decryptJson(jwe, ec.privateKey, { ...opts, knownCriticalHeaders }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      JSON.stringify(knownCriticalHeaders),
    );
  }
  const fromArray = await decryptJson(jwe, ec.privateKey, { ...opts, knownCriticalHeaders: ['x'] });
  assert.deepEqual(fromArray.payload, { a: 1 });
  // Single-use iterable stays valid across recipient attempts (second recipient matches here).
  const fromIter = await decryptJson(jwe, ec.privateKey, { ...opts, knownCriticalHeaders: new Set(['x']).values() });
  assert.deepEqual(fromIter.payload, { a: 1 });
});

// decryptJson recipient shape

test('decryptJson: a null recipient is a typed error, not a TypeError', async () => {
  const key = randomBytes(32);
  const jwe = {
    protected: b64u(JSON.stringify({ alg: 'dir', enc: 'A256GCM' })),
    recipients: [null],
    iv: '',
    ciphertext: '',
    tag: '',
  };
  await assert.rejects(
    () => decryptJson(jwe, key, { alg: ['dir'], enc: ['A256GCM'] }),
    isCode(ErrorCode.INVALID_TOKEN),
  );
});

// one generic DECRYPTION_FAILED message

test('DECRYPTION_FAILED carries one generic message for every failure path', async () => {
  const messages = new Set();
  const collect = async fn => {
    await assert.rejects(fn, err => {
      assert.equal(err.code, ErrorCode.DECRYPTION_FAILED);
      messages.add(err.message);
      return true;
    });
  };
  const key = randomBytes(32);
  const dirTok = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM' });
  await collect(() => decrypt(dirTok, randomBytes(32), { alg: ['dir'], enc: ['A256GCM'] }));
  const kwTok = await encrypt({ a: 1 }, randomBytes(32), { alg: 'A256KW', enc: 'A256GCM' });
  await collect(() => decrypt(kwTok, randomBytes(32), { alg: ['A256KW'], enc: ['A256GCM'] }));
  const rsaTok = await encrypt({ a: 1 }, rsa.publicKey, { alg: 'RSA-OAEP', enc: 'A256GCM' });
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
  await collect(() => decrypt(rsaTok, other.privateKey, { alg: ['RSA-OAEP'], enc: ['A256GCM'] }));
  assert.equal(messages.size, 1, [...messages].join(' | '));
});

// prototype-chain lookups

test('alg / enc names from Object.prototype are unsupported, not looked up', async () => {
  const key = randomBytes(32);
  for (const name of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    const algTok = forgeDir({ alg: name, enc: 'A256GCM' }, key);
    await assert.rejects(
      () => decrypt(algTok, key, { alg: [name], enc: ['A256GCM'] }),
      isCode(ErrorCode.UNSUPPORTED_ALGORITHM),
      name,
    );
    const encTok = forgeDir({ alg: 'dir', enc: name }, key);
    await assert.rejects(
      () => decrypt(encTok, key, { alg: ['dir'], enc: [name] }),
      isCode(ErrorCode.UNSUPPORTED_ENCRYPTION),
      name,
    );
  }
});

// Option types: a limit or list given with the wrong type must not switch the check off

test('numeric limits must be non-negative safe integers', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir', 'A256KW'], enc: ['A256GCM'] };
  const token = await encrypt({ a: 'x'.repeat(20000) }, key, { alg: 'dir', enc: 'A256GCM' });
  const json = await encryptJson({ a: 1 }, [{ key, alg: 'A256KW' }], { enc: 'A256GCM' });
  for (const bad of ['8kb', '2', Number.NaN, -1, 1.5, Infinity, null]) {
    await assert.rejects(
      decrypt(token, key, { ...opts, maxTokenSize: bad }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      `decrypt maxTokenSize ${String(bad)}`,
    );
    await assert.rejects(
      decryptJson(json, key, { ...opts, maxTokenSize: bad }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      `decryptJson maxTokenSize ${String(bad)}`,
    );
    await assert.rejects(
      decryptJson(json, key, { ...opts, maxRecipients: bad }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      `decryptJson maxRecipients ${String(bad)}`,
    );
  }
});

test('knownCriticalHeaders refuses a string instead of iterating its characters', async () => {
  const key = randomBytes(32);
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { e: 1, crit: ['e'] } });
  const opts = { alg: ['dir'], enc: ['A256GCM'] };
  for (const knownCriticalHeaders of ['exp', 5, [1], {}]) {
    await assert.rejects(
      decrypt(token, key, { ...opts, knownCriticalHeaders }),
      isCode(ErrorCode.INVALID_ARGUMENT),
      JSON.stringify(knownCriticalHeaders),
    );
  }
  assert.equal((await decrypt(token, key, { ...opts, knownCriticalHeaders: ['e'] })).payload.a, 1);
  assert.equal((await decrypt(token, key, { ...opts, knownCriticalHeaders: new Set(['e']) })).payload.a, 1);
});

// kid must be a string (RFC 7516 §4.1.6) before any resolver sees it

test('a non-string kid is INVALID_HEADER and never reaches the resolver', async () => {
  const key = randomBytes(32);
  let calls = 0;
  const resolver = () => {
    calls += 1;
    return key;
  };
  const opts = { alg: ['dir', 'A256KW'], enc: ['A256GCM'] };
  for (const kid of [{ $ne: null }, ['a'], 5, null, true]) {
    const token = forgeDir({ alg: 'dir', enc: 'A256GCM', kid }, key);
    await assert.rejects(decrypt(token, resolver, opts), isCode(ErrorCode.INVALID_HEADER), JSON.stringify(kid));

    const jwe = await encryptJson({ a: 1 }, [{ key, alg: 'A256KW' }], { enc: 'A256GCM' });
    const perRecipient = { ...jwe, recipients: [{ ...jwe.recipients[0], header: { alg: 'A256KW', kid } }] };
    await assert.rejects(decryptJson(perRecipient, resolver, opts), isCode(ErrorCode.INVALID_HEADER));
    const shared = { ...jwe, unprotected: { kid } };
    await assert.rejects(decryptJson(shared, resolver, opts), isCode(ErrorCode.INVALID_HEADER));
    const prot = { ...jwe, protected: b64u(JSON.stringify({ enc: 'A256GCM', kid })) };
    await assert.rejects(decryptJson(prot, resolver, opts), isCode(ErrorCode.INVALID_HEADER));
  }
  assert.equal(calls, 0);
});

// options.header: one merge with reserved names and typed members

test('encrypt and encryptJson refuse reserved names in options.header', async () => {
  const key = randomBytes(32);
  for (const name of ['alg', 'enc', 'zip', 'epk', 'apu', 'apv']) {
    await assert.rejects(
      encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { [name]: 'x' } }),
      isCode(ErrorCode.INVALID_HEADER),
      `encrypt ${name}`,
    );
    await assert.rejects(
      encryptJson({ a: 1 }, [{ key, alg: 'A256KW' }], { enc: 'A256GCM', header: { [name]: 'x' } }),
      isCode(ErrorCode.INVALID_HEADER),
      `encryptJson ${name}`,
    );
    await assert.rejects(
      encryptJson({ a: 1 }, [{ key, alg: 'A256KW', header: { [name]: 'x' } }], { enc: 'A256GCM' }),
      isCode(ErrorCode.INVALID_HEADER),
      `encryptJson recipient ${name}`,
    );
  }
  // crit is protected-only: refused in a per-recipient header
  await assert.rejects(
    encryptJson({ a: 1 }, [{ key, alg: 'A256KW', header: { x: 1, crit: ['x'] } }], { enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_HEADER),
  );
});

test('options.header must be an object with typed members and no __proto__', async () => {
  const key = randomBytes(32);
  const enc = header => encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header });
  const encJson = header => encryptJson({ a: 1 }, [{ key, alg: 'A256KW' }], { enc: 'A256GCM', header });
  const encRecipient = header => encryptJson({ a: 1 }, [{ key, alg: 'A256KW', header }], { enc: 'A256GCM' });
  for (const fn of [enc, encJson, encRecipient]) {
    await assert.rejects(fn('str'), isCode(ErrorCode.INVALID_ARGUMENT));
    await assert.rejects(fn({ kid: 5 }), isCode(ErrorCode.INVALID_HEADER));
    await assert.rejects(fn({ typ: 123 }), isCode(ErrorCode.INVALID_HEADER));
    await assert.rejects(fn({ cty: {} }), isCode(ErrorCode.INVALID_HEADER));
    await assert.rejects(fn(JSON.parse('{"__proto__":{"x":1}}')), isCode(ErrorCode.INVALID_HEADER));
  }
});

test('a non-string kid option is refused on encrypt', async () => {
  const key = randomBytes(32);
  for (const kid of [5, {}, ['a'], null]) {
    await assert.rejects(
      encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', kid }),
      isCode(ErrorCode.INVALID_HEADER),
      JSON.stringify(kid),
    );
    await assert.rejects(
      encryptJson({ a: 1 }, [{ key, alg: 'A256KW', kid }], { enc: 'A256GCM' }),
      isCode(ErrorCode.INVALID_HEADER),
      JSON.stringify(kid),
    );
  }
});

test('crit can still be set through options.header', async () => {
  const key = randomBytes(32);
  const opts = { alg: ['dir', 'A256KW'], enc: ['A256GCM'], knownCriticalHeaders: ['x'] };
  const token = await encrypt({ a: 1 }, key, { alg: 'dir', enc: 'A256GCM', header: { x: 1, crit: ['x'] } });
  assert.deepEqual((await decrypt(token, key, opts)).protectedHeader.crit, ['x']);
  const jwe = await encryptJson({ a: 1 }, [{ key, alg: 'A256KW' }], { enc: 'A256GCM', header: { x: 1, crit: ['x'] } });
  assert.deepEqual((await decryptJson(jwe, key, opts)).protectedHeader.crit, ['x']);
});

// ECDH-ES curves: one list on both sides (RFC 7518 §4.6, RFC 8037)

/** Hand-build a bare ECDH-ES / A256GCM token for `recipient` on its own curve. */
function forgeEcdhEs(type, options, recipient) {
  const eph = generateKeyPairSync(type, options);
  const u32 = n => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  };
  const lp = d => Buffer.concat([u32(d.length), d]);
  const z = diffieHellman({ privateKey: eph.privateKey, publicKey: recipient });
  const cek = createHash('sha256')
    .update(u32(1))
    .update(z)
    .update(Buffer.concat([lp(Buffer.from('A256GCM')), lp(Buffer.alloc(0)), lp(Buffer.alloc(0)), u32(256)]))
    .digest();
  const encHeader = b64u(
    JSON.stringify({ alg: 'ECDH-ES', enc: 'A256GCM', epk: eph.publicKey.export({ format: 'jwk' }) }),
  );
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', cek, iv);
  cipher.setAAD(Buffer.from(encHeader));
  const ct = Buffer.concat([cipher.update('{"a":1}'), cipher.final()]);
  return [encHeader, '', b64u(iv), b64u(ct), b64u(cipher.getAuthTag())].join('.');
}

test('ECDH-ES decrypt refuses a recipient key on secp256k1', async () => {
  const kp = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const token = forgeEcdhEs('ec', { namedCurve: 'secp256k1' }, kp.publicKey);
  await assert.rejects(
    decrypt(token, kp.privateKey, { alg: ['ECDH-ES'], enc: ['A256GCM'] }),
    isCode(ErrorCode.INVALID_KEY),
  );
  await assert.rejects(
    encrypt({ a: 1 }, kp.publicKey, { alg: 'ECDH-ES', enc: 'A256GCM' }),
    isCode(ErrorCode.INVALID_KEY),
  );
});

test('ECDH-ES works with X448 in both directions', async () => {
  const kp = generateKeyPairSync('x448');
  const opts = { alg: ['ECDH-ES', 'ECDH-ES+A256KW'], enc: ['A256GCM'] };
  const forged = forgeEcdhEs('x448', {}, kp.publicKey);
  assert.equal((await decrypt(forged, kp.privateKey, opts)).payload.a, 1);
  for (const alg of ['ECDH-ES', 'ECDH-ES+A256KW']) {
    const token = await encrypt({ a: 2 }, kp.publicKey, { alg, enc: 'A256GCM' });
    const { payload, protectedHeader } = await decrypt(token, kp.privateKey, opts);
    assert.equal(payload.a, 2);
    assert.equal(protectedHeader.epk.crv, 'X448');
  }
});

// key import cache

test('a JWK or PEM key is imported once and re-imported after a mutation', async () => {
  const { normalizePublicKey, normalizePrivateKey } = await import('../src/internal/keys.js');
  const kp = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const jwk = kp.privateKey.export({ format: 'jwk' });
  const first = normalizePrivateKey(jwk);
  assert.equal(normalizePrivateKey(jwk), first, 'second decrypt reuses the import');
  assert.equal(normalizePublicKey(jwk), normalizePublicKey(jwk));
  assert.notEqual(normalizePublicKey(jwk), first, 'public and private imports are cached apart');

  const pem = kp.privateKey.export({ format: 'pem', type: 'pkcs8' });
  assert.equal(normalizePrivateKey(pem), normalizePrivateKey(pem));
  assert.equal(normalizePublicKey(pem), normalizePublicKey(pem));

  // a key rotated in place is re-imported, not served stale
  const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ format: 'jwk' });
  Object.assign(jwk, { d: other.d, x: other.x, y: other.y });
  const rotated = normalizePrivateKey(jwk);
  assert.notEqual(rotated, first);
  assert.equal(rotated.export({ format: 'jwk' }).d, other.d);

  // a failed import is not cached
  const broken = { ...jwk, d: 'AAAA' };
  assert.throws(() => normalizePrivateKey(broken), isCode(ErrorCode.INVALID_KEY));
  broken.d = other.d;
  assert.equal(normalizePrivateKey(broken).export({ format: 'jwk' }).d, other.d);
});

test('an EC or OKP private JWK with a short "d" is INVALID_KEY on every Node version', async () => {
  const { normalizePublicKey, normalizePrivateKey } = await import('../src/internal/keys.js');
  const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ format: 'jwk' });
  const okp = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  for (const jwk of [ec, okp]) {
    const short = { ...jwk, d: 'AAAA' };
    assert.throws(() => normalizePrivateKey(short), isCode(ErrorCode.INVALID_KEY));
    assert.throws(() => normalizePublicKey(short), isCode(ErrorCode.INVALID_KEY));
    assert.equal(normalizePrivateKey(jwk).type, 'private');
  }
});
