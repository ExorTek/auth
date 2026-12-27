import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import * as argon2 from '../src/algorithms/argon2.js';
import * as bcrypt from '../src/algorithms/bcrypt.js';
import { verify, constantTimeVerify } from '../src/verify.js';
import { createPepper } from '../src/pepper.js';
import { createHistory } from '../src/history.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

const hasPeer = async (/** @type {string} */ name) => {
  try {
    await import(name);
    return true;
  } catch {
    return false;
  }
};
const argon2Available = await hasPeer('argon2');
const bcryptAvailable = await hasPeer('bcryptjs');

const SCRYPT = { N: 1 << 12, allowWeakParams: true };
const PBKDF2 = { iterations: 1000, allowWeakParams: true };

// 'é' as one code point vs 'e' + U+0301: canonically equivalent.
const COMPOSED = 'caf\u00e9-pass';
const DECOMPOSED = 'cafe\u0301-pass';
// The 'ﬁ' ligature (U+FB01) and 'fi': equal under NFKC only.
const LIGATURE = '\ufb01nance-pass';
const PLAIN = 'finance-pass';

const isInvalidArgument = (/** @type {any} */ err) =>
  err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT;

test('default is NFKC: a ligature verifies against its plain spelling', async () => {
  const stored = await scrypt.hash(LIGATURE, SCRYPT);
  assert.equal(await scrypt.verify(PLAIN, stored), true);
  assert.equal(await scrypt.verify(PLAIN, stored, { normalize: 'NFKC' }), true);
});

test("normalize: 'NFC' composes canonical equivalents but keeps compatibility variants apart", async () => {
  const composed = await scrypt.hash(COMPOSED, { ...SCRYPT, normalize: 'NFC' });
  assert.equal(await scrypt.verify(DECOMPOSED, composed, { normalize: 'NFC' }), true);
  const ligature = await scrypt.hash(LIGATURE, { ...SCRYPT, normalize: 'NFC' });
  assert.equal(await scrypt.verify(LIGATURE, ligature, { normalize: 'NFC' }), true);
  assert.equal(await scrypt.verify(PLAIN, ligature, { normalize: 'NFC' }), false);
});

test('normalize: false hashes and verifies the password as received', async () => {
  const stored = await pbkdf2.hash(DECOMPOSED, { ...PBKDF2, normalize: false });
  assert.equal(await pbkdf2.verify(DECOMPOSED, stored, { normalize: false }), true);
  assert.equal(await pbkdf2.verify(COMPOSED, stored, { normalize: false }), false);
});

test('a hash only verifies under the form it was minted with', async () => {
  const stored = await scrypt.hash(DECOMPOSED, { ...SCRYPT, normalize: false });
  // NFKC composes the candidate, so the bytes no longer match.
  assert.equal(await scrypt.verify(DECOMPOSED, stored), false);
  assert.equal(await scrypt.verify(DECOMPOSED, stored, { normalize: false }), true);
});

test('the umbrella verify and constantTimeVerify forward normalize', async () => {
  const stored = await pbkdf2.hash(LIGATURE, { ...PBKDF2, normalize: 'NFC' });
  assert.equal(await verify(LIGATURE, stored, { normalize: 'NFC' }), true);
  assert.equal(await verify(PLAIN, stored, { normalize: 'NFC' }), false);
  assert.equal(await constantTimeVerify(LIGATURE, stored, { normalize: 'NFC' }), true);
  assert.equal(await constantTimeVerify(PLAIN, stored, { normalize: 'NFC' }), false);
});

test('argon2 honours normalize', { skip: !argon2Available && 'argon2 not installed' }, async () => {
  const opts = { memoryCost: 8, timeCost: 1, parallelism: 1, allowWeakParams: true };
  const stored = await argon2.hash(DECOMPOSED, { ...opts, normalize: false });
  assert.equal(await argon2.verify(DECOMPOSED, stored, { normalize: false }), true);
  assert.equal(await argon2.verify(COMPOSED, stored, { normalize: false }), false);
});

test('bcrypt honours normalize', { skip: !bcryptAvailable && 'bcryptjs not installed' }, async () => {
  const stored = await bcrypt.hash(LIGATURE, { rounds: 4, allowWeakParams: true, normalize: 'NFC' });
  assert.equal(await bcrypt.verify(LIGATURE, stored, { normalize: 'NFC' }), true);
  assert.equal(await bcrypt.verify(PLAIN, stored, { normalize: 'NFC' }), false);
  assert.equal(await verify(LIGATURE, stored, { normalize: 'NFC' }), true);
});

test('createPepper applies the configured form before the HMAC', () => {
  const secret = 'a'.repeat(32);
  const nfkc = createPepper({ secret });
  const nfc = createPepper({ secret, normalize: 'NFC' });
  const raw = createPepper({ secret, normalize: false });
  assert.equal(nfkc.wrap(LIGATURE), nfkc.wrap(PLAIN));
  assert.notEqual(nfc.wrap(LIGATURE), nfc.wrap(PLAIN));
  assert.equal(nfc.wrap(COMPOSED), nfc.wrap(DECOMPOSED));
  assert.notEqual(raw.wrap(COMPOSED), raw.wrap(DECOMPOSED));
});

test('createHistory forwards normalize to verify', async () => {
  const stored = await scrypt.hash(DECOMPOSED, { ...SCRYPT, normalize: false });
  assert.equal(await createHistory().isReused(DECOMPOSED, [stored]), false);
  assert.equal(await createHistory({ normalize: false }).isReused(DECOMPOSED, [stored]), true);
});

test('an unknown form throws INVALID_ARGUMENT on every entry point', async () => {
  const stored = await scrypt.hash('pw-pw-pw', SCRYPT);
  for (const bad of ['NFD', 'NFKD', 'nfc', true, null, 0]) {
    const opts = /** @type {any} */ ({ normalize: bad });
    await assert.rejects(scrypt.hash('pw', { ...SCRYPT, ...opts }), isInvalidArgument);
    await assert.rejects(scrypt.verify('pw', stored, opts), isInvalidArgument);
    await assert.rejects(pbkdf2.hash('pw', { ...PBKDF2, ...opts }), isInvalidArgument);
    await assert.rejects(pbkdf2.verify('pw', stored, opts), isInvalidArgument);
    await assert.rejects(argon2.hash('pw', opts), isInvalidArgument);
    await assert.rejects(argon2.verify('pw', stored, opts), isInvalidArgument);
    await assert.rejects(bcrypt.hash('pw', opts), isInvalidArgument);
    await assert.rejects(bcrypt.verify('pw', stored, opts), isInvalidArgument);
    await assert.rejects(verify('pw', stored, opts), isInvalidArgument);
    await assert.rejects(constantTimeVerify('pw', null, opts), isInvalidArgument);
    assert.throws(() => createPepper({ secret: 'a'.repeat(32), ...opts }), isInvalidArgument);
    assert.throws(() => createHistory(opts), isInvalidArgument);
  }
});
