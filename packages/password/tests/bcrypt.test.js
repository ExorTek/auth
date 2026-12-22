import { test } from 'node:test';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import * as bcrypt from '../src/algorithms/bcrypt.js';
import { preparePasswordForBcrypt } from '../src/internal/bcrypt-input.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

let available = false;
try {
  await import('bcryptjs');
  available = true;
} catch {
  /* peer not installed */
}

// bcrypt rounds=4 is the minimum accepted by bcryptjs; keep tests fast.
const FAST = { rounds: 4 };

test('bcrypt.hash returns $2b$-shaped string', { skip: !available && 'bcryptjs not installed' }, async () => {
  const s = await bcrypt.hash('pw', FAST);
  assert.match(s, /^\$2[abxy]?\$04\$/);
});

test('bcrypt round-trip verify', { skip: !available && 'bcryptjs not installed' }, async () => {
  const s = await bcrypt.hash('secret', FAST);
  assert.equal(await bcrypt.verify('secret', s), true);
  assert.equal(await bcrypt.verify('other', s), false);
});

test('bcrypt.verify: wrong-algo hash → false', { skip: !available && 'bcryptjs not installed' }, async () => {
  assert.equal(await bcrypt.verify('anything', '$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA'), false);
  assert.equal(await bcrypt.verify('anything', 'not-a-hash'), false);
});

test(
  'bcrypt 72-byte gotcha: prehash mode makes every byte count',
  { skip: !available && 'bcryptjs not installed' },
  async () => {
    const short = 'A'.repeat(80);
    const shortPlusOne = 'A'.repeat(80) + 'B';
    const h1 = await bcrypt.hash(short, FAST);
    // Different-suffix inputs must NOT verify against the same stored hash
    // when prehash is on — proves suffix bytes influenced the KDF.
    assert.equal(await bcrypt.verify(shortPlusOne, h1), false);
    assert.equal(await bcrypt.verify(short, h1), true);
  },
);

test('bcrypt strict mode: refuses > 72-byte input', async () => {
  const big = 'A'.repeat(80);
  const bytes = Buffer.from(big, 'utf8');
  assert.throws(
    () => preparePasswordForBcrypt(bytes, 'strict'),
    err => err instanceof PasswordError && err.code === ErrorCode.PASSWORD_TOO_LONG,
  );
});

test('bcrypt truncate mode: matches historical silent-truncate behaviour', () => {
  const big = 'A'.repeat(100);
  const truncated = preparePasswordForBcrypt(Buffer.from(big, 'utf8'), 'truncate');
  assert.equal(truncated.length, 72);
  assert.equal(truncated.toString('utf8'), 'A'.repeat(72));
});

test('bcrypt.needsRehash: rounds < target → true', { skip: !available && 'bcryptjs not installed' }, async () => {
  const s = await bcrypt.hash('pw', FAST);
  assert.equal(bcrypt.needsRehash(s, { rounds: 12 }), true);
});

test('bcrypt.needsRehash: rounds >= target → false', { skip: !available && 'bcryptjs not installed' }, async () => {
  const s = await bcrypt.hash('pw', { rounds: 12 });
  assert.equal(bcrypt.needsRehash(s, { rounds: 12 }), false);
});

test('bcrypt.needsRehash: unrecognised → true', () => {
  assert.equal(bcrypt.needsRehash(''), true);
  assert.equal(bcrypt.needsRehash('$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA'), true);
});

test('bcrypt.hash: invalid rounds rejected', async () => {
  await assert.rejects(bcrypt.hash('pw', { rounds: 2 }));
  await assert.rejects(bcrypt.hash('pw', { rounds: 40 }));
});

test('bcrypt.verify: rejects poisoned rounds beyond verify ceiling (DoS)', async () => {
  // A poisoned stored hash claiming rounds=31 would trigger 2^31 Blowfish
  // key-schedule iterations synchronously in pure-JS bcryptjs, hanging the
  // process. Verify caps at 20 (well above OWASP-2024 min of 10).
  const poisoned = '$2b$31$abcdefghijklmnopqrstuuNPfrsSjT/qejjhskGiKvR/aE1V7Nc06e';
  const t0 = Date.now();
  const ok = await bcrypt.verify('pw', poisoned);
  const elapsed = Date.now() - t0;
  assert.equal(ok, false);
  assert.ok(elapsed < 100, `poisoned verify should short-circuit, took ${elapsed}ms`);
});

const LONG = 'correct horse battery staple '.repeat(4);
const sha256b64 = pw => createHash('sha256').update(pw).digest('base64');

test(
  'bcrypt prehash-v2: base64(sha256(pw)) is not an equivalent password (shucking)',
  { skip: !available && 'bcryptjs not installed' },
  async () => {
    const stored = await bcrypt.hash(LONG, FAST);
    assert.equal(await bcrypt.verify(LONG, stored), true);
    assert.equal(await bcrypt.verify(sha256b64(LONG), stored), false);
  },
);

test('bcrypt prehash-v2 is the default hash mode', { skip: !available && 'bcryptjs not installed' }, async () => {
  const stored = await bcrypt.hash(LONG, FAST);
  assert.equal(await bcrypt.verify(LONG, stored, { mode: 'prehash-v2' }), true);
  assert.equal(await bcrypt.verify(LONG, stored, { mode: 'prehash' }), false);
});

test(
  'bcrypt.verify still accepts legacy prehash hashes by default',
  { skip: !available && 'bcryptjs not installed' },
  async () => {
    const legacy = await bcrypt.hash(LONG, { ...FAST, mode: 'prehash' });
    assert.equal(await bcrypt.verify(LONG, legacy), true);
    assert.equal(await bcrypt.verify(LONG + 'x', legacy), false);
    // An explicit mode pins the check to that mode only.
    assert.equal(await bcrypt.verify(LONG, legacy, { mode: 'prehash-v2' }), false);
  },
);

test(
  'bcrypt.verifyDetailed reports when only the legacy prehash form matched',
  { skip: !available && 'bcryptjs not installed' },
  async () => {
    const legacy = await bcrypt.hash(LONG, { ...FAST, mode: 'prehash' });
    const current = await bcrypt.hash(LONG, FAST);
    assert.deepEqual(await bcrypt.verifyDetailed(LONG, legacy), { valid: true, needsRehash: true });
    assert.deepEqual(await bcrypt.verifyDetailed(LONG, current), { valid: true, needsRehash: false });
    assert.deepEqual(await bcrypt.verifyDetailed('wrong', legacy), { valid: false, needsRehash: false });
    const short = await bcrypt.hash('short', FAST);
    assert.deepEqual(await bcrypt.verifyDetailed('short', short), { valid: true, needsRehash: false });
  },
);

test(
  'bcrypt prehash-v2: passwords up to 72 bytes are unaffected',
  { skip: !available && 'bcryptjs not installed' },
  async () => {
    const stored = await bcrypt.hash('short', FAST);
    assert.equal(await bcrypt.verify('short', stored, { mode: 'prehash' }), true);
    assert.equal(await bcrypt.verify('short', stored, { mode: 'prehash-v2' }), true);
  },
);
