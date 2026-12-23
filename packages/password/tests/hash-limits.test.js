// hash() must never mint a string that verify() would always refuse.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import * as argon2 from '../src/algorithms/argon2.js';
import * as bcrypt from '../src/algorithms/bcrypt.js';
import { presets } from '../src/presets.js';
import { constantTimeVerify, createDecoy } from '../src/verify.js';
import { DEFAULT_VERIFY_LIMITS } from '../src/internal/limits.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

const hasArgon2 = await import('argon2').then(
  () => true,
  () => false,
);
const argonSkip = { skip: !hasArgon2 && 'argon2 not installed' };
const hasBcrypt = await import('bcryptjs').then(
  () => true,
  () => false,
);
const bcryptSkip = { skip: !hasBcrypt && 'bcryptjs not installed' };

const invalid = pattern => err =>
  err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT && pattern.test(err.message);

const LENGTH_CASES = [
  ['scrypt', scrypt, 'keyLength', { allowWeakParams: true, N: 1 << 10 }, {}],
  ['pbkdf2', pbkdf2, 'keyLength', { iterations: 1000, allowWeakParams: true }, {}],
  ['argon2', argon2, 'hashLength', { allowWeakParams: true, memoryCost: 1024, timeCost: 2 }, argonSkip],
];

for (const [name, algorithm, option, params, opts] of LENGTH_CASES) {
  test(`${name}: ${option} 16 and 64 hash and verify`, opts, async () => {
    for (const length of [16, 64]) {
      const stored = await algorithm.hash('pw', { ...params, [option]: length });
      assert.equal(await algorithm.verify('pw', stored), true);
    }
  });

  test(`${name}: ${option} outside 16..64 is rejected by hash()`, async () => {
    for (const length of [15, 65]) {
      await assert.rejects(
        algorithm.hash('pw', { ...params, [option]: length }),
        invalid(new RegExp(`${name}\\.options\\.${option} must be between 16 and 64`)),
      );
    }
  });
}

// COST CEILINGS
//
// Boundary cases use lowered limits so they stay cheap; the comparison under
// test is the same one the defaults go through.
const boundary = (name, algorithm, { base, limits, over, limitName }, opts = {}) => {
  test(`${name}: a cost at the limit hashes and verifies (${limitName})`, opts, async () => {
    const stored = await algorithm.hash('pw', { ...base, limits });
    assert.equal(await algorithm.verify('pw', stored, { limits }), true);
  });

  test(`${name}: one over the limit is rejected by hash() (${limitName})`, opts, async () => {
    await assert.rejects(
      algorithm.hash('pw', { ...base, ...over, limits }),
      invalid(new RegExp(`limits\\.${limitName}`)),
    );
  });
};

boundary('pbkdf2 sha256', pbkdf2, {
  base: { hash: 'sha256', iterations: 1000, allowWeakParams: true },
  limits: { pbkdf2Sha256Iterations: 1000 },
  over: { iterations: 1001 },
  limitName: 'pbkdf2Sha256Iterations',
});
boundary('pbkdf2 sha512', pbkdf2, {
  base: { hash: 'sha512', iterations: 1000, allowWeakParams: true },
  limits: { pbkdf2Sha512Iterations: 1000 },
  over: { iterations: 1001 },
  limitName: 'pbkdf2Sha512Iterations',
});
boundary('scrypt', scrypt, {
  base: { allowWeakParams: true, N: 1 << 10, r: 8, p: 1 },
  limits: { scryptMemoryBytes: 128 * 1024 * 8 },
  over: { r: 9 },
  limitName: 'scryptMemoryBytes',
});
boundary('scrypt', scrypt, {
  base: { allowWeakParams: true, N: 1 << 10, p: 2 },
  limits: { scryptParallelism: 2 },
  over: { p: 3 },
  limitName: 'scryptParallelism',
});

const ARGON = { allowWeakParams: true, memoryCost: 1024, timeCost: 2, parallelism: 1 };
boundary(
  'argon2',
  argon2,
  { base: ARGON, limits: { argon2MemoryKiB: 1024 }, over: { memoryCost: 1025 }, limitName: 'argon2MemoryKiB' },
  argonSkip,
);
boundary(
  'argon2',
  argon2,
  { base: ARGON, limits: { argon2Passes: 2 }, over: { timeCost: 3 }, limitName: 'argon2Passes' },
  argonSkip,
);
boundary(
  'argon2',
  argon2,
  { base: ARGON, limits: { argon2Parallelism: 1 }, over: { parallelism: 2 }, limitName: 'argon2Parallelism' },
  argonSkip,
);
boundary(
  'bcrypt',
  bcrypt,
  {
    base: { rounds: 5, allowWeakParams: true },
    limits: { bcryptRounds: 5 },
    over: { rounds: 6 },
    limitName: 'bcryptRounds',
  },
  bcryptSkip,
);

test('hash() applies the default limits when none are given', async () => {
  const d = DEFAULT_VERIFY_LIMITS;
  const cases = [
    pbkdf2.hash('pw', { iterations: d.pbkdf2Sha256Iterations + 1 }),
    pbkdf2.hash('pw', { hash: 'sha512', iterations: d.pbkdf2Sha512Iterations + 1 }),
    scrypt.hash('pw', { N: 1 << 20 }),
    scrypt.hash('pw', { allowWeakParams: true, N: 1 << 10, p: d.scryptParallelism + 1 }),
    argon2.hash('pw', { memoryCost: d.argon2MemoryKiB + 1 }),
    argon2.hash('pw', { timeCost: d.argon2Passes + 1 }),
    argon2.hash('pw', { parallelism: d.argon2Parallelism + 1 }),
    bcrypt.hash('pw', { rounds: d.bcryptRounds + 1 }),
  ];
  for (const pending of cases) {
    await assert.rejects(pending, invalid(/limits\./));
  }
});

test('custom limits allow a cost above the default, and verify agrees', async () => {
  const cases = [
    [pbkdf2, { iterations: 2_000_001 }, { pbkdf2Sha256Iterations: 2_000_001 }],
    [scrypt, { allowWeakParams: true, N: 1 << 10, p: 5 }, { scryptParallelism: 5 }],
  ];
  if (hasArgon2) {
    cases.push([argon2, { allowWeakParams: true, memoryCost: 1024, timeCost: 7 }, { argon2Passes: 7 }]);
  }
  for (const [algorithm, params, limits] of cases) {
    const stored = await algorithm.hash('pw', { ...params, limits });
    assert.equal(await algorithm.verify('pw', stored, { limits }), true);
    assert.equal(await algorithm.verify('pw', stored), false);
  }
});

// verify() caps r and p at 32 whatever the limits say.
test('scrypt: r and p above 32 are rejected even with generous limits', async () => {
  const limits = { scryptParallelism: 64 };
  await assert.rejects(scrypt.hash('pw', { N: 2, r: 33, limits }), invalid(/scrypt\.options\.r/));
  await assert.rejects(scrypt.hash('pw', { N: 2, p: 33, limits }), invalid(/scrypt\.options\.p/));
});

test('hash() validates the limits option and names its own path', async () => {
  for (const [name, algorithm] of Object.entries({ scrypt, pbkdf2, argon2, bcrypt })) {
    await assert.rejects(
      algorithm.hash('pw', { limits: { bogus: 1 } }),
      invalid(new RegExp(`^${name}\\.options\\.limits\\.bogus`)),
    );
  }
});

// Checked against the limits directly: hashing the sensitive presets is slow.
test('every preset stays inside the default limits', () => {
  const d = DEFAULT_VERIFY_LIMITS;
  for (const preset of Object.values(presets)) {
    const { scrypt: s, pbkdf2: k, argon2: a, bcrypt: b } = preset;
    if (s) {
      assert.ok(128 * s.N * s.r <= d.scryptMemoryBytes && s.p <= d.scryptParallelism);
    }
    if (k) {
      assert.ok(k.iterations <= (k.hash === 'sha512' ? d.pbkdf2Sha512Iterations : d.pbkdf2Sha256Iterations));
    }
    if (a) {
      assert.ok(a.memoryCost <= d.argon2MemoryKiB && a.timeCost <= d.argon2Passes);
      assert.ok(a.parallelism <= d.argon2Parallelism);
    }
    if (b) {
      assert.ok(b.rounds <= d.bcryptRounds);
    }
  }
});

test('constantTimeVerify: options.limits also covers minting the decoy', async () => {
  const params = { allowWeakParams: true, N: 1 << 10, p: 6 };
  const limits = { scryptParallelism: 6 };
  const decoy = { algorithm: 'scrypt', params };
  assert.equal(await constantTimeVerify('pw', null, { decoy, limits }), false);
});

test('createDecoy: a decoy minted at boot with limits is reused by constantTimeVerify', async () => {
  const params = { allowWeakParams: true, N: 1 << 10, p: 7 };
  const limits = { scryptParallelism: 7 };
  const boot = createDecoy('scrypt', { ...params, limits });
  await boot;
  assert.equal(createDecoy('scrypt', params), boot);
});

// An unknown user must look like a known one: a decoy heavier than the
// verify limits still yields `false`, as a stored hash with those params
// would, instead of throwing on the unknown-user path only.
test('constantTimeVerify: a decoy above the limits returns false, never throws', async () => {
  const decoy = { algorithm: 'scrypt', params: { allowWeakParams: true, N: 1 << 10, p: 5 } };
  assert.equal(await constantTimeVerify('pw', null, { decoy, limits: { scryptParallelism: 4 } }), false);
  assert.equal(await constantTimeVerify('pw', null, { decoy }), false);
});
