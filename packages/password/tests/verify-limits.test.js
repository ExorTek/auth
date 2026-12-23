import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import { verify, constantTimeVerify } from '../src/verify.js';
import { createHistory } from '../src/history.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

const SALT = Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '');
const HASH = Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '');

// Stored hashes a poisoned row could carry: parameters far above any
// interactive budget. Each must be refused without doing the work.
const OVER = {
  bcrypt: `$2b$17$${'a'.repeat(53)}`,
  pbkdf2Sha256: `$pbkdf2-sha256$i=2000001$${SALT}$${HASH}`,
  pbkdf2Sha512: `$pbkdf2-sha512$i=1500001$${SALT}$${HASH}`,
  scryptMemory: `$scrypt$ln=20,r=8,p=1$${SALT}$${HASH}`,
  scryptLanes: `$scrypt$ln=14,r=8,p=5$${SALT}$${HASH}`,
  argonMemory: `$argon2id$v=19$m=262145,t=3,p=1$${SALT}$${HASH}`,
  argonPasses: `$argon2id$v=19$m=65536,t=7,p=1$${SALT}$${HASH}`,
  argonLanes: `$argon2id$v=19$m=65536,t=3,p=9$${SALT}$${HASH}`,
};

for (const [name, stored] of Object.entries(OVER)) {
  test(`verify refuses over-limit stored hash fast: ${name}`, async () => {
    const t0 = performance.now();
    assert.equal(await verify('pw', stored), false);
    assert.ok(performance.now() - t0 < 50, `took ${performance.now() - t0}ms`);
  });
}

test('limits raise a ceiling: a custom bcrypt limit accepts rounds the default refuses', async () => {
  // rounds 17 over a bogus body: not a match, but it must be *attempted*,
  // so it takes measurable time instead of failing the ceiling check.
  const t0 = performance.now();
  await verify('pw', `$2b$17$${'a'.repeat(53)}`, { limits: { bcryptRounds: 17 } }).catch(() => {});
  assert.ok(performance.now() - t0 > 100);
});

test('limits lower a ceiling: a legitimate hash above the custom limit is refused', async () => {
  const stored = await pbkdf2.hash('pw', { iterations: 10_000, allowWeakParams: true });
  assert.equal(await verify('pw', stored), true);
  assert.equal(await verify('pw', stored, { limits: { pbkdf2Sha256Iterations: 5_000 } }), false);
  const s = await scrypt.hash('pw', { N: 1 << 12, allowWeakParams: true });
  assert.equal(await verify('pw', s, { limits: { scryptMemoryBytes: 128 * 1024 } }), false);
  assert.equal(await verify('pw', s, { limits: { scryptParallelism: 1 } }), true);
});

test('default-cost hashes still verify under the default limits', async () => {
  assert.equal(await verify('pw', await scrypt.hash('pw')), true);
  assert.equal(await verify('pw', await pbkdf2.hash('pw', { hash: 'sha256' })), true);
  assert.equal(await verify('pw', await pbkdf2.hash('pw', { hash: 'sha512' })), true);
});

test('limits are threaded through constantTimeVerify and createHistory', async () => {
  const stored = await pbkdf2.hash('pw', { iterations: 10_000, allowWeakParams: true });
  const limits = { pbkdf2Sha256Iterations: 5_000 };
  assert.equal(await constantTimeVerify('pw', stored, { limits }), false);
  const history = createHistory({ limits });
  assert.equal(await history.isReused('pw', [stored]), false);
});

test('invalid limits are rejected with INVALID_ARGUMENT', async () => {
  for (const limits of [{ bcryptRounds: 0 }, { scryptParallelism: 1.5 }, { argon2Passes: -1 }, { bogus: 1 }, 'x']) {
    await assert.rejects(
      verify('pw', await scrypt.hash('pw', { N: 1 << 12, allowWeakParams: true }), { limits }),
      err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
});

// A limit built from unset configuration (`{ bcryptRounds: config.max }`)
// arrives as `undefined`; it must keep the default, not remove the ceiling.
const OVER_BY_LIMIT = {
  bcryptRounds: OVER.bcrypt,
  pbkdf2Sha256Iterations: OVER.pbkdf2Sha256,
  pbkdf2Sha512Iterations: OVER.pbkdf2Sha512,
  scryptMemoryBytes: OVER.scryptMemory,
  scryptParallelism: OVER.scryptLanes,
  argon2MemoryKiB: OVER.argonMemory,
  argon2Passes: OVER.argonPasses,
  argon2Parallelism: OVER.argonLanes,
};

for (const [key, stored] of Object.entries(OVER_BY_LIMIT)) {
  test(`an undefined limit keeps the default ceiling: ${key}`, async () => {
    const t0 = performance.now();
    assert.equal(await verify('pw', stored, { limits: { [key]: undefined } }), false);
    assert.ok(performance.now() - t0 < 50, `took ${performance.now() - t0}ms`);
  });
}

test('an undefined limit keeps the default ceiling on hash() too', async () => {
  await assert.rejects(
    pbkdf2.hash('pw', { iterations: 6_000_000, limits: { pbkdf2Sha256Iterations: undefined } }),
    err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('inherited Object properties are not limit names', async () => {
  for (const key of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
    await assert.rejects(
      verify('pw', OVER.pbkdf2Sha256, { limits: JSON.parse(`{"${key}": 5}`) }),
      err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
      key,
    );
  }
});
