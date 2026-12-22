// hash() must never mint a string that verify() would always refuse.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import * as argon2 from '../src/algorithms/argon2.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

const hasArgon2 = await import('argon2').then(
  () => true,
  () => false,
);
const argonSkip = { skip: !hasArgon2 && 'argon2 not installed' };

const invalid = pattern => err =>
  err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT && pattern.test(err.message);

const LENGTH_CASES = [
  ['scrypt', scrypt, 'keyLength', { N: 1 << 10 }, {}],
  ['pbkdf2', pbkdf2, 'keyLength', { iterations: 1000 }, {}],
  ['argon2', argon2, 'hashLength', { memoryCost: 1024, timeCost: 2 }, argonSkip],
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
