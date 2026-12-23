import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import * as argon2 from '../src/algorithms/argon2.js';
import * as bcrypt from '../src/algorithms/bcrypt.js';
import { verify } from '../src/verify.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

const has = async name => {
  try {
    await import(name);
    return true;
  } catch {
    return false;
  }
};
const argon2Available = await has('argon2');
const bcryptAvailable = await has('bcryptjs');

// Parameter sets far below any guidance, as a unit mix-up in configuration
// produces them (`iterations: 600` meant as thousands, memory in MiB).
const WEAK = [
  ['pbkdf2 sha256 iterations', pbkdf2, { iterations: 99_999 }, /100000/],
  ['pbkdf2 sha512 iterations', pbkdf2, { hash: 'sha512', iterations: 49_999 }, /50000/],
  ['pbkdf2 saltLength', pbkdf2, { saltLength: 15 }, /16/],
  ['pbkdf2 explicit salt', pbkdf2, { salt: Buffer.alloc(8) }, /16/],
  ['scrypt N', scrypt, { N: 1 << 13 }, /16384/],
  ['scrypt memory', scrypt, { N: 1 << 14, r: 4 }, /16777216|16 MiB/],
  ['scrypt salt', scrypt, { N: 1 << 14, salt: Buffer.alloc(4) }, /16/],
  ['argon2 memoryCost', argon2, { memoryCost: 7167 }, /7168/, !argon2Available],
  ['argon2 saltLength', argon2, { saltLength: 8 }, /16/, !argon2Available],
  ['bcrypt rounds', bcrypt, { rounds: 9 }, /10/, !bcryptAvailable],
];

for (const [name, mod, params, floor, skip] of WEAK) {
  test(`hash() refuses weak parameters: ${name}`, { skip }, async () => {
    await assert.rejects(
      mod.hash('pw', params),
      err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT && floor.test(err.message),
    );
    const stored = await mod.hash('pw', { ...params, allowWeakParams: true });
    assert.equal(await verify('pw', stored), true);
  });
}

test('hash() accepts parameters at the floors', async () => {
  await pbkdf2.hash('pw', { iterations: 100_000 });
  await pbkdf2.hash('pw', { hash: 'sha512', iterations: 50_000 });
  await scrypt.hash('pw', { N: 1 << 14, r: 8 });
});

test('allowWeakParams must be a boolean', async () => {
  await assert.rejects(
    pbkdf2.hash('pw', { iterations: 1, allowWeakParams: 'yes' }),
    err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});
