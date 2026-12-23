import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  backupCodes,
  hashBackupCode,
  hashBackupCodes,
  verifyHashedBackupCode,
  consumeBackupCode,
  enroll,
} from '../src/index.js';
import { OtpError } from '../src/internal/errors.js';

const SECRET = 'k'.repeat(32);
const isArgErr = err => err instanceof OtpError && err.code === 'INVALID_ARGUMENT';

// Atomic single-use store: Set#delete returns true exactly once per entry,
// like SQL "DELETE … RETURNING" or Redis SREM.
function makeStore(key, hashes) {
  const sets = new Map([[key, new Set(hashes)]]);
  return {
    async remove(k, hash) {
      await Promise.resolve();
      return sets.get(k)?.delete(hash) ?? false;
    },
  };
}

test('hashBackupCode: deterministic, canonicalised, never the plaintext', () => {
  const h = hashBackupCode('abcd-efgh', SECRET);
  assert.equal(h, hashBackupCode('ABCD EFGH', SECRET));
  assert.ok(!h.includes('ABCD'));
  assert.notEqual(h, hashBackupCode('abcd-efgh', 'z'.repeat(32)));
});

test('hashBackupCode: secret shorter than 32 bytes → INVALID_ARGUMENT', () => {
  assert.throws(() => hashBackupCode('ABCD-EFGH', 'short'), isArgErr);
  assert.throws(() => hashBackupCode('ABCD-EFGH', undefined), isArgErr);
});

test('verifyHashedBackupCode: round trip over a hashed list', () => {
  const codes = backupCodes(5);
  const hashes = hashBackupCodes(codes, SECRET);
  assert.equal(hashes.length, 5);
  assert.equal(verifyHashedBackupCode(codes[3].toLowerCase(), hashes, SECRET), 3);
  assert.equal(verifyHashedBackupCode('NOPE-NOPE', hashes, SECRET), null);
  assert.equal(verifyHashedBackupCode('', hashes, SECRET), null);
});

test('verifyHashedBackupCode: wrong secret never matches', () => {
  const codes = backupCodes(3);
  const hashes = hashBackupCodes(codes, SECRET);
  assert.equal(verifyHashedBackupCode(codes[0], hashes, 'z'.repeat(32)), null);
});

test('consumeBackupCode: 20 concurrent uses of one code → exactly one wins', async () => {
  const codes = backupCodes(3);
  const store = makeStore('user:1', hashBackupCodes(codes, SECRET));
  const results = await Promise.all(
    Array.from({ length: 20 }, () => consumeBackupCode(codes[1], { store, key: 'user:1', secret: SECRET })),
  );
  assert.equal(results.filter(Boolean).length, 1);
});

test('consumeBackupCode: wrong code and wrong user are false', async () => {
  const codes = backupCodes(2);
  const store = makeStore('user:1', hashBackupCodes(codes, SECRET));
  assert.equal(await consumeBackupCode('NOPE-NOPE', { store, key: 'user:1', secret: SECRET }), false);
  assert.equal(await consumeBackupCode(codes[0], { store, key: 'user:2', secret: SECRET }), false);
  assert.equal(await consumeBackupCode(codes[0], { store, key: 'user:1', secret: SECRET }), true);
});

// Atomic deletes report how many entries went away: Redis SREM resolves 1 / 0,
// a SQL DELETE reports a row count. Those are the replies the docs point to.
test('consumeBackupCode: remove resolving a count (Redis SREM, SQL rowCount) → true only when one was deleted', async () => {
  const codes = backupCodes(2);
  const sets = new Map([['user:1', new Set(hashBackupCodes(codes, SECRET))]]);
  const store = { remove: async (k, hash) => (sets.get(k)?.delete(hash) ? 1 : 0) };
  assert.equal(await consumeBackupCode(codes[0], { store, key: 'user:1', secret: SECRET }), true);
  assert.equal(await consumeBackupCode(codes[0], { store, key: 'user:1', secret: SECRET }), false);
  assert.equal(await consumeBackupCode('NOPE-NOPE', { store, key: 'user:1', secret: SECRET }), false);
  assert.equal(sets.get('user:1').size, 1);
});

test('consumeBackupCode: 20 concurrent uses against a counting store → exactly one wins', async () => {
  const codes = backupCodes(3);
  const set = new Set(hashBackupCodes(codes, SECRET));
  const store = {
    async remove(_k, hash) {
      await Promise.resolve();
      return set.delete(hash) ? 1 : 0;
    },
  };
  const results = await Promise.all(
    Array.from({ length: 20 }, () => consumeBackupCode(codes[2], { store, key: 'user:1', secret: SECRET })),
  );
  assert.equal(results.filter(Boolean).length, 1);
});

test('consumeBackupCode: a remove reply that is neither a boolean nor a count → INVALID_ARGUMENT', async () => {
  const [code] = backupCodes(1);
  for (const reply of [undefined, null, 'OK', '1', [], { rowCount: 1 }, -1, 1.5, Number.NaN]) {
    const store = { remove: async () => reply };
    await assert.rejects(
      consumeBackupCode(code, { store, key: 'user:1', secret: SECRET }),
      isArgErr,
      `reply ${JSON.stringify(reply)}`,
    );
  }
});

test('consumeBackupCode: store without remove → INVALID_ARGUMENT', async () => {
  await assert.rejects(consumeBackupCode('ABCD-EFGH', { store: {}, key: 'u', secret: SECRET }), isArgErr);
});

test('enroll: backupCodeSecret adds backupCodeHashes, otherwise shape is unchanged', () => {
  const plain = enroll({ label: 'a@b.c' });
  assert.equal(plain.backupCodeHashes, undefined);
  const hashed = enroll({ label: 'a@b.c', backupCodeSecret: SECRET });
  assert.equal(hashed.backupCodes.length, 10);
  assert.deepEqual(hashed.backupCodeHashes, hashBackupCodes(hashed.backupCodes, SECRET));
});
