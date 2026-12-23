import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { create, verify, revoke, introspectionHandler, revocationHandler } from '../src/index.js';
import { memoryStore } from '../src/stores/memory.js';
import { OpaqueError, ErrorCode } from '../src/errors.js';

const isInvalidArgument = err =>
  err instanceof OpaqueError && err.code === ErrorCode.INVALID_ARGUMENT && /hashAlgo/.test(err.message);

describe('hashAlgo — SHA-2 only', () => {
  for (const hashAlgo of ['md5', 'sha1', 'sha224', 'toString', '']) {
    test(`${JSON.stringify(hashAlgo)} is refused everywhere`, async () => {
      const store = memoryStore();
      await assert.rejects(create({ format: 'hex', store, expiresIn: '1h', hashAlgo }), isInvalidArgument);
      assert.equal(store._size(), 0);
      await assert.rejects(verify('a'.repeat(64), { store, hashAlgo }), isInvalidArgument);
      await assert.rejects(revoke('a'.repeat(64), { store, hashAlgo }), isInvalidArgument);
      assert.throws(() => introspectionHandler({ store, hashAlgo, authorize: () => true }), isInvalidArgument);
      assert.throws(() => revocationHandler({ store, hashAlgo }), isInvalidArgument);
      store.stop();
    });
  }

  for (const hashAlgo of ['sha256', 'sha384', 'sha512']) {
    test(`${hashAlgo} round-trips`, async () => {
      const store = memoryStore();
      const { token, hash } = await create({ format: 'hex', store, expiresIn: '1h', hashAlgo });
      assert.equal(hash.length > 0, true);
      assert.equal((await verify(token, { store, hashAlgo })).valid, true);
      assert.equal(await revoke(token, { store, hashAlgo }), true);
      store.stop();
    });
  }
});
