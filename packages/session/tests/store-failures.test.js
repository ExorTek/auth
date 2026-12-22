import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createSessionManager, memoryStore, SessionError, ErrorCode } from '../src/index.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const METHODS = [
  'get',
  'put',
  'update',
  'revoke',
  'consume',
  'revokeAllForUser',
  'revokeAllExcept',
  'listByUser',
  'countActive',
];
const secret = 'thirty-two-byte-secret-for-session-tests';
const config = { secret, ttl: '7d', idleTtl: '30m' };

function isStoreError(err) {
  assert.ok(err instanceof SessionError, `got ${err.name}: ${err.message}`);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

test('every manager call reports a custom store outage as STORE_ERROR', async () => {
  const healthy = memoryStore();
  const issued = await createSessionManager({ ...config, store: healthy }).issue({ userId: 'u1' });
  healthy._stop();
  const req = () => ({ headers: { cookie: `__Host-sid=${encodeURIComponent(issued.token)}` } });

  const store = Object.fromEntries(METHODS.map(name => [name, down]));
  const sessions = createSessionManager({ ...config, store, concurrentLimit: 2 });
  assert.equal(sessions.store, store);

  await assert.rejects(sessions.issue({ userId: 'u1' }), isStoreError);
  await assert.rejects(sessions.verify(req()), isStoreError);
  await assert.rejects(sessions.touch('sid'), isStoreError);
  await assert.rejects(sessions.revoke(req()), isStoreError);
  await assert.rejects(sessions.revokeById('sid'), isStoreError);
  await assert.rejects(sessions.revokeAllForUser('u1'), isStoreError);
  await assert.rejects(sessions.listActive('u1'), isStoreError);
});

test('a class-based store keeps its `this` through the manager', async () => {
  class Store {
    records = new Map();
    async put(record) {
      this.records.set(record.sid, record);
    }
    async get(sid) {
      return this.records.get(sid) ?? null;
    }
  }
  const sessions = createSessionManager({ ...config, store: new Store() });
  const { token } = await sessions.issue({ userId: 'u1' });
  const session = await sessions.verify({ headers: { cookie: `__Host-sid=${encodeURIComponent(token)}` } });
  assert.equal(session.userId, 'u1');
});
