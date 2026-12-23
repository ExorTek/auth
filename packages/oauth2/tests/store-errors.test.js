import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createRedisAuthCodeStore,
  createRedisDeviceStore,
  createRedisParStore,
  createRedisRefreshStore,
  createRedisReplayStore,
  createRedisRevocationStore,
} from '../src/server/index.js';
import {
  createAttemptStore,
  createAuthCodeStore,
  createDeviceStore,
  createParStore,
  createRevocationStore,
} from '../src/server/stores.js';
import { OAuth2Error } from '../src/internal/errors.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = {
  isOpen: true,
  eval: down,
  get: down,
  set: down,
  del: down,
  sadd: down,
  srem: down,
  smembers: down,
  mget: down,
};

function isStoreError(err) {
  assert.ok(err instanceof OAuth2Error);
  assert.equal(err.code, 'STORE_ERROR');
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

test('replay store: an EVAL failure is STORE_ERROR', async () => {
  await assert.rejects(createRedisReplayStore(client).incr('k', 1000), isStoreError);
});

test('refresh store: a driver failure is STORE_ERROR', async () => {
  await assert.rejects(createRedisRefreshStore(client).get('t'), isStoreError);
  await assert.rejects(createRedisRefreshStore(client).rotate('t', { token: 'n' }), isStoreError);
});

test('a bad client is INVALID_ARGUMENT', () => {
  assert.throws(() => createRedisReplayStore({}), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => createRedisRefreshStore({}), { code: 'INVALID_ARGUMENT' });
});

const singleUse = [
  ['auth code store', createRedisAuthCodeStore],
  ['PAR store', createRedisParStore],
];

for (const [name, create] of singleUse) {
  test(`${name}: a driver failure is STORE_ERROR`, async () => {
    const store = create(client);
    await assert.rejects(store.save('k', {}, 1000), isStoreError);
    await assert.rejects(store.consume('k'), isStoreError);
    await assert.rejects(store.peek('k'), isStoreError);
    await assert.rejects(store.redeem('k'), isStoreError);
  });

  test(`${name}: native GETDEL, PTTL and claim failures are STORE_ERROR`, async () => {
    const found = async () => '{}';
    await assert.rejects(create({ ...client, getdel: down }).consume('k'), isStoreError);
    await assert.rejects(create({ ...client, getDel: down }).consume('k'), isStoreError);
    await assert.rejects(create({ ...client, get: found, pttl: down }).redeem('k'), isStoreError);
    await assert.rejects(create({ ...client, get: found }).redeem('k'), isStoreError);
  });
}

test('device store: a driver failure is STORE_ERROR', async () => {
  const store = createRedisDeviceStore(client);
  await assert.rejects(store.save({ deviceCode: 'd', userCode: 'u' }, 1000), isStoreError);
  await assert.rejects(store.getByDeviceCode('d'), isStoreError);
  await assert.rejects(store.getByUserCode('u'), isStoreError);
  await assert.rejects(store.update('d', { status: 'approved' }), isStoreError);
  await assert.rejects(store.delete('d'), isStoreError);
  await assert.rejects(store.redeem('d'), isStoreError);
});

test('device store: a failing write after a successful read is STORE_ERROR', async () => {
  const get = async key => (key.endsWith(':polled') ? null : '{"status":"approved","userCode":"u"}');
  const store = createRedisDeviceStore({ ...client, get });
  await assert.rejects(store.update('d', { status: 'denied' }), isStoreError);
  await assert.rejects(store.update('d', { lastPolledAt: 1 }), isStoreError);
  await assert.rejects(store.delete('d'), isStoreError);
  await assert.rejects(store.redeem('d'), isStoreError);
});

test('revocation store: a driver failure is STORE_ERROR', async () => {
  const store = createRedisRevocationStore(client);
  await assert.rejects(store.revoke('k', 1000), isStoreError);
  await assert.rejects(store.isRevoked('k'), isStoreError);
});

test('memory stores: a bad maxKeys is INVALID_ARGUMENT', () => {
  for (const create of [
    createAttemptStore,
    createAuthCodeStore,
    createParStore,
    createDeviceStore,
    createRevocationStore,
  ]) {
    assert.throws(
      () => create({ maxKeys: 0 }),
      err => err instanceof OAuth2Error && err.code === 'INVALID_ARGUMENT',
    );
  }
});
