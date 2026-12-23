/**
 * Live-Redis check of the backup-code store the docs describe: a Redis set
 * per user, spent with SREM. Run against both supported clients. Skipped
 * unless REDIS_URL is set.
 *
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://localhost:6379 node --test \
 *     packages/otp/tests/backup-hashed.redis.integration.test.js
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '@exortek/shared/test-helpers/redis-drivers';

import { backupCodes, consumeBackupCode, hashBackupCodes } from '../src/index.js';

const SECRET = 'k'.repeat(32);

forEachRedisDriver('otp backup codes over Redis SREM', ({ test, client, ns, raw, driver }) => {
  test('a valid code is spent once and accepted once', async () => {
    const c = client();
    const key = ns('backup:user-1');
    const codes = backupCodes(2);
    await raw.sadd(key, ...hashBackupCodes(codes, SECRET));
    const store = {
      remove: (k, hash) => (driver === 'ioredis' ? c.srem(k, hash) : c.sRem(k, hash)),
    };

    assert.equal(await consumeBackupCode(codes[0], { store, key, secret: SECRET }), true);
    assert.equal(await consumeBackupCode(codes[0], { store, key, secret: SECRET }), false);
    assert.equal((await raw.smembers(key)).length, 1);
  });
});
