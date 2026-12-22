import { test } from 'node:test';
import assert from 'node:assert/strict';

import * as stores from '../../src/stores/index.js';
import { memoryStore, customStore } from '../../src/index.js';
import { redisStore } from '../../src/stores/redis.js';

test('./stores collects the three store factories, like the other packages', () => {
  assert.equal(stores.memoryStore, memoryStore);
  assert.equal(stores.customStore, customStore);
  assert.equal(stores.redisStore, redisStore);
});
