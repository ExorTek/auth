import { test } from 'node:test';
import assert from 'node:assert/strict';
import { constantTimeVerify, createDecoy } from '../src/verify.js';

// Own file: the warning is emitted once per process.
const b64 = (n, fill) => Buffer.alloc(n, fill).toString('base64').replace(/=+$/, '');
const OVER_LIMIT = `$pbkdf2-sha256$i=2000001$${b64(16, 1)}$${b64(32, 2)}`;
const PBKDF2 = { algorithm: 'pbkdf2-sha256', params: { iterations: 200_000 } };

test('constantTimeVerify: a hash over the limits emits one EXORTEK_PASSWORD_OVER_LIMIT warning', async () => {
  const warnings = [];
  const onWarning = w => warnings.push(w);
  process.on('warning', onWarning);
  try {
    const decoy = await createDecoy(PBKDF2.algorithm, PBKDF2.params);
    await constantTimeVerify('a', OVER_LIMIT, { decoy });
    await constantTimeVerify('b', OVER_LIMIT, { decoy });
    await new Promise(r => setImmediate(r));
  } finally {
    process.off('warning', onWarning);
  }
  const ours = warnings.filter(w => w.code === 'EXORTEK_PASSWORD_OVER_LIMIT');
  assert.equal(ours.length, 1);
  assert.match(ours[0].message, /pbkdf2Sha256Iterations/);
});
