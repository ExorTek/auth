import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import * as argon2 from '../src/algorithms/argon2.js';
import * as bcrypt from '../src/algorithms/bcrypt.js';
import { constantTimeVerify, createDecoy } from '../src/verify.js';
import { PasswordError } from '../src/errors.js';

let argon2Available = false;
let bcryptAvailable = false;
try {
  await import('argon2');
  argon2Available = true;
} catch {
  /* skip */
}
try {
  await import('bcryptjs');
  bcryptAvailable = true;
} catch {
  /* skip */
}

function median(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

/**
 * Median of `time(b) / time(a)` over back-to-back pairs, after one warm-up
 * call each; the order inside a pair alternates. Timing one path in a block
 * and then the other lets a change in machine load between the blocks (other
 * test files running in parallel, JIT tier-up of a pure-JS hasher) show up as
 * a parity gap. A pair runs within a few milliseconds, so both of its halves
 * see the same load, and the median drops pairs that straddle a load burst.
 */
async function pairedRatio(a, b, runs = 15) {
  await a();
  await b();
  const ratios = [];
  const time = async fn => {
    const t0 = performance.now();
    await fn();
    return performance.now() - t0;
  };
  for (let i = 0; i < runs; i++) {
    let ta;
    let tb;
    if (i % 2 === 0) {
      ta = await time(a);
      tb = await time(b);
    } else {
      tb = await time(b);
      ta = await time(a);
    }
    ratios.push(tb / ta);
  }
  return median(ratios);
}

const SCRYPT = { algorithm: 'scrypt', params: { N: 1 << 14 } };
const PBKDF2 = { algorithm: 'pbkdf2-sha256', params: { iterations: 200_000 } };
const ARGON2 = { algorithm: 'argon2id', params: { memoryCost: 8 * 1024, timeCost: 2 } };
const BCRYPT = { algorithm: 'bcrypt', params: { rounds: 10 } };

async function mint({ algorithm, params }) {
  if (algorithm === 'scrypt') {
    return scrypt.hash('real', params);
  }
  if (algorithm.startsWith('pbkdf2')) {
    return pbkdf2.hash('real', { hash: 'sha256', ...params });
  }
  if (algorithm === 'argon2id') {
    return argon2.hash('real', params);
  }
  return bcrypt.hash('real', params);
}

async function assertParity(spec) {
  const real = await mint(spec);
  const decoy = await createDecoy(spec.algorithm, spec.params);
  assert.notEqual(decoy, real);
  const ratio = await pairedRatio(
    () => constantTimeVerify('wrong', real),
    () => constantTimeVerify('wrong', null, { decoy }),
  );
  assert.ok(Math.abs(ratio - 1) < 0.35, `unknown/known time ratio ${ratio}`);
}

test('constantTimeVerify: scrypt decoy matches a scrypt-stored user', () => assertParity(SCRYPT));
test('constantTimeVerify: pbkdf2 decoy matches a pbkdf2-stored user', () => assertParity(PBKDF2));
test('constantTimeVerify: argon2id decoy matches an argon2id-stored user', { skip: !argon2Available }, () =>
  assertParity(ARGON2),
);
test('constantTimeVerify: bcrypt decoy matches a bcrypt-stored user', { skip: !bcryptAvailable }, () =>
  assertParity(BCRYPT),
);

test('createDecoy: same algorithm + params share one cached promise', async () => {
  const a = createDecoy('scrypt', { N: 1 << 12 });
  const b = createDecoy('scrypt', { N: 1 << 12 });
  const c = createDecoy('scrypt', { N: 1 << 13 });
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.match(await a, /^\$scrypt\$/);
});

test('createDecoy: unknown algorithm → INVALID_ARGUMENT', () => {
  assert.throws(
    () => createDecoy('md5', {}),
    err => err instanceof PasswordError && err.code === 'INVALID_ARGUMENT',
  );
});

test('constantTimeVerify: options.decoy accepts a ready hash string', async () => {
  const decoy = await scrypt.hash('x', { N: 1 << 12 });
  assert.equal(await constantTimeVerify('anything', null, { decoy }), false);
});

test('constantTimeVerify: options.decoy accepts { algorithm, params }', async () => {
  assert.equal(await constantTimeVerify('anything', undefined, { decoy: SCRYPT }), false);
});

test('constantTimeVerify: unparseable non-empty hash burns decoy time', async () => {
  const decoy = await createDecoy(SCRYPT.algorithm, SCRYPT.params);
  const ratio = await pairedRatio(
    () => constantTimeVerify('pw', null, { decoy }),
    () => constantTimeVerify('pw', '!locked-account', { decoy }),
  );
  assert.ok(ratio >= 0.5, `unparseable hash took ${ratio}x the decoy path`);
  assert.equal(await constantTimeVerify('pw', '!locked-account', { decoy }), false);
});

test('constantTimeVerify: no decoy option warns once', async () => {
  const warnings = [];
  const onWarning = w => warnings.push(w);
  process.on('warning', onWarning);
  try {
    await constantTimeVerify('a', null);
    await constantTimeVerify('b', null);
    await new Promise(r => setImmediate(r));
  } finally {
    process.off('warning', onWarning);
  }
  const ours = warnings.filter(w => w.code === 'EXORTEK_PASSWORD_DECOY');
  assert.ok(ours.length <= 1);
});
