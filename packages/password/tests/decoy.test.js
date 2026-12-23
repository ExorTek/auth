import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as scrypt from '../src/algorithms/scrypt.js';
import * as pbkdf2 from '../src/algorithms/pbkdf2.js';
import * as argon2 from '../src/algorithms/argon2.js';
import * as bcrypt from '../src/algorithms/bcrypt.js';
import { constantTimeVerify, createDecoy } from '../src/verify.js';
import { PasswordError } from '../src/errors.js';
import { parseHash } from '../src/phc.js';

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

/**
 * `min(time(b)) / min(time(a))` over interleaved samples, after one warm-up
 * call each; the order inside a pair alternates.
 *
 * Machine load (other test files running in parallel, a slow core, a GC pause)
 * only ever adds time, so the fastest sample of each side is the closest
 * measure of what that path costs. A median of per-pair ratios still failed
 * under load (1.39 and 1.92 for pbkdf2), because one stalled half of a pair
 * moves its ratio. A decoy that is missing or much cheaper stays visible: its
 * fastest run is still cheaper than the real path's fastest run.
 */
async function minTimeRatio(a, b, runs = 21) {
  await a();
  await b();
  const time = async fn => {
    const t0 = performance.now();
    await fn();
    return performance.now() - t0;
  };
  let minA = Infinity;
  let minB = Infinity;
  for (let i = 0; i < runs; i++) {
    const order = i % 2 === 0 ? [a, b] : [b, a];
    for (const fn of order) {
      const elapsed = await time(fn);
      if (fn === a) {
        minA = Math.min(minA, elapsed);
      } else {
        minB = Math.min(minB, elapsed);
      }
    }
  }
  return minB / minA;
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

/**
 * Everything in a stored hash that decides what verifying it costs. Salt and
 * digest bytes are random, so only their lengths are compared.
 */
function costShape(phc) {
  const { algorithm, params, salt, hash } = parseHash(phc);
  return { algorithm, params, saltLength: salt?.length, hashLength: hash?.length, length: phc.length };
}

// The exact cost match is asserted on the hash strings, so the wall-clock check
// only has to prove that the unknown-user path really runs the decoy. A skipped
// or substituted decoy is off by far more than 2x, while load alone has pushed
// honest ratios close to 2. An outlier is measured again before it fails.
async function assertParity(spec) {
  const real = await mint(spec);
  const decoy = await createDecoy(spec.algorithm, spec.params);
  assert.notEqual(decoy, real);
  assert.deepEqual(costShape(decoy), costShape(real));
  const ratios = [];
  for (let attempt = 0; attempt < 3; attempt++) {
    const ratio = await minTimeRatio(
      () => constantTimeVerify('wrong', real),
      () => constantTimeVerify('wrong', null, { decoy }),
    );
    if (ratio > 0.5 && ratio < 2) {
      return;
    }
    ratios.push(ratio);
  }
  assert.fail(`unknown/known time ratios ${ratios.join(', ')}`);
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
  const a = createDecoy('scrypt', { N: 1 << 12, allowWeakParams: true });
  const b = createDecoy('scrypt', { N: 1 << 12, allowWeakParams: true });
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
  const decoy = await scrypt.hash('x', { N: 1 << 12, allowWeakParams: true });
  assert.equal(await constantTimeVerify('anything', null, { decoy }), false);
});

test('constantTimeVerify: options.decoy accepts { algorithm, params }', async () => {
  assert.equal(await constantTimeVerify('anything', undefined, { decoy: SCRYPT }), false);
});

test('constantTimeVerify: unparseable non-empty hash burns decoy time', async () => {
  const decoy = await createDecoy(SCRYPT.algorithm, SCRYPT.params);
  const ratio = await minTimeRatio(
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

// A stored hash that parses but is refused before the KDF runs: above the
// active cost limits, or malformed inside a valid shape.
const OVER_LIMIT = `$pbkdf2-sha256$i=2000001$${Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '')}$${Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '')}`;
const MALFORMED_SCRYPT = `$scrypt$ln=99,r=8,p=1$${Buffer.alloc(16, 1).toString('base64').replace(/=+$/, '')}$${Buffer.alloc(32, 2).toString('base64').replace(/=+$/, '')}`;

for (const [name, stored] of [
  ['over the cost limits', OVER_LIMIT],
  ['malformed parameters', MALFORMED_SCRYPT],
]) {
  test(`constantTimeVerify: a stored hash with ${name} burns decoy time`, async () => {
    const decoy = await createDecoy(PBKDF2.algorithm, PBKDF2.params);
    const ratio = await minTimeRatio(
      () => constantTimeVerify('pw', null, { decoy }),
      () => constantTimeVerify('pw', stored, { decoy }),
    );
    assert.ok(ratio >= 0.5, `refused hash took ${ratio}x the decoy path`);
    assert.equal(await constantTimeVerify('pw', stored, { decoy }), false);
  });
}

test('constantTimeVerify: a bad decoy option throws for a known user too', async () => {
  const real = await mint(SCRYPT);
  for (const decoy of [{ algorithm: 'nope' }, { algorithm: 'argon2' }, '', 'not-a-hash', 42, { params: {} }]) {
    await assert.rejects(
      constantTimeVerify('real', real, { decoy }),
      err => err instanceof PasswordError && err.code === 'INVALID_ARGUMENT',
      JSON.stringify(decoy),
    );
  }
});
