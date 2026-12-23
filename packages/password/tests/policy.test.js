import { test } from 'node:test';
import assert from 'node:assert/strict';
import { policy, assertPolicy } from '../src/policy.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

test('policy: default rule (minLength=12) — pass', () => {
  const r = policy('SomeReasonableP@ss1');
  assert.equal(r.valid, true);
  assert.deepEqual(r.violations, []);
});

test('policy: too-short flagged', () => {
  const r = policy('short');
  assert.equal(r.valid, false);
  assert.ok(r.violations.includes('too-short'));
});

test('policy: too-long flagged', () => {
  const r = policy('a'.repeat(2000));
  assert.ok(r.violations.includes('too-long'));
});

test('policy: requireClasses', () => {
  const r = policy('onlylowercase', { requireClasses: ['upper'] });
  assert.ok(r.violations.includes('missing-class'));
});

test('policy: denyList substring', () => {
  const r = policy('acme-company-pass1', { denyList: ['acme'] });
  assert.ok(r.violations.includes('in-deny-list'));
});

test('policy: userInfo substring', () => {
  const r = policy('bob-morning-1234', { userInfo: ['bob'] });
  assert.ok(r.violations.includes('contains-user-info'));
});

test('policy: requireMinScore calls strength() and populates result.strength', () => {
  const r = policy('aa', { requireMinScore: 3 });
  assert.ok(r.violations.includes('below-min-strength'));
  assert.ok(r.strength);
  assert.equal(typeof r.strength.score, 'number');
});

test('policy: requireMinScore not set → no strength probe', () => {
  const r = policy('good enough password 12');
  assert.equal(r.strength, undefined);
});

test('policy: non-string input → invalid', () => {
  const r = policy(42);
  assert.equal(r.valid, false);
});

test('assertPolicy: throws with details on violation', () => {
  assert.throws(
    () => assertPolicy('short'),
    err =>
      err instanceof PasswordError &&
      err.code === ErrorCode.POLICY_VIOLATION &&
      Array.isArray(err.details?.violations) &&
      err.details.violations.includes('too-short'),
  );
});

test('assertPolicy: passes silently on valid password', () => {
  assert.doesNotThrow(() => assertPolicy('SomeReasonableP@ss1'));
});

test('policy: whitespace-only passwords are flagged', () => {
  const r = policy(' '.repeat(12));
  assert.equal(r.valid, false);
  assert.ok(r.violations.includes('whitespace-only'));
  assert.ok(
    r.violations.includes('whitespace-only') && !policy('a  b  c  d  e  f').violations.includes('whitespace-only'),
  );
});

test('policy: control characters (NUL, newline, tab) are flagged', () => {
  for (const pw of ['abcdefgh\u0000ijkl', 'abcdefgh\nijkl', 'abcdefgh\tijkl', 'abcdefgh\u007fijkl']) {
    const r = policy(pw);
    assert.ok(r.violations.includes('control-characters'), JSON.stringify(pw));
    assert.equal(r.valid, false);
  }
  assert.equal(policy('plain printable passphrase').violations.includes('control-characters'), false);
});

test('policy: maxLength is measured in UTF-8 bytes, matching what hash() accepts', () => {
  // 1024 two-byte characters pass a character count of 1024 but are 2048 bytes.
  const wide = 'é'.repeat(1024);
  assert.ok(policy(wide).violations.includes('too-long'));
  assert.equal(policy('é'.repeat(512)).violations.includes('too-long'), false);
  assert.ok(policy('é'.repeat(20), { maxLength: 30 }).violations.includes('too-long'));
});

test('policy: anything policy() accepts, hash() accepts', async () => {
  const { pbkdf2 } = await import('../src/index.js');
  for (const pw of ['é'.repeat(512), 'correct horse battery staple']) {
    assert.equal(policy(pw).valid, true);
    await assert.doesNotReject(pbkdf2.hash(pw, { iterations: 1000 }));
  }
});

test('policy: oversized input stops at too-long without normalising or scoring', () => {
  const started = performance.now();
  const r = policy('a'.repeat(1e6), { requireMinScore: 3, userInfo: ['alice'], denyList: ['acme'] });
  assert.ok(performance.now() - started < 5, `took ${performance.now() - started}ms`);
  assert.deepEqual(r, { valid: false, violations: ['too-long'] });
});

test('policy: too-long skips the strength estimate', () => {
  const r = policy('Xy7!'.repeat(300), { requireMinScore: 3 });
  assert.deepEqual(r.violations, ['too-long']);
  assert.equal(r.strength, undefined);
});
