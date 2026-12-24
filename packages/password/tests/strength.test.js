import { test } from 'node:test';
import assert from 'node:assert/strict';
import { strength } from '../src/strength.js';

test('empty / non-string → score 0', () => {
  assert.equal(strength('').score, 0);
  assert.equal(strength(null).score, 0);
  assert.equal(strength(42).score, 0);
});

test('short single-class → low score', () => {
  const r = strength('abc');
  assert.equal(r.score, 0);
  assert.ok(r.weaknesses.includes('too-short'));
  assert.ok(r.weaknesses.includes('single-class'));
});

test('single-class 12 chars → still flagged', () => {
  const r = strength('abcdefghijkl');
  assert.ok(r.weaknesses.includes('single-class'));
  assert.ok(r.weaknesses.includes('sequential'));
});

test('mixed-class high-entropy → high score', () => {
  const r = strength('Kj9#mLp$vXn2!wQeR8@zY4');
  assert.ok(r.score >= 3, `expected ≥ 3, got ${r.score}`);
  assert.ok(!r.weaknesses.includes('single-class'));
});

test('repetition detected', () => {
  const r = strength('aaaaBcdE1!');
  assert.ok(r.weaknesses.includes('repetition'));
});

test('sequential ascending run detected', () => {
  const r = strength('abcd1234!!');
  assert.ok(r.weaknesses.includes('sequential'));
});

test('sequential descending run detected', () => {
  const r = strength('9876wxyz!!');
  assert.ok(r.weaknesses.includes('sequential'));
});

test('userInfo substring flagged', () => {
  const r = strength('myEmail1234!', { userInfo: ['email'] });
  assert.ok(r.weaknesses.includes('contains-user-info'));
});

test('userInfo substring < 3 chars ignored while longer entries are still checked', () => {
  const r = strength('ab!Correct1', { userInfo: ['', 'a', 'ab'] });
  assert.ok(!r.weaknesses.includes('contains-user-info'));
  const mixed = strength('xx-alice-morning-9', { userInfo: ['', 'a', 'ab', 'alice'] });
  assert.ok(mixed.weaknesses.includes('contains-user-info'));
});

test('entropyBits is a number', () => {
  const r = strength('SomeReasonableP@ss1');
  assert.equal(typeof r.entropyBits, 'number');
  assert.ok(r.entropyBits > 0);
});

test('lengthAfterNormalize is NFKC length', () => {
  // 'ﬁ' (U+FB01, ligature) NFKC → 'fi' (2 chars)
  const r = strength('paﬁ' + 'xxxxxxxx');
  assert.equal(r.lengthAfterNormalize, 12);
});

test('common password → lowest bucket, ignoring case', () => {
  for (const pw of ['password', 'PassWord', 'trustno1', 'iloveyou']) {
    const r = strength(pw);
    assert.equal(r.score, 0, pw);
    assert.ok(r.weaknesses.includes('common-password'), pw);
    assert.ok(r.entropyBits < 15, pw);
  }
});

test('l33t spelling of a common password is caught', () => {
  // '1' stands for 'i' in the first two and for 'l' in the last one.
  for (const pw of ['P@ssw0rd', '$up3rm4n', '1l0v3y0u', 'i1ov3you', 'ba5eba11']) {
    const r = strength(pw);
    assert.equal(r.score, 0, pw);
    assert.ok(r.weaknesses.includes('common-password-substitution'), pw);
  }
});

test('common word + year, digits or symbols is caught', () => {
  for (const pw of ['summer2024', 'Summer1999', 'monkey!!', 'dragon#2031', 'P@ssw0rd2024', 'sunshine_77']) {
    const r = strength(pw);
    assert.ok(r.score <= 1, `${pw} scored ${r.score}`);
    assert.ok(r.weaknesses.includes('common-password-suffix'), pw);
  }
});

test('a long random suffix keeps its own entropy', () => {
  const r = strength('love#8$2!9&4@7%3*5^6');
  assert.ok(r.score >= 3, `got ${r.score}`);
});

test('keyboard walks and sequences score low', () => {
  for (const pw of ['qwertyuiop', '1qaz2wsx', '123456789', 'abcdef', 'poiuytrewq', '4rfv5tgb6yhn', 'fedcbazyxwvu']) {
    const r = strength(pw);
    assert.ok(r.score <= 1, `${pw} scored ${r.score}`);
  }
  for (const pw of ['4rfv5tgb6yhn', 'mnbvcxz;lkjhg', '0987poiu']) {
    assert.ok(strength(pw).weaknesses.includes('keyboard-walk'), pw);
  }
});

test('repeated characters and blocks score low', () => {
  for (const pw of ['aaaaaaaa', 'abcabcabc', 'Xk9!Xk9!Xk9!Xk9!', 'zqzqzqzqzq']) {
    const r = strength(pw);
    assert.ok(r.score <= 1, `${pw} scored ${r.score}`);
    assert.ok(r.weaknesses.includes('repetition'), pw);
  }
});

test('random 16-character passwords still score high', () => {
  for (const pw of ['t7#Vq2!mZx9@Lp4&', 'Hn3$wK8^rB1*uY6?', 'c8Gm%2dRf!7Qs#5J']) {
    const r = strength(pw);
    assert.equal(r.score, 3, pw);
    assert.deepEqual(r.weaknesses, [], pw);
  }
});

test('very long input is scored quickly', () => {
  const started = performance.now();
  strength('1'.repeat(100_000) + 'a' + '!'.repeat(100_000));
  assert.ok(performance.now() - started < 1000);
});

test('input longer than hash() accepts is reported too-long without a scan', () => {
  const started = performance.now();
  const r = strength('a'.repeat(1e6));
  assert.ok(performance.now() - started < 5, `took ${performance.now() - started}ms`);
  assert.deepEqual(r, { score: 0, entropyBits: 0, weaknesses: ['too-long'], lengthAfterNormalize: 1e6 });
  assert.equal(strength('a'.repeat(1024)).weaknesses.includes('too-long'), false);
});

test('userInfo is matched through l33t spellings', () => {
  assert.ok(strength('xx-4l1c3-morning-9', { userInfo: ['alice'] }).weaknesses.includes('contains-user-info'));
});
