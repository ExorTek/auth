/**
 * The duplication gate compares clone counts per file pair with the committed
 * baseline, so one new clone fails it however large the codebase is.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compare, countPairs, pairKey } from '../duplication.mjs';

const clone = (a, b) => ({ firstFile: { name: a }, secondFile: { name: b } });

test('clones are counted per unordered file pair', () => {
  const counts = countPairs({ duplicates: [clone('b.js', 'a.js'), clone('a.js', 'b.js'), clone('c.js', 'c.js')] });
  assert.deepEqual(counts, { 'a.js <> b.js': 2, 'c.js <> c.js': 1 });
  assert.equal(pairKey('b.js', 'a.js'), 'a.js <> b.js');
});

test('a clone between a new pair of files fails', () => {
  const { added } = compare({ 'a.js <> b.js': 1 }, { 'a.js <> b.js': 1, 'a.js <> c.js': 1 });
  assert.deepEqual(added, ['a.js <> c.js (1, baseline 0)']);
});

test('a second clone between a baselined pair fails', () => {
  const { added } = compare({ 'a.js <> b.js': 1 }, { 'a.js <> b.js': 2 });
  assert.deepEqual(added, ['a.js <> b.js (2, baseline 1)']);
});

test('removing a clone passes and is reported', () => {
  assert.deepEqual(compare({ 'a.js <> b.js': 1 }, {}), { added: [], gone: ['a.js <> b.js (0, baseline 1)'] });
});

test('the committed baseline has the shape the gate reads', () => {
  const baseline = JSON.parse(readFileSync(new URL('../../.jscpd-baseline.json', import.meta.url), 'utf8'));
  for (const [key, count] of Object.entries(baseline)) {
    assert.match(key, /^\S+ <> \S+$/, key);
    assert.ok(Number.isInteger(count) && count > 0, key);
  }
});
