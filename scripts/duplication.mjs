#!/usr/bin/env node
// Duplication gate. Runs jscpd over packages/ (settings in .jscpd.json) and
// compares the clones it finds with the committed .jscpd-baseline.json: it
// fails when a pair of files has more clones than the baseline allows. A
// percentage threshold would let new clones in as the codebase grows, and fail
// when unrelated code is deleted.
//
//   node scripts/duplication.mjs            # check (yarn duplication)
//   node scripts/duplication.mjs --update   # rewrite the baseline
//
// Only update the baseline for a clone you mean to keep; otherwise move the
// code into @exortek/shared.

import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const BASELINE = join(ROOT, '.jscpd-baseline.json');

/** The key of a clone: its two files, sorted, joined by ` <> `. */
export const pairKey = (a, b) => [a, b].sort().join(' <> ');

/**
 * Count clones per file pair in a jscpd JSON report.
 *
 * @param {{ duplicates: { firstFile: { name: string }, secondFile: { name: string } }[] }} report
 * @returns {Record<string, number>} sorted by key
 */
export function countPairs(report) {
  /** @type {Record<string, number>} */
  const counts = {};
  for (const { firstFile, secondFile } of report.duplicates) {
    const key = pairKey(firstFile.name, secondFile.name);
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(counts).sort(([a], [b]) => a.localeCompare(b)));
}

/**
 * Compare the current clone counts with the baseline.
 *
 * @param {Record<string, number>} baseline
 * @param {Record<string, number>} current
 * @returns {{ added: string[], gone: string[] }} `added`: pairs over their
 *   baseline count (fail); `gone`: baseline pairs with fewer clones now (the
 *   baseline can be tightened)
 */
export function compare(baseline, current) {
  const added = Object.entries(current)
    .filter(([key, count]) => count > (baseline[key] ?? 0))
    .map(([key, count]) => `${key} (${count}, baseline ${baseline[key] ?? 0})`);
  const gone = Object.entries(baseline)
    .filter(([key, count]) => (current[key] ?? 0) < count)
    .map(([key, count]) => `${key} (${current[key] ?? 0}, baseline ${count})`);
  return { added, gone };
}

function runJscpd() {
  const require = createRequire(import.meta.url);
  const pkgPath = require.resolve('jscpd/package.json');
  const bin = join(dirname(pkgPath), JSON.parse(readFileSync(pkgPath, 'utf8')).bin.jscpd);
  const out = mkdtempSync(join(tmpdir(), 'jscpd-'));
  try {
    execFileSync(process.execPath, [bin, 'packages', '--reporters', 'json', '--output', out, '--silent'], {
      cwd: ROOT,
      stdio: ['ignore', 'ignore', 'inherit'],
    });
    return JSON.parse(readFileSync(join(out, 'jscpd-report.json'), 'utf8'));
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const report = runJscpd();
  const current = countPairs(report);
  if (process.argv.includes('--update')) {
    writeFileSync(BASELINE, `${JSON.stringify(current, null, 2)}\n`);
    console.log(`.jscpd-baseline.json: ${Object.keys(current).length} file pairs`);
  } else {
    const baseline = JSON.parse(readFileSync(BASELINE, 'utf8'));
    const { added, gone } = compare(baseline, current);
    if (gone.length > 0) {
      console.log(`Fewer clones than the baseline; tighten it with node scripts/duplication.mjs --update:`);
      for (const line of gone) console.log(`  ${line}`);
    }
    if (added.length > 0) {
      console.error('New duplicated code (move it into @exortek/shared, or see scripts/duplication.mjs):');
      for (const line of added) console.error(`  ${line}`);
      for (const clone of report.duplicates) {
        const { firstFile: a, secondFile: b } = clone;
        const key = pairKey(a.name, b.name);
        if (current[key] <= (baseline[key] ?? 0)) continue;
        console.error(`    ${a.name}:${a.start}-${a.end} = ${b.name}:${b.start}-${b.end} (${clone.lines} lines)`);
      }
      process.exit(1);
    }
    console.log(`Duplication: ${report.duplicates.length} clones, none beyond the baseline.`);
  }
}
