/**
 * SECURITY.md names the supported major of every published package. The table
 * is generated from packages/*\/package.json; a version bump that skips the
 * generator would leave users reading a support promise for a line that is
 * no longer current.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { publishedPackages, renderTable, updatedSecurityMd } from '../security-table.mjs';

const securityMd = readFileSync(new URL('../../SECURITY.md', import.meta.url), 'utf8');

test('SECURITY.md table matches packages/*/package.json', () => {
  assert.equal(updatedSecurityMd(securityMd), securityMd, 'run node scripts/security-table.mjs');
});

test('every published package has a row with its current major', () => {
  for (const { name, major } of publishedPackages()) {
    assert.match(securityMd, new RegExp(`\\| \`${name}\` +\\| \`${major}\\.x\` — current`), name);
  }
});

test('the generator refuses a document without markers', () => {
  assert.throws(() => updatedSecurityMd('# no table'), /markers/);
  assert.ok(renderTable().startsWith('<!-- supported-versions:start -->'));
});
