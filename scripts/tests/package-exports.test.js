/**
 * Every published package exports `./package.json`, so tools can read its
 * version and metadata: with an `exports` map, anything not listed throws
 * `ERR_PACKAGE_PATH_NOT_EXPORTED`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';

const packagesDir = new URL('../../packages/', import.meta.url);

for (const name of readdirSync(packagesDir)) {
  const pkg = JSON.parse(readFileSync(new URL(`${name}/package.json`, packagesDir), 'utf8'));
  if (pkg.private) {
    continue;
  }
  test(`${pkg.name} exports ./package.json`, () => {
    assert.equal(pkg.exports['./package.json'], './package.json');
  });
}
