/**
 * Repository documents restate facts that live in package.json files: the
 * peers each package needs, the sibling packages it depends on, the scripts a
 * contributor runs. A hand-kept copy drifts the moment a manifest changes, so
 * each copy is checked against its source here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const read = path => readFileSync(join(root, path), 'utf8');

test('the site does not call the packages zero-dependency', () => {
  const files = [];
  const walk = dir => {
    for (const entry of readdirSync(join(root, dir))) {
      const path = `${dir}/${entry}`;
      if (statSync(join(root, path)).isDirectory()) walk(path);
      else if (/\.(jsx?|mjs)$/.test(entry)) files.push(path);
    }
  };
  walk('web/app');
  for (const file of files) {
    assert.doesNotMatch(read(file), /zero-dependency/i, file);
  }
  assert.doesNotMatch(read('web/content/index.mdx'), /<h3>Zero-dependency/, 'web/content/index.mdx');
});
