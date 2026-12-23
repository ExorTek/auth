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

const manifests = readdirSync(join(root, 'packages'))
  .map(dir => JSON.parse(read(`packages/${dir}/package.json`)))
  .filter(pkg => !pkg.private);
const short = name => name.replace('@exortek/', '');
/** Packages whose peerDependencies include any of the given peers. */
function packagesPeeringOn(peers) {
  return manifests
    .filter(pkg => peers.some(peer => peer in (pkg.peerDependencies ?? {})))
    .map(pkg => short(pkg.name))
    .sort();
}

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

test('README peer table names the real peers and the packages that declare them', () => {
  const rows = new Map();
  for (const line of read('README.md').split('\n')) {
    const cells = line.split('|').map(cell => cell.trim());
    if (cells.length < 5 || !cells[1].startsWith('`')) continue;
    rows.set(
      cells[1],
      cells[3]
        .split('·')
        .map(name => name.trim())
        .sort(),
    );
  }
  const expected = [
    ['`ioredis` **or** `redis`', ['ioredis', 'redis']],
    ['`express` **or** `fastify`', ['express', 'fastify']],
    ['`argon2` / `bcryptjs`', ['argon2', 'bcryptjs']],
    ['`@fastify/cookie`', ['@fastify/cookie']],
  ];
  for (const [row, peers] of expected) {
    assert.ok(rows.has(row), `README.md has no peer row ${row}`);
    assert.deepEqual(rows.get(row), packagesPeeringOn(peers), row);
  }
});
