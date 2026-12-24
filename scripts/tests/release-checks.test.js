/**
 * The release workflow's guards: `check-dist.mjs` before the publish (every
 * file a manifest points at exists) and `check-published.mjs` after it (every
 * package reached the registry). Uses the built `dist/` (run `yarn build` first).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { missingTargets } from '../check-dist.mjs';
import { publishedPackages, unpublished } from '../check-published.mjs';

const packagesDir = fileURLToPath(new URL('../../packages/', import.meta.url));

test('every manifest target of every published package exists after the build', () => {
  assert.deepEqual(missingTargets(packagesDir), []);
});

test('a missing dist file is reported, at any depth of the exports map', () => {
  const dir = mkdtempSync(join(tmpdir(), 'check-dist-'));
  try {
    mkdirSync(join(dir, 'a', 'dist'), { recursive: true });
    writeFileSync(join(dir, 'a', 'dist', 'index.mjs'), '');
    const exports = {
      '.': {
        import: { types: './dist/index.d.ts', default: './dist/index.mjs' },
        require: { types: './dist/index.d.cts', default: './dist/index.cjs' },
      },
      './package.json': './package.json',
    };
    writeFileSync(join(dir, 'a', 'package.json'), JSON.stringify({ name: 'a', exports, main: './dist/index.cjs' }));
    mkdirSync(join(dir, 'b'));
    writeFileSync(join(dir, 'b', 'package.json'), JSON.stringify({ name: 'b', private: true, main: './nope.js' }));
    assert.deepEqual(missingTargets(dir), ['a: ./dist/index.cjs', 'a: ./dist/index.d.ts', 'a: ./dist/index.d.cts']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('publishedPackages lists every non-private workspace package', () => {
  const names = publishedPackages(packagesDir).map(p => p.name);
  assert.equal(names.length, 20);
  assert.ok(!names.includes('@exortek/shared'));
});

test('unpublished names the packages the registry does not have, after retrying', async () => {
  const calls = [];
  let lagging = true;
  const isOnRegistry = async spec => {
    calls.push(spec);
    if (spec === 'b@1.0.0' && lagging) {
      lagging = false;
      return false;
    }
    return spec !== 'c@2.0.0';
  };
  const packages = [
    { name: 'a', version: '1.0.0' },
    { name: 'b', version: '1.0.0' },
    { name: 'c', version: '2.0.0' },
  ];
  assert.deepEqual(await unpublished(packages, isOnRegistry, { attempts: 3, delayMs: 0 }), ['c@2.0.0']);
  assert.deepEqual(calls, ['a@1.0.0', 'b@1.0.0', 'c@2.0.0', 'b@1.0.0', 'c@2.0.0', 'c@2.0.0']);
});

test('unpublished doubles the delay between retries, capped at 60 s', async () => {
  const waits = [];
  const missing = await unpublished([{ name: 'a', version: '1.0.0' }], async () => false, {
    attempts: 10,
    delayMs: 10_000,
    wait: async ms => waits.push(ms),
  });
  assert.deepEqual(missing, ['a@1.0.0']);
  assert.deepEqual(waits, [10_000, 20_000, 40_000, 60_000, 60_000, 60_000, 60_000, 60_000, 60_000]);
});
