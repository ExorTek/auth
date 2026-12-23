/**
 * The declaration files in each built `dist/` (run `yarn build` first). `tsc`
 * writes one `.d.ts` per source file; the build bundles the entry files into
 * `dist/` and must leave nothing else behind: no export reaches the rest, and
 * they import `@exortek/shared`, which is never published.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const packagesDir = fileURLToPath(new URL('../../packages/', import.meta.url));

const DECLARATION = /\.d\.c?ts$/;

/** Every `types` path in an `exports` map (any condition, any depth). */
function typesTargets(node, out = new Set()) {
  if (node && typeof node === 'object') {
    for (const [key, value] of Object.entries(node)) {
      if (key === 'types' && typeof value === 'string') {
        out.add(value.replace(/^\.\//, ''));
      } else {
        typesTargets(value, out);
      }
    }
  }
  return out;
}

/** Every declaration file under `dir`, as a path relative to the package. */
function declarationFiles(pkgDir) {
  return readdirSync(join(pkgDir, 'dist'), { recursive: true, encoding: 'utf8' })
    .filter(file => DECLARATION.test(file))
    .map(file => join('dist', file).split('\\').join('/'));
}

const stripComments = text => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');

const packages = readdirSync(packagesDir).filter(name => {
  const manifest = join(packagesDir, name, 'package.json');
  return existsSync(manifest) && !JSON.parse(readFileSync(manifest, 'utf8')).private;
});

for (const name of packages) {
  const pkgDir = join(packagesDir, name);
  const pkg = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'));

  test(`@exortek/${name}: every declaration file in dist is an exports types target`, () => {
    const targets = typesTargets(pkg.exports);
    const files = declarationFiles(pkgDir);
    assert.deepEqual(
      files.filter(file => !targets.has(file)),
      [],
      'declaration files no export reaches',
    );
    assert.deepEqual(
      [...targets].filter(target => !files.includes(target)),
      [],
      'exports types targets that were not built',
    );
  });

  test(`@exortek/${name}: no declaration file imports @exortek/shared`, () => {
    for (const file of declarationFiles(pkgDir)) {
      const code = stripComments(readFileSync(join(pkgDir, file), 'utf8'));
      assert.doesNotMatch(code, /@exortek\/shared/, file);
    }
  });
}
