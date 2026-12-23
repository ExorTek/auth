#!/usr/bin/env node
/**
 * Every file a published package's manifest points at must exist before it is
 * published: each `exports` target (`types`, `import`, `require`, `default`, at
 * any depth) and `main` / `module` / `types`. A package whose `dist/` is missing
 * or incomplete would otherwise be uploaded as a tarball with a manifest, a
 * README and a licence only, and a published version cannot be replaced.
 *
 * Usage: node scripts/check-dist.mjs   (exit 1 and a list when a file is missing)
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

/** @param {unknown} node @param {string[]} out */
function collectTargets(node, out) {
  if (typeof node === 'string') out.push(node);
  else if (node && typeof node === 'object') for (const value of Object.values(node)) collectTargets(value, out);
  return out;
}

/**
 * @param {string} packagesDir  directory holding one folder per workspace package
 * @returns {string[]}  `<package name>: <path>` for every target that does not exist
 */
export function missingTargets(packagesDir) {
  const missing = [];
  for (const dir of readdirSync(packagesDir).sort()) {
    const manifest = join(packagesDir, dir, 'package.json');
    if (!existsSync(manifest)) continue;
    const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
    if (pkg.private) continue;
    const targets = collectTargets(pkg.exports, [pkg.main, pkg.module, pkg.types].filter(Boolean));
    for (const target of new Set(targets)) {
      if (!existsSync(join(packagesDir, dir, target))) missing.push(`${pkg.name}: ${target}`);
    }
  }
  return missing;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const missing = missingTargets(fileURLToPath(new URL('../packages/', import.meta.url)));
  if (missing.length > 0) {
    console.error(`Missing files that a manifest points at (${missing.length}):\n  ${missing.join('\n  ')}`);
    process.exit(1);
  }
  console.log('Every manifest target exists.');
}
