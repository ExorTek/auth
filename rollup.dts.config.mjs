/**
 * Declaration-bundling pass, shared by every package. Run from a package
 * directory *after* `tsc` has emitted per-file `.d.ts` into `.types/`:
 *
 *   rollup -c ../../rollup.dts.config.mjs
 *
 * It derives the entry list from the package's own `exports` map (each
 * subpath's `import.types` target names a `dist/<name>.d.ts`) and writes each
 * entry's declaration file as a self-contained bundle from `.types/<name>.d.ts`
 * — see `createDtsConfig` in `rollup.config.base.js`.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { createDtsConfig } from './rollup.config.base.js';

// The bundle inlines `@exortek/shared` types from its build-only emit. A
// missing or outdated emit would silently bundle old types, or keep a dangling
// shared import for a new module, so rebuild it here when any source is newer.
const isStale = name => {
  const emitted = statSync(`../shared/dist/${name.replace(/\.js$/, '.d.ts')}`, { throwIfNoEntry: false });
  return emitted === undefined || emitted.mtimeMs < statSync(`../shared/src/${name}`).mtimeMs;
};

if (readdirSync('../shared/src').some(name => name.endsWith('.js') && isStale(name))) {
  execFileSync('yarn', ['workspace', '@exortek/shared', 'run', 'build:types'], { stdio: 'inherit' });
}

const pkg = JSON.parse(readFileSync('./package.json', 'utf8'));

/** @type {Record<string, string>} */
const entries = {};
for (const condition of Object.values(pkg.exports || {})) {
  // Derive from `import.types`, not `import.default`: tsc mirrors the source
  // tree, so a directory subpath (`src/stores/index.js`) emits
  // `.types/stores/index.d.ts` even though its bundled runtime output is the flat
  // `dist/stores.mjs`. The `types` field already points at the real declaration
  // file; its `.d.cts` twin (`require.types`) is written next to it.
  const target = condition && typeof condition === 'object' ? condition.import?.types : undefined;
  if (typeof target !== 'string') {
    continue;
  }
  // './dist/index.d.ts' → 'index'; './dist/stores/index.d.ts' → 'stores/index'
  const name = target.replace(/^\.\/dist\//, '').replace(/\.d\.ts$/, '');
  entries[name] = name;
}

export default createDtsConfig(pkg, entries);
