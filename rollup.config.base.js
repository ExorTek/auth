import { nodeResolve } from '@rollup/plugin-node-resolve';
import { dts } from 'rollup-plugin-dts';
import { isAbsolute } from 'node:path';

// Node libraries ship unminified so consumers can read node_modules,
// debug into stack traces with real names, and audit the tarball. Size
// matters less than legibility here — jose, jsonwebtoken, zod, drizzle
// all follow this convention.
/**
 * External-id predicate for a package build: `node:*`, every declared
 * dependency / peer / optional dependency, and any subpath of one
 * (`@exortek/jwt/token-pair`). Matching bare names only would bundle a copy of
 * the dependency's subpath into our dist. `@exortek/shared` is declared by no
 * package, so it is never matched and stays inlined.
 *
 * @param {object} pkg  The consuming package's package.json.
 * @returns {(id: string) => boolean}
 */
export function createExternal(pkg) {
  const deps = Object.keys({ ...pkg.dependencies, ...pkg.peerDependencies, ...pkg.optionalDependencies });
  return id => id.startsWith('node:') || deps.some(dep => id === dep || id.startsWith(`${dep}/`));
}

/**
 * Fail the build on a bare import that is neither external nor
 * `@exortek/shared`. Without it `nodeResolve()` finds any package hoisted to
 * the root `node_modules` (everything the repo and the docs site install) and
 * rollup copies it into the published bundle, with no manifest entry and no
 * licence text. A runtime dependency must be declared to be imported.
 *
 * @param {(id: string) => boolean} external  the package's external predicate
 * @returns {import('rollup').Plugin}
 */
export function undeclaredImportGuard(external) {
  return {
    name: 'undeclared-import-guard',
    resolveId(id, importer) {
      const bare = importer !== undefined && !id.startsWith('.') && !isAbsolute(id) && !id.startsWith('\0');
      if (bare && !id.startsWith('@exortek/shared/') && !external(id)) {
        this.error(`"${id}" imported by ${importer} is not a declared dependency or peer of this package`);
      }
      return null;
    },
  };
}

export function createConfig(pkg, options = {}) {
  const external = createExternal(pkg);
  const entries = options.entries || { index: 'src/index.js' };

  // One build for all entries, so modules shared between subpaths land in a
  // chunk both import. A build per entry would give each subpath its own copy of
  // the error classes and module state, breaking `instanceof` across subpaths.
  const output = (format, ext) => ({
    dir: 'dist',
    entryFileNames: `[name].${ext}`,
    chunkFileNames: `chunks/[name]-[hash].${ext}`,
    format,
    sourcemap: false,
  });

  return {
    input: entries,
    output: [output('esm', 'mjs'), { ...output('cjs', 'cjs'), exports: 'named' }],
    external,
    plugins: [undeclaredImportGuard(external), nodeResolve()],
  };
}

// A declaration that uses a Node.js type: the `Buffer` / `NodeJS` globals or a
// `node:*` import.
const USES_NODE_TYPES = /\bBuffer\b|\bNodeJS\.|from ['"]node:/;

/**
 * Prefix a `/// <reference types="node" />` to every declaration bundle that
 * uses a Node.js type. TypeScript 6 includes no `@types/*` package by default
 * (`types: []`), so without it `Buffer` is an error in a consumer's project, or
 * silently `any` under `skipLibCheck`. A bundle without Node types gets no
 * reference: it would ask a consumer without `@types/node` for it.
 *
 * @returns {import('rollup').Plugin}
 */
export function nodeTypesReference() {
  return {
    name: 'node-types-reference',
    renderChunk(code) {
      return USES_NODE_TYPES.test(code) ? `/// <reference types="node" />\n${code}` : null;
    },
  };
}

/**
 * The two declaration files of one entry: `.d.ts` for the `import` condition
 * and a byte-identical `.d.cts` for `require`. The packages are
 * `"type": "module"`, so TypeScript reads a `.d.ts` as an ES module; served to
 * `require` it tells a CommonJS project (`module: node16` / `node18`) that the
 * `.cjs` file it loads is ESM, and every import fails with TS1471 / TS1479.
 * The bundles import nothing relative, so the same text is valid in both.
 *
 * @param {string} name  entry name, `dist/<name>.d.ts`
 * @returns {import('rollup').OutputOptions[]}
 */
export function declarationOutputs(name) {
  return [
    { file: `dist/${name}.d.ts`, format: 'es' },
    { file: `dist/${name}.d.cts`, format: 'es' },
  ];
}

/**
 * Where `tsc` writes the per-file declarations of a package (its tsconfig
 * `outDir`). Outside `dist/`, so none of them is published.
 */
export const TYPES_DIR = '.types';

/**
 * Second-pass config that flattens each entry's tsc-emitted `.d.ts` into a
 * single self-contained declaration file — inlining the `@exortek/shared`
 * types (which ship no `.d.ts` and are never published) so a consumer never
 * sees a dangling `import … from '@exortek/shared/*'` in the shipped types.
 *
 * `@exortek/shared` is mapped to its build-only emitted declarations
 * (`packages/shared/dist`, gitignored). Real runtime deps and `node:*` stay
 * external so consumers resolve them from their own install.
 *
 * Runs after `tsc`, which writes its per-file declarations to `.types/` next
 * to `dist/`. Each entry's `.types/<entry>.d.ts` is bundled into
 * `dist/<entry>.d.ts` (and its `.d.cts` twin); the package's `build` script then
 * deletes `.types/`, so the tarball carries only the declaration files its
 * `exports` map points at.
 *
 * @param {object} pkg              The consuming package's package.json.
 * @param {Record<string, string>} entries  entry name → (unused) source path;
 *   only the keys matter — each names a `.types/<key>.d.ts` to flatten.
 */
export function createDtsConfig(pkg, entries) {
  const external = createExternal(pkg);
  const plugin = dts({
    respectExternal: true,
    compilerOptions: {
      allowJs: true,
      checkJs: false,
      baseUrl: '.',
      // `@exortek/shared` is inlined at runtime by the bundler and ships no
      // `.d.ts`; point the declaration bundler at its build-only emit so the
      // types get inlined here too.
      paths: { '@exortek/shared/*': ['../shared/dist/*.d.ts'] },
    },
  });

  return Object.keys(entries).map(name => ({
    input: `${TYPES_DIR}/${name}.d.ts`,
    output: declarationOutputs(name),
    external,
    plugins: [plugin, nodeTypesReference()],
  }));
}
