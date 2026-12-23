/**
 * A package's build must refuse a bare import that its manifest does not
 * declare: otherwise the resolver finds the package hoisted to the root
 * `node_modules` and rollup inlines it into the published bundle unnoticed.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { rollup } from 'rollup';

import { createConfig } from '../../rollup.config.base.js';

async function build(source, pkg) {
  const dir = mkdtempSync(join(tmpdir(), 'undeclared-import-'));
  try {
    writeFileSync(join(dir, 'index.js'), source);
    const config = createConfig(pkg, { entries: { index: join(dir, 'index.js') } });
    const bundle = await rollup({ input: config.input, external: config.external, plugins: config.plugins });
    await bundle.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('an import of an undeclared package fails the build', async () => {
  // `fastify-plugin` is installed at the root, so the resolver would find it.
  await assert.rejects(
    build("import fp from 'fastify-plugin';\nexport default fp;\n", { name: 'x' }),
    /"fastify-plugin" imported by .* is not a declared dependency or peer/,
  );
});

test('declared dependencies, peers, node builtins and @exortek/shared still build', async () => {
  await build(
    [
      "import { createHash } from 'node:crypto';",
      "import fp from 'fastify-plugin';",
      "import { isObject } from '@exortek/shared/predicates';",
      'export { createHash, fp, isObject };',
      '',
    ].join('\n'),
    { name: 'x', peerDependencies: { 'fastify-plugin': '*' } },
  );
});
