import { readFileSync } from 'node:fs';
import { createConfig } from '../../rollup.config.base.js';

const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'));

// Adding a provider takes its source file and one `exports` block.
const providers = Object.keys(pkg.exports)
  .filter(subpath => subpath.startsWith('./providers/'))
  .map(subpath => subpath.slice('./providers/'.length));

export default createConfig(pkg, {
  entries: {
    index: 'src/index.js',
    // RP social-login middleware — one entry per framework so an Express
    // app never bundles the Fastify adapter and vice-versa.
    express: 'src/middleware/express.js',
    fastify: 'src/middleware/fastify.js',
    // The authorization server (Phase 2) — its own entry so RP-only
    // consumers never bundle it.
    'server/index': 'src/server/index.js',
    'server/express': 'src/server/middleware/express.js',
    'server/fastify': 'src/server/middleware/fastify.js',
    // One entry per provider so a consumer bundles only what they import.
    ...Object.fromEntries(providers.map(name => [`providers/${name}`, `src/providers/${name}.js`])),
  },
});
