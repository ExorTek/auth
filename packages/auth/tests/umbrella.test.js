import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

import * as auth from '../src/index.js';

// Each entry: [ root namespace binding, its upstream package specifier ].
// The umbrella must expose exactly the same bindings the leaf package does,
// pointing at the very same values — no copies, no drift.
const NAMESPACES = [
  ['crypto', '@exortek/crypto'],
  ['jwk', '@exortek/jwk'],
  ['jws', '@exortek/jws'],
  ['jwt', '@exortek/jwt'],
  ['jwe', '@exortek/jwe'],
  ['jwks', '@exortek/jwks'],
  ['opaque', '@exortek/opaque'],
  ['paseto', '@exortek/paseto'],
  ['password', '@exortek/password'],
  ['otp', '@exortek/otp'],
  ['challenge', '@exortek/challenge'],
  ['magicLink', '@exortek/magic-link'],
  ['passkey', '@exortek/passkey'],
  ['session', '@exortek/session'],
  ['security', '@exortek/security'],
  ['ua', '@exortek/ua'],
  ['apiKey', '@exortek/apikey'],
  ['oauth2', '@exortek/oauth2'],
  ['oidc', '@exortek/oidc'],
];

test('every package is re-exported as a namespace object', () => {
  for (const [binding] of NAMESPACES) {
    assert.equal(typeof auth[binding], 'object', `missing namespace: ${binding}`);
    assert.notEqual(auth[binding], null, `null namespace: ${binding}`);
  }
});

test('the root exposes only the expected bindings', () => {
  assert.deepEqual(Object.keys(auth).sort(), NAMESPACES.map(([b]) => b).sort());
});

test('each namespace mirrors its leaf package exactly (same bindings, same values)', async () => {
  for (const [binding, specifier] of NAMESPACES) {
    const upstream = await import(specifier);
    const ns = auth[binding];
    const upstreamKeys = Object.keys(upstream)
      .filter(k => k !== 'default')
      .sort();
    assert.deepEqual(Object.keys(ns).sort(), upstreamKeys, `binding drift: ${binding}`);
    for (const key of upstreamKeys) {
      assert.equal(ns[key], upstream[key], `value drift: ${binding}.${key}`);
    }
  }
});

// Generated from each leaf's own `exports`, so a subpath added to a leaf
// without a forward here fails. Loaded by package name (run `yarn build`
// first), so the umbrella's `exports` map, its ESM and its CJS output are what
// is checked — `default` included, which `export *` never forwards.
const umbrella = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const require = createRequire(import.meta.url);
const loaders = { esm: id => import(id), cjs: async id => require(id) };

const leafSubpaths = Object.keys(umbrella.dependencies)
  .filter(name => name.startsWith('@exortek/'))
  .flatMap(name => {
    const leaf = JSON.parse(readFileSync(new URL(`../../${name.slice(9)}/package.json`, import.meta.url), 'utf8'));
    return Object.entries(leaf.exports)
      .filter(([, target]) => typeof target !== 'string')
      .map(([subpath]) => `${name.slice(9)}${subpath.slice(1)}`);
  });

test('every leaf subpath has an umbrella forward, and nothing else does', () => {
  const forwards = Object.entries(umbrella.exports)
    .filter(([key, target]) => key !== '.' && typeof target !== 'string')
    .map(([key]) => key.slice(2));
  assert.deepEqual(forwards.sort(), [...leafSubpaths].sort());
});

for (const [format, load] of Object.entries(loaders)) {
  test(`${format}: every umbrella subpath forwards the same bindings and values as its leaf`, async () => {
    for (const subpath of leafSubpaths) {
      if (!umbrella.exports[`./${subpath}`]) {
        continue; // reported by the test above
      }
      const upstream = await load(`@exortek/${subpath}`);
      const local = await load(`@exortek/auth/${subpath}`);
      const keys = Object.keys(upstream)
        .filter(k => k !== '__esModule')
        .sort();
      assert.deepEqual(
        Object.keys(local)
          .filter(k => k !== '__esModule')
          .sort(),
        keys,
        `binding drift: @exortek/auth/${subpath}`,
      );
      for (const key of keys) {
        assert.equal(local[key], upstream[key], `value drift: @exortek/auth/${subpath}.${key}`);
      }
    }
  });
}
