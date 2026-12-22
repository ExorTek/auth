/**
 * Smoke test of the built `dist/` output (run `yarn build` first). Packages are
 * imported by name, so the published `exports` maps are what gets exercised.
 *
 * Each case raises an error through one subpath and checks it against the error
 * class of another: that only holds while the subpaths share one copy of the
 * module that defines the class.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createExternal } from '../../rollup.config.base.js';

const require = createRequire(import.meta.url);
const packagesDir = new URL('../../packages/', import.meta.url);

// [package, subpath holding the class, class name, subpath that throws, failing call]
const cases = [
  ['apikey', '', 'ApiKeyError', 'stores', m => m.customStore()],
  ['auth', 'jwt', 'JwtError', 'jwt/token-pair', m => m.create()],
  ['challenge', '', 'ChallengeError', 'stores', m => m.customStore()],
  ['crypto', '', 'CryptoError', 'hash', m => m.hash()],
  ['jwe', '', 'JweError', 'decode', m => m.decode()],
  ['jwk', '', 'JwkError', 'import', m => m.importJWK()],
  ['jwks', '', 'JwksError', 'local', m => m.createLocalKeySet()],
  ['jws', '', 'JwsError', 'decode', m => m.decode()],
  ['jwt', '', 'JwtError', 'token-pair', m => m.create()],
  ['magic-link', '', 'MagicLinkError', 'stores', m => m.customStore()],
  ['oauth2', '', 'OAuth2Error', 'providers/google', m => m.google()],
  ['oidc', '', 'OidcError', 'provider', m => m.createProvider()],
  ['opaque', '', 'OpaqueError', 'stores', m => m.customStore()],
  ['otp', '', 'OtpError', 'uri', m => m.provisioningUri()],
  ['paseto', '', 'PasetoError', 'token-pair', m => m.create()],
  ['passkey', '', 'PasskeyError', 'mds', m => m.verifyMdsBlob()],
  ['password', '', 'PasswordError', 'scrypt', m => m.hash()],
  ['security', '', 'SecurityError', 'csrf', m => m.generate()],
  ['session', '', 'SessionError', 'trusted-device', m => m.createTrustedDeviceCookie()],
];

const loaders = { esm: id => import(id), cjs: async id => require(id) };

for (const [format, load] of Object.entries(loaders)) {
  for (const [pkg, home, errorName, sub, fail] of cases) {
    test(`${format}: @exortek/${pkg}/${sub} throws the ${errorName} of @exortek/${pkg}/${home}`, async () => {
      const ErrorClass = (await load(['@exortek', pkg, home].filter(Boolean).join('/')))[errorName];
      const mod = await load(`@exortek/${pkg}/${sub}`);
      assert.equal(typeof ErrorClass, 'function');
      await assert.rejects(
        async () => fail(mod),
        err => err instanceof ErrorClass,
      );
    });
  }

  // `ua` has no error class; a shared constant stands in for module identity.
  test(`${format}: @exortek/ua and @exortek/ua/bots share one module instance`, async () => {
    const root = await load('@exortek/ua');
    const bots = await load('@exortek/ua/bots');
    assert.equal(typeof root.BOT_CATEGORY, 'object');
    assert.equal(root.BOT_CATEGORY, bots.BOT_CATEGORY);
  });
}

test('every package with several subpaths is covered above', () => {
  const covered = new Set([...cases.map(([pkg]) => pkg), 'ua']);
  const missing = readdirSync(packagesDir).filter(name => {
    const manifest = new URL(`${name}/package.json`, packagesDir);
    if (!existsSync(manifest)) {
      return false;
    }
    const pkg = JSON.parse(readFileSync(manifest, 'utf8'));
    const subpaths = Object.keys(pkg.exports ?? {}).filter(key => key !== './package.json');
    return !pkg.private && subpaths.length > 1 && !covered.has(name);
  });
  assert.deepEqual(missing, []);
});

test('dependency subpaths are external and @exortek/shared is inlined', () => {
  const external = createExternal({ dependencies: { '@exortek/jwk': '*' }, peerDependencies: { fastify: '*' } });
  for (const id of ['node:crypto', '@exortek/jwk', '@exortek/jwk/import', 'fastify', 'fastify/lib/x']) {
    assert.equal(external(id), true, id);
  }
  for (const id of ['@exortek/shared/errors', '@exortek/jwks', 'fastify-plugin', './jwk.js']) {
    assert.equal(external(id), false, id);
  }
  const local = readFileSync(new URL('jwks/dist/local.mjs', packagesDir), 'utf8');
  assert.match(local, /^import .* from '@exortek\/jwk\/import';$/m);
});
