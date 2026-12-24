/**
 * Type-check the built declaration files the way a consumer does (run
 * `yarn build` first). `yarn typecheck` checks the sources; this checks what
 * ships: one generated file imports every subpath of every published package,
 * and `tsc` compiles it with `skipLibCheck: false`, so a declaration that names
 * a type it never declares (or imports) fails here instead of turning into
 * `any` in a consumer's project.
 *
 * A second file pins the shape of the public types with `@ts-expect-error`:
 * a line that stops being an error fails the check as well.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
const tsc = `${root}node_modules/typescript/bin/tsc`;
// Under the repo's own node_modules, so `@exortek/*` resolves to the workspace
// packages through their `exports` maps, exactly as from an installed copy.
const workDir = `${root}node_modules/.cache/dts-consumer/`;

/** Every `@exortek/<pkg>[/subpath]` a consumer can import. */
function publicSpecifiers() {
  const specifiers = [];
  for (const dir of readdirSync(`${root}packages`)) {
    const pkg = JSON.parse(readFileSync(`${root}packages/${dir}/package.json`, 'utf8'));
    if (pkg.private) {
      continue;
    }
    for (const [subpath, target] of Object.entries(pkg.exports)) {
      if (typeof target !== 'string') {
        specifiers.push(pkg.name + subpath.slice(1));
      }
    }
  }
  return specifiers;
}

/**
 * @param {string} name
 * @param {{ type: 'module' | 'commonjs', files: Record<string, string>, compilerOptions: object }} project
 * @returns {string[]} the diagnostics
 */
function compile(name, { type, files, compilerOptions }) {
  const dir = `${workDir}${name}/`;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}package.json`, JSON.stringify({ type }));
  for (const [file, source] of Object.entries(files)) {
    writeFileSync(dir + file, source);
  }
  writeFileSync(
    `${dir}tsconfig.json`,
    JSON.stringify({
      compilerOptions: { target: 'ES2022', strict: true, noEmit: true, skipLibCheck: false, ...compilerOptions },
      files: Object.keys(files),
    }),
  );
  const run = spawnSync(process.execPath, [tsc, '-p', dir, '--pretty', 'false'], { encoding: 'utf8' });
  return `${run.stdout}${run.stderr}`.split('\n').filter(line => line.includes('error TS'));
}

const specifiers = publicSpecifiers();
const esmImports = specifiers.map((id, i) => `import * as m${i} from '${id}';`).join('\n');
const used = `\nexport const all = [${specifiers.map((_, i) => `m${i}`).join(', ')}];\n`;

const shapes = `
import { createOAuth, type NormalizedUser, type CallbackResult } from '@exortek/oauth2';
import { google } from '@exortek/oauth2/providers/google';
import { okta } from '@exortek/oauth2/providers/okta';
import { oauthLogin } from '@exortek/oauth2/express';
import { createClient } from '@exortek/oidc/client';
import { oidcLogin } from '@exortek/oidc/client/express';

const provider = google({ clientId: 'id', clientSecret: 'secret' });
provider.clientId satisfies string;
// @ts-expect-error clientId is a string
google({ clientId: 12345 });
// @ts-expect-error an unknown option is refused
google({ clientId: 'id', nope: true });
// @ts-expect-error okta requires its issuer
okta({ clientId: 'id' });
// @ts-expect-error a provider has no such member
provider.doesNotExist;

declare const result: CallbackResult;
result.user satisfies NormalizedUser;
result.user.sub satisfies string;
result.warnings[0]?.code satisfies string | undefined;
// @ts-expect-error the user has no such field
result.user.emial;

declare const secret: string;
const oauth = createOAuth({ baseUrl: 'https://app.example', callback: '/cb/{provider}', providers: [provider] });
oauthLogin({ oauth, cookie: { secret }, onSuccess: ({ res, user }) => res.redirect(user.email ?? '/') });

declare const client: ReturnType<typeof createClient>;
const done = await client.handleCallback({});
done.user.sub satisfies string;
done.claims satisfies Record<string, unknown>;
oidcLogin({ client, cookie: { secret }, onSuccess: ({ res, user }) => res.redirect(user.email ?? '/') });

// Type names the JOSE docs use resolve from each package root.
import { sign, type SignResultMeta } from '@exortek/jwt';
import type { GeneratedKeyPair, GeneratedSecretKey } from '@exortek/jwk';
import {
  createRemoteJWKS,
  type KeySpec,
  type LocalKeySet,
  type LocalKeySetOptions,
  type KeyEntry,
  type RotateOptions,
  type HandlerOptions,
  type RemoteJWKSOptions,
  type RemoteResolver,
} from '@exortek/jwks';

declare const meta: SignResultMeta;
meta.token satisfies string;
declare const pair: GeneratedKeyPair;
declare const secretKey: GeneratedSecretKey;
pair.publicJwk satisfies object;
secretKey.secretJwk satisfies object;
// @ts-expect-error jwtId: false throws at runtime, so the type refuses it
sign({}, secret, { alg: 'HS256', jwtId: false });
const jwksResolver: RemoteResolver = createRemoteJWKS('https://issuer.example/jwks');
jwksResolver({ alg: 'ES256' });
export type JoseTypes = [KeySpec, LocalKeySet, LocalKeySetOptions, KeyEntry, RotateOptions, HandlerOptions, RemoteJWKSOptions];
export {};
`;

const integrations = `
import { Redis, Cluster } from 'ioredis';
import { createClient, createCluster } from 'redis';
import { redisStore as sessionStore } from '@exortek/session/stores/redis';
import { redisStore as apikeyStore } from '@exortek/apikey/stores';
import { redisStore as opaqueStore } from '@exortek/opaque/stores';
import { redisStore as challengeStore } from '@exortek/challenge/stores';
import { redisStore as magicLinkStore } from '@exortek/magic-link/stores';
import { createRedisAuthCodeStore, createRedisRefreshStore, createRedisReplayStore } from '@exortek/oauth2/server';
import { mountOAuth2Server } from '@exortek/oauth2/server/express';
import { mountOAuthLogin } from '@exortek/oauth2/express';
import { mountOidcProvider } from '@exortek/oidc/provider/express';
import { mountOidcLogin } from '@exortek/oidc/client/express';
import { createRedisStore as jwtRedis } from '@exortek/jwt/stores';
import { createRedisStore as pasetoRedis } from '@exortek/paseto/stores';
import Fastify from 'fastify';

declare const ioredis: Redis;
declare const ioredisCluster: Cluster;
declare const nodeRedis: ReturnType<typeof createClient>;
declare const nodeRedisCluster: ReturnType<typeof createCluster>;

for (const client of [ioredis, ioredisCluster, nodeRedis, nodeRedisCluster]) {
  sessionStore(client);
  apikeyStore(client);
  opaqueStore(client);
  challengeStore(client);
  magicLinkStore(client);
  createRedisAuthCodeStore(client);
  createRedisRefreshStore(client);
  createRedisReplayStore(client);
  jwtRedis({ client });
  pasetoRedis({ client });
}

// @ts-expect-error a number is not a Redis client
sessionStore(42);
// @ts-expect-error a plain object has no get / set / del
apikeyStore({});
// @ts-expect-error a string is not a Redis client
createRedisAuthCodeStore('redis://localhost');
// @ts-expect-error a plain object is not a Redis client
jwtRedis({ client: {} });

// Express ships no bundled types here; this mirrors its application surface,
// including the overload that makes \`get\` double as the settings getter.
interface ExpressApp {
  get(setting: string): unknown;
  get(path: string, ...handlers: Function[]): this;
  post(path: string, ...handlers: Function[]): this;
  use(...handlers: Function[]): this;
  listen(port: number): unknown;
}
declare const express: ExpressApp;
declare const server: Parameters<typeof mountOAuth2Server>[1];
declare const provider: Parameters<typeof mountOidcProvider>[1];
declare const loginConfig: Parameters<typeof mountOAuthLogin>[1];
declare const oidcConfig: Parameters<typeof mountOidcLogin>[1];
mountOAuth2Server(express, server);
mountOidcProvider(express, provider);
mountOAuthLogin(express, loginConfig);
mountOidcLogin(express, oidcConfig);
// @ts-expect-error a number is not an Express application
mountOAuth2Server(42, server);
// @ts-expect-error a plain object has no get / post
mountOidcProvider({}, provider);
// @ts-expect-error a string is not an Express application
mountOAuthLogin('app', loginConfig);
// @ts-expect-error null is not an Express application
mountOidcLogin(null, oidcConfig);

// Fastify's own instance is not an Express app, but it does expose get / post;
// the real instance type must at least compile where it is declared.
const fastify = Fastify();
fastify.get('/', async () => 'ok');
export {};
`;

// `types: []` is TypeScript 6's default: a project does not list `@types/node`
// just because it is installed, so the declarations must pull it in themselves.
test('the declarations of every subpath compile for an ESM consumer (nodenext)', () => {
  const diagnostics = compile('esm-nodenext', {
    type: 'module',
    files: { 'all.mts': esmImports + used, 'shapes.mts': shapes, 'integrations.mts': integrations },
    compilerOptions: { module: 'NodeNext', types: [] },
  });
  assert.deepEqual(diagnostics, []);
});

// A CommonJS project resolves the `require` condition. Under `node16` /
// `node18` (and `nodenext` before TypeScript 5.8) an ESM-flavoured `.d.ts`
// there is an error on every import, although `require()` works at runtime.
const cjsImports = specifiers.map((id, i) => `import m${i} = require('${id}');`).join('\n');

for (const [name, module] of [
  ['cjs-node16', 'Node16'],
  ['cjs-nodenext', 'NodeNext'],
]) {
  test(`the declarations of every subpath compile for a CommonJS consumer (${module.toLowerCase()})`, () => {
    const diagnostics = compile(name, {
      type: 'commonjs',
      files: { 'all.cts': cjsImports + used },
      compilerOptions: { module, types: [] },
    });
    assert.deepEqual(diagnostics, []);
  });
}

test('the declarations of every subpath compile for a bundler consumer', () => {
  const diagnostics = compile('esm-bundler', {
    type: 'module',
    files: { 'all.ts': esmImports + used },
    compilerOptions: { module: 'ESNext', moduleResolution: 'Bundler', types: [] },
  });
  assert.deepEqual(diagnostics, []);
});
