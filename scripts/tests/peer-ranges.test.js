/**
 * Peer ranges promise what CI runs. Every runtime peer is written one way in
 * every package and has an upper bound, so a future major (Express 6, redis 7)
 * is refused at install time instead of reaching untested adapter or store
 * code. The oldest major of each range runs in CI's `peers` job; change both
 * together. `@types/node` is a types-only peer and is not listed here.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';

import { definePlugin } from '@exortek/shared/fastify-adapter';

const PEER_RANGES = {
  express: '^4.21.0 || ^5.0.0',
  fastify: '^4.28.0 || ^5.0.0',
  '@fastify/cookie': '^9.0.0 || ^10.0.0 || ^11.0.0',
  ioredis: '^5.0.0 || ^6.0.0',
  redis: '^4.6.0 || ^5.0.0 || ^6.0.0',
  argon2: '>=0.44.0 <1',
  bcryptjs: '^3.0.3',
};

const packagesDir = new URL('../../packages/', import.meta.url);
const manifests = readdirSync(packagesDir)
  .map(dir => new URL(`${dir}/package.json`, packagesDir))
  .filter(url => existsSync(url))
  .map(url => JSON.parse(readFileSync(url, 'utf8')))
  .filter(pkg => !pkg.private);

test('every runtime peer uses the one range string the repository tests', () => {
  const wrong = [];
  for (const pkg of manifests) {
    for (const [peer, range] of Object.entries(pkg.peerDependencies ?? {})) {
      if (peer === '@types/node') continue;
      if (PEER_RANGES[peer] !== range) wrong.push(`${pkg.name}: ${peer} "${range}"`);
    }
  }
  assert.deepEqual(wrong, []);
});

test('every peer is optional', () => {
  const required = [];
  for (const pkg of manifests) {
    for (const peer of Object.keys(pkg.peerDependencies ?? {})) {
      if (pkg.peerDependenciesMeta?.[peer]?.optional !== true) required.push(`${pkg.name}: ${peer}`);
    }
  }
  assert.deepEqual(required, []);
});

test('Fastify plugins declare the same Fastify range as the manifests', () => {
  const plugin = definePlugin(() => {}, 'p');
  assert.equal(plugin[Symbol.for('plugin-meta')].fastify, PEER_RANGES.fastify);
});

test('the umbrella declares every optional peer of the packages it forwards, with the same range', () => {
  const umbrella = manifests.find(pkg => pkg.name === '@exortek/auth');
  const expected = {};
  for (const dep of Object.keys(umbrella.dependencies)) {
    const leaf = manifests.find(pkg => pkg.name === dep);
    Object.assign(expected, leaf.peerDependencies);
  }
  assert.deepEqual(sortKeys(umbrella.peerDependencies), sortKeys(expected));
});

function sortKeys(object) {
  return Object.fromEntries(Object.entries(object).sort(([a], [b]) => a.localeCompare(b)));
}
