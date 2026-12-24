/**
 * defineClient checks the type of every list and flag it reads, so a record
 * in another shape (a space-separated scope string as in RFC 7591, a flag
 * stored as 1 or "true") is refused instead of running with wider rights.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { defineClient, resolveRegistry } from '../src/server/clients.js';
import { buildServer, get } from './helpers/server.js';

const BASE = { clientId: 'c', redirectUris: ['https://c.example/cb'], tokenEndpointAuthMethod: 'none' };

const BAD = [
  ['scope', 'read'],
  ['scope', ['read', '']],
  ['scope', [1]],
  ['grantTypes', 'authorization_code client_credentials'],
  ['responseTypes', 'code'],
  ['responseTypes', ['token']],
  ['requirePushedAuthorizationRequests', 1],
  ['requirePushedAuthorizationRequests', 'true'],
  ['dpopBoundAccessTokens', 'true'],
  ['jwks', { keys: 'x' }],
  ['jwks', { keys: [1] }],
  ['jwksUri', 42],
  ['expiresAt', 'soon'],
  ['expiresAt', 0],
  ['expiresAt', -1],
  ['expiresAt', Number.NaN],
  ['expiresAt', Number.POSITIVE_INFINITY],
  ['introspection', 'all'],
  ['introspection', ''],
  ['introspection', true],
  ['introspection', null],
  ['introspection', 1],
];

for (const [field, value] of BAD) {
  test(`defineClient refuses ${field} = ${JSON.stringify(value)}`, () => {
    assert.throws(
      () => defineClient({ ...BASE, [field]: value }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  });
}

test('defineClient accepts the documented shapes', () => {
  const client = defineClient({
    ...BASE,
    scope: ['read'],
    grantTypes: ['authorization_code'],
    responseTypes: ['code'],
    requirePushedAuthorizationRequests: false,
    dpopBoundAccessTokens: true,
    introspection: 'audience',
  });
  assert.deepEqual(client.scope, ['read']);
  assert.equal(client.introspection, 'audience');
  assert.equal(defineClient(BASE).introspection, 'own');
  assert.equal(defineClient({ ...BASE, introspection: 'own' }).introspection, 'own');
  assert.equal(defineClient({ ...BASE, introspection: 'any' }).introspection, 'any');
});

test('a custom registry record with a string scope is invalid_client, not a wider ceiling', async () => {
  const { server } = buildServer({
    clients: { getClient: async id => ({ ...BASE, clientId: id, scope: 'read' }) },
  });
  const res = await server.authorize(
    get('/authorize', {
      client_id: 'c',
      redirect_uri: 'https://c.example/cb',
      response_type: 'code',
      code_challenge: 'a'.repeat(43),
      code_challenge_method: 'S256',
      scope: 'read write',
    }),
  );
  assert.equal(res.headers.location, undefined);
  assert.equal(JSON.parse(res.body).error, 'invalid_client');
});

test('custom registry re-validates a record mutated in place', async () => {
  const record = { clientId: 'c1', redirectUris: ['https://c.example/cb'], tokenEndpointAuthMethod: 'none' };
  const registry = resolveRegistry({ getClient: async () => record });

  const first = await registry.getClient('c1');
  assert.equal(await registry.getClient('c1'), first);

  record.redirectUris = ['https://c.example/other'];
  const updated = await registry.getClient('c1');
  assert.notEqual(updated, first);
  assert.deepEqual(updated.redirectUris, ['https://c.example/other']);
});

test('custom registry caches validated client by fingerprint across fresh objects and re-validates on change', async () => {
  let current = { ...BASE, clientId: 'c1', scope: ['read'] };
  const registry = resolveRegistry({
    getClient: async () => ({ ...current, redirectUris: [...current.redirectUris], scope: [...current.scope] }),
  });

  const first = await registry.getClient('c1');
  const second = await registry.getClient('c1');
  assert.equal(second, first, 'unchanged fresh record reuses cached Client');

  current = { ...BASE, clientId: 'c1', scope: ['read', 'write'] };
  const updated = await registry.getClient('c1');
  assert.notEqual(updated, first, 'changed record re-runs defineClient');
  assert.deepEqual(updated.scope, ['read', 'write']);

  current = { ...BASE, clientId: 'c1', redirectUris: ['http://evil.example/cb'], scope: ['read'] };
  await assert.rejects(registry.getClient('c1'), err => err.code === 'invalid_client');
});

test('custom registry still refuses an expired cached client from the cache', async t => {
  let now = 1_000_000;
  t.mock.method(Date, 'now', () => now);

  const sameRecord = { ...BASE, clientId: 'same', expiresAt: now + 50 };
  const registry = resolveRegistry({
    getClient: async id => (id === 'same' ? sameRecord : { ...BASE, clientId: id, expiresAt: 1_000_050 }),
  });

  const sameFirst = await registry.getClient('same');
  const freshFirst = await registry.getClient('fresh');
  assert.equal(await registry.getClient('same'), sameFirst);
  assert.equal(await registry.getClient('fresh'), freshFirst);

  now = 1_000_050;
  assert.equal(await registry.getClient('same'), undefined);
  assert.equal(await registry.getClient('fresh'), undefined);
});

test('custom registry does not cache invalid records and throws on every lookup', async () => {
  let reads = 0;
  const bad = {
    clientId: 'bad',
    get redirectUris() {
      reads++;
      return ['http://evil.example/cb'];
    },
    tokenEndpointAuthMethod: 'none',
  };
  const registry = resolveRegistry({ getClient: async () => bad });

  await assert.rejects(registry.getClient('bad'), err => err.code === 'invalid_client');
  const readsAfterFirst = reads;
  assert.ok(readsAfterFirst > 0);

  await assert.rejects(registry.getClient('bad'), err => err.code === 'invalid_client');
  assert.ok(reads > readsAfterFirst, 'invalid record was re-validated rather than cached');
});

test('custom registry clientId cache is bounded and evicts the least-recently-used entry', async () => {
  const registry = resolveRegistry({
    getClient: async id => ({ ...BASE, clientId: id }),
  });

  const first = await registry.getClient('c0');
  const second = await registry.getClient('c1');
  for (let i = 2; i < 256; i++) {
    await registry.getClient(`c${i}`);
  }
  // Touch c0 so c1 becomes the least-recently-used entry.
  assert.equal(await registry.getClient('c0'), first);
  // Inserting c256 evicts c1.
  await registry.getClient('c256');
  assert.equal(await registry.getClient('c0'), first);
  assert.notEqual(await registry.getClient('c1'), second);
});
