/**
 * A request the server cannot even normalise is a protocol error, rendered as
 * a 400 like on every other endpoint, never a thrown error.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createServer, jwtIssuer, createClientRegistry } from '../src/server/index.js';
import { body, ISSUER } from './helpers/server.js';

const server = createServer({
  issuer: ISSUER,
  clients: createClientRegistry([]),
  tokens: jwtIssuer({ signingKey: 'k'.repeat(32), alg: 'HS256' }),
  authenticateUser: () => ({ subject: 'user-1', consent: true }),
});

test('authorize renders 400 for an invalid JSON body', async () => {
  const res = await server.authorize({ method: 'POST', headers: { 'content-type': 'application/json' }, body: '{' });
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
});

test('authorize renders 400 for a missing request descriptor', async () => {
  const res = await server.authorize(undefined);
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
});
