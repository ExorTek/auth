// The in-memory jti replay cache is partitioned by client: one client that
// fills its share cannot lock every other DPoP or assertion client out.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { errorResponse } from '../src/server/response.js';
import { buildServer, post, body, dpopClient, ISSUER } from './helpers/server.js';

const client = clientId => ({
  clientId,
  clientSecret: `${clientId}-secret-value-strong`,
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: [`https://${clientId}.example.com/cb`],
  grantTypes: ['client_credentials'],
  scope: ['read'],
});

test('a client that fills its replay partition gets 503; another client is still served', async () => {
  const { server } = buildServer({
    clients: [client('a'), client('b')],
    security: { replay: { maxPerClient: 3 } },
  });
  const dpop = await dpopClient();
  const token = async clientId =>
    server.token({
      ...post({
        grant_type: 'client_credentials',
        client_id: clientId,
        client_secret: `${clientId}-secret-value-strong`,
        scope: 'read',
      }),
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        dpop: await dpop.proof('POST', `${ISSUER}/token`),
      },
    });
  for (let i = 0; i < 3; i += 1) {
    assert.equal((await token('a')).status, 200);
  }
  // The server rejects; both adapters turn a full store into this response.
  const full = await token('a').then(() => assert.fail('expected the full partition to refuse'), errorResponse);
  assert.equal(full.status, 503);
  assert.equal(body(full).error, 'temporarily_unavailable');
  assert.ok(full.headers['retry-after']);
  assert.equal((await token('b')).status, 200);
});

test('security.replay limits must be positive integers', () => {
  for (const replay of [{ maxPerClient: 0 }, { maxEntries: 1.5 }, { maxPerClient: '10' }, 'big']) {
    assert.throws(
      () => buildServer({ security: { replay } }),
      err => err.code === 'INVALID_ARGUMENT',
      JSON.stringify(replay),
    );
  }
});
