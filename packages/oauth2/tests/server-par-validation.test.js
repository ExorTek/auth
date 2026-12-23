/**
 * RFC 9126 §2.1: a pushed authorization request is validated at push time
 * like /authorize would validate it, so a request /authorize will refuse
 * is refused before it is stored. RFC 9449 §10.1: a dpop_jkt that differs
 * from the key of the DPoP proof sent with it is refused.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, dpopClient, post, body, ISSUER } from './helpers/server.js';

const GOOD = {
  client_id: 'app',
  client_secret: 's3cret-value-strong',
  response_type: 'code',
  redirect_uri: 'https://app.example.com/cb',
  code_challenge: 'a'.repeat(43),
  code_challenge_method: 'S256',
  scope: 'read',
};

test('a valid push is accepted', async () => {
  const { server } = buildServer();
  assert.equal((await server.par(post(GOOD))).status, 201);
});

const BAD = {
  'an unregistered redirect_uri': [{ redirect_uri: 'https://evil.example/cb' }, 'invalid_request'],
  'no redirect_uri': [{ redirect_uri: undefined }, 'invalid_request'],
  'no PKCE': [{ code_challenge: undefined, code_challenge_method: undefined }, 'invalid_request'],
  'response_type=token': [{ response_type: 'token' }, 'unsupported_response_type'],
  'a scope outside the ceiling': [{ scope: 'admin' }, 'invalid_scope'],
  'an unsupported response_mode': [{ response_mode: 'fragment' }, 'invalid_request'],
};

for (const [name, [patch, error]] of Object.entries(BAD)) {
  test(`a push with ${name} is refused`, async () => {
    const { server } = buildServer();
    const form = Object.fromEntries(Object.entries({ ...GOOD, ...patch }).filter(([, v]) => v !== undefined));
    const res = await server.par(post(form));
    assert.equal(res.status, 400);
    assert.equal(body(res).error, error);
  });
}

test('a dpop_jkt that differs from the DPoP proof key is refused', async () => {
  const { server } = buildServer();
  const holder = await dpopClient();
  const other = await dpopClient();
  const proof = await holder.proof('POST', `${ISSUER}/par`);
  const res = await server.par(post({ ...GOOD, dpop_jkt: other.jkt }, { dpop: proof }));
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');

  const same = await server.par(
    post({ ...GOOD, dpop_jkt: holder.jkt }, { dpop: await holder.proof('POST', `${ISSUER}/par`) }),
  );
  assert.equal(same.status, 201);
});
