import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createParStore } from '../src/server/stores.js';
import { buildServer, post, body } from './helpers/server.js';

const APP = { client_id: 'app', client_secret: 's3cret-value-strong' };
const SPA = { client_id: 'spa' };

const CLIENTS = [
  {
    clientId: 'app',
    clientSecret: 's3cret-value-strong',
    tokenEndpointAuthMethod: 'client_secret_post',
    redirectUris: ['https://app.example.com/cb'],
    scope: ['read'],
  },
  {
    clientId: 'spa',
    tokenEndpointAuthMethod: 'none',
    redirectUris: ['https://spa.example.com/cb'],
    scope: ['read'],
  },
];

const authorizeParams = redirectUri => ({
  response_type: 'code',
  redirect_uri: redirectUri,
  scope: 'read',
  state: 'st',
  code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  code_challenge_method: 'S256',
});

/** A PAR store that keeps a copy of every pushed record. */
function recordingParStore() {
  const inner = createParStore();
  const saved = [];
  return {
    saved,
    save(requestUri, params, ttlMs) {
      saved.push(params);
      return inner.save(requestUri, params, ttlMs);
    },
    consume: requestUri => inner.consume(requestUri),
    peek: requestUri => inner.peek(requestUri),
  };
}

test('PAR keeps only authorization request parameters', async () => {
  const par = recordingParStore();
  const { server } = buildServer({ clients: CLIENTS, stores: { par } });

  const res = await server.par(
    post({
      ...APP,
      ...authorizeParams('https://app.example.com/cb'),
      nonce: 'n-1',
      ui_locales: 'en',
      padding: 'x'.repeat(100_000),
      other_field: 'kept-nowhere',
    }),
  );

  assert.equal(res.status, 201);
  const [stored] = par.saved;
  assert.equal('padding' in stored, false, 'an unknown field must not be stored');
  assert.equal('other_field' in stored, false);
  assert.equal(stored.redirect_uri, 'https://app.example.com/cb');
  assert.equal(stored.code_challenge_method, 'S256');
  assert.equal(stored.nonce, 'n-1');
  assert.equal(stored.ui_locales, 'en');
  assert.equal(stored.client_id, 'app');
});

test('PAR refuses a request whose stored parameters exceed the byte budget', async () => {
  const par = recordingParStore();
  const { server } = buildServer({ clients: CLIENTS, stores: { par } });

  const res = await server.par(
    post({ ...APP, ...authorizeParams('https://app.example.com/cb'), state: 's'.repeat(20_000) }),
  );

  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
  assert.equal(par.saved.length, 0, 'an oversized request must not be stored');
});

test('PAR byte budget counts bytes, not characters', async () => {
  const { server } = buildServer({ clients: CLIENTS, security: { par: { maxRequestBytes: 1_000 } } });

  // 400 characters of a three-byte character: under 1 000 characters, over 1 000 bytes.
  const res = await server.par(
    post({ ...APP, ...authorizeParams('https://app.example.com/cb'), state: '€'.repeat(400) }),
  );

  assert.equal(res.status, 400);
});

test('PAR byte budget can be raised', async () => {
  const { server } = buildServer({ clients: CLIENTS, security: { par: { maxRequestBytes: 64 * 1024 } } });

  const res = await server.par(
    post({ ...APP, ...authorizeParams('https://app.example.com/cb'), state: 's'.repeat(20_000) }),
  );

  assert.equal(res.status, 201);
});

test('PAR caps the requests one client can push within the PAR lifetime', async () => {
  const { server } = buildServer({ clients: CLIENTS });

  for (let i = 0; i < 100; i++) {
    const ok = await server.par(post({ ...SPA, ...authorizeParams('https://spa.example.com/cb') }));
    assert.equal(ok.status, 201, `push ${i + 1} must be accepted`);
  }
  const refused = await server.par(post({ ...SPA, ...authorizeParams('https://spa.example.com/cb') }));
  assert.equal(refused.status, 429);
  assert.equal(body(refused).error, 'temporarily_unavailable');

  // Another client is not affected by the first one's pushes.
  const other = await server.par(post({ ...APP, ...authorizeParams('https://app.example.com/cb') }));
  assert.equal(other.status, 201);
});

test('PAR per-client cap can be changed', async () => {
  const { server } = buildServer({ clients: CLIENTS, security: { par: { maxPerClient: 2 } } });

  for (let i = 0; i < 2; i++) {
    assert.equal((await server.par(post({ ...SPA, ...authorizeParams('https://spa.example.com/cb') }))).status, 201);
  }
  assert.equal((await server.par(post({ ...SPA, ...authorizeParams('https://spa.example.com/cb') }))).status, 429);
});

test('PAR limits must be positive integers', () => {
  for (const par of [
    { maxRequestBytes: 0 },
    { maxRequestBytes: '16kb' },
    { maxRequestBytes: 1.5 },
    { maxPerClient: 0 },
    { maxPerClient: -1 },
    { maxPerClient: Number.POSITIVE_INFINITY },
  ]) {
    assert.throws(() => buildServer({ clients: CLIENTS, security: { par } }), /security\.par\./, JSON.stringify(par));
  }
});
