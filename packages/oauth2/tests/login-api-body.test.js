/**
 * API mode takes its callback as JSON only. A form-encoded body is what a
 * cross-site HTML form can send, so it is refused (login CSRF), and an
 * Express app without a JSON parser is told what is missing.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';

import { mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLoginPlugin } from '../src/middleware/fastify.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';

function fakeOauth(calls) {
  return {
    authorize: async () => ({ url: 'https://idp.test/authorize', session: 'flow', warnings: [] }),
    callback: async () => {
      calls.push('callback');
      return { tokens: { access_token: 'AT' }, user: { sub: 'u1' }, warnings: [] };
    },
  };
}

async function expressApi(t, parsers, calls) {
  const app = express();
  for (const parser of parsers) {
    app.use(parser);
  }
  mountOAuthLogin(app, {
    oauth: fakeOauth(calls),
    mode: 'api',
    secret: SECRET,
    onSuccess: ({ res }) => {
      calls.push('onSuccess');
      res.json({ ok: true });
    },
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  const { session } = await (await fetch(`${base}/auth/idp`, { method: 'POST' })).json();
  return { base, session };
}

test('express: a form-encoded api callback is refused and onSuccess never runs', async t => {
  const calls = [];
  const { base, session } = await expressApi(t, [express.urlencoded({ extended: false }), express.json()], calls);
  const res = await fetch(`${base}/auth/idp/callback`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ session, code: 'c', state: 's' }),
  });
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'INVALID_ARGUMENT');
  assert.deepEqual(calls, []);

  const json = await fetch(`${base}/auth/idp/callback`, {
    method: 'POST',
    headers: { 'content-type': 'application/json; charset=utf-8' },
    body: JSON.stringify({ session, code: 'c', state: 's' }),
  });
  assert.equal(json.status, 200);
  assert.deepEqual(calls, ['callback', 'onSuccess']);
});

test('express: without a JSON parser the error names express.json()', async t => {
  const calls = [];
  const { base, session } = await expressApi(t, [], calls);
  const res = await fetch(`${base}/auth/idp/callback`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ session, code: 'c', state: 's' }),
  });
  assert.equal(res.status, 400);
  assert.match((await res.json()).error_description, /express\.json\(\)/);
});

test('fastify: a form-encoded api callback is refused', async t => {
  const calls = [];
  const app = Fastify();
  app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) =>
    done(null, Object.fromEntries(new URLSearchParams(body))),
  );
  await app.register(oauthLoginPlugin, { oauth: fakeOauth(calls), mode: 'api', secret: SECRET });
  t.after(() => app.close());
  const res = await app.inject({
    method: 'POST',
    url: '/auth/idp/callback',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: 'session=x&code=c&state=s',
  });
  assert.equal(res.statusCode, 400);
  assert.equal(res.json().error, 'INVALID_ARGUMENT');
  assert.deepEqual(calls, []);
});
