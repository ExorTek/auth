/**
 * The Express and Fastify login adapters share one set of defaults: a web
 * login must say where it goes, the default body carries no raw provider
 * data, and no login response may be cached.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';

import { ErrorCode } from '../src/internal/errors.js';
import { oauthLogin as expressLogin, mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLogin as fastifyLogin, oauthLoginPlugin } from '../src/middleware/fastify.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';

const fakeOauth = () => ({
  authorize: async () => ({ url: 'https://idp.test/authorize', session: 'flow', warnings: [] }),
  callback: async () => ({
    tokens: { access_token: 'AT' },
    user: { sub: 'u1', email: 'u@idp.test', emailVerified: true, raw: { nonce: 'n', emails: ['x'] } },
    warnings: [],
  }),
});

test('web mode without onSuccess is refused by both adapters', async () => {
  const config = { oauth: fakeOauth(), cookie: { secret: SECRET } };
  assert.throws(() => expressLogin(config), { code: ErrorCode.INVALID_ARGUMENT });
  assert.throws(() => mountOAuthLogin(express(), config), { code: ErrorCode.INVALID_ARGUMENT });
  assert.throws(() => fastifyLogin(config), { code: ErrorCode.INVALID_ARGUMENT });
  const app = Fastify();
  await assert.rejects(
    async () => {
      await app.register(oauthLoginPlugin, config);
      await app.ready();
    },
    { code: ErrorCode.INVALID_ARGUMENT },
  );
  await app.close();
});

test('express web mode may hand the result on with an explicit attach', () => {
  expressLogin({ oauth: fakeOauth(), cookie: { secret: SECRET }, attach: 'oauth' });
});

async function expressSend(t, config) {
  const app = express();
  app.use(express.json());
  mountOAuthLogin(app, { oauth: fakeOauth(), ...config });
  app.use((err, _req, res, _next) => res.status(400).end(err.code));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => server.close());
  return async ({ method = 'GET', url, body, headers }) => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${url}`, {
      method,
      headers: { ...headers, ...(body && { 'content-type': 'application/json' }) },
      body: body && JSON.stringify(body),
      redirect: 'manual',
    });
    return { status: res.status, headers: res.headers, text: await res.text() };
  };
}

async function fastifySend(t, config) {
  const app = Fastify();
  await app.register(oauthLoginPlugin, { oauth: fakeOauth(), ...config });
  t.after(() => app.close());
  return async ({ method = 'GET', url, body, headers }) => {
    const res = await app.inject({ method, url, payload: body, headers });
    return { status: res.statusCode, headers: new Headers(res.headers), text: res.body };
  };
}

for (const [name, build] of [
  ['express', expressSend],
  ['fastify', fastifySend],
]) {
  test(`${name}: the default api body has no raw provider data`, async t => {
    const send = await build(t, { mode: 'api', secret: SECRET });
    const start = JSON.parse((await send({ method: 'POST', url: '/auth/idp', body: {} })).text);
    const done = await send({
      method: 'POST',
      url: '/auth/idp/callback',
      body: { session: start.session, state: 's', code: 'c' },
    });
    assert.deepEqual(JSON.parse(done.text), {
      user: { sub: 'u1', email: 'u@idp.test', emailVerified: true },
      warnings: [],
      provider: 'idp',
    });
  });

  test(`${name}: no login response may be cached`, async t => {
    const api = await build(t, { mode: 'api', secret: SECRET });
    const start = await api({ method: 'POST', url: '/auth/idp', body: {} });
    const session = JSON.parse(start.text).session;
    const done = await api({ method: 'POST', url: '/auth/idp/callback', body: { session, state: 's', code: 'c' } });
    const failed = await api({ method: 'POST', url: '/auth/idp/callback', body: { state: 's' } });
    const web = await build(t, {
      cookie: { secret: SECRET },
      loginPath: '/web/:provider',
      callbackPath: '/web/:provider/callback',
      onSuccess: ({ res, reply }) => (res ? res.end('ok') : reply.send('ok')),
    });
    const redirect = await web({ url: '/web/idp' });
    const cookie = redirect.headers.get('set-cookie').split(';')[0];
    const back = await web({ url: '/web/idp/callback?state=s&code=c', headers: { cookie } });
    for (const [label, res] of Object.entries({ start, done, failed, redirect, back })) {
      assert.equal(res.headers.get('cache-control'), 'no-store', label);
      assert.equal(res.headers.get('referrer-policy'), 'no-referrer', label);
    }
  });
}
