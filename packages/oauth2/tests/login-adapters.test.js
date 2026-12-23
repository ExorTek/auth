// Response shapes of the two RP login adapters, driven through real frameworks.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';

import { createOAuth } from '../src/oauth.js';
import { ErrorCode, OAuth2Error } from '../src/internal/errors.js';
import { google } from '../src/providers/google.js';
import { normalizeLoginConfig } from '../src/middleware/core.js';
import { mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLoginPlugin } from '../src/middleware/fastify.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';
const preset = google({ clientId: 'id', clientSecret: 'secret' });

/** A web onSuccess for either framework. */
const loggedIn = ({ res, reply }) => (res ? res.end('logged in') : reply.send('logged in'));

const fakeOauth = () => ({
  authorize: async () => ({ url: 'https://provider.example/authorize', session: 'flow', warnings: [] }),
  callback: async () => ({ tokens: { access_token: 'AT' }, user: { sub: 'u1' }, warnings: [] }),
});

async function fastifyApp(t, options) {
  const app = Fastify();
  await app.register(oauthLoginPlugin, { oauth: fakeOauth(), ...options });
  t.after(() => app.close());
  return async ({ method = 'GET', url, headers, body }) => {
    const res = await app.inject({ method, url, headers, payload: body });
    return {
      status: res.statusCode,
      location: res.headers.location,
      cookies: [res.headers['set-cookie'] ?? []].flat(),
      text: res.body,
    };
  };
}

async function expressApp(t, options) {
  const app = express();
  app.use(express.json());
  mountOAuthLogin(app, { oauth: fakeOauth(), ...options });
  app.use((_req, res) => res.status(418).end('next'));
  app.use((err, _req, res, _next) => res.status(419).end(err.code));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => server.close());
  return async ({ method = 'GET', url, headers, body }) => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${url}`, {
      method,
      headers: { ...headers, ...(body && { 'content-type': 'application/json' }) },
      body: body && JSON.stringify(body),
      redirect: 'manual',
    });
    return {
      status: res.status,
      location: res.headers.get('location') ?? undefined,
      cookies: res.headers.getSetCookie(),
      text: await res.text(),
    };
  };
}

for (const [name, build] of [
  ['express', expressApp],
  ['fastify', fastifyApp],
]) {
  test(`${name}: web flow redirects with a flow cookie, then expires it`, async t => {
    const send = await build(t, { cookie: { secret: SECRET }, onSuccess: loggedIn });
    const start = await send({ url: '/auth/google' });
    assert.equal(start.status, 302);
    assert.equal(start.location, 'https://provider.example/authorize');
    const cookie = start.cookies[0].split(';')[0];
    assert.ok(cookie.startsWith('__Host-oauth_flow='));

    const done = await send({ url: '/auth/google/callback?state=s&code=c', headers: { cookie } });
    assert.match(done.cookies[0], /^__Host-oauth_flow=;.*Max-Age=0/i);
    assert.equal(done.status, 200);
    assert.equal(done.text, 'logged in');
  });

  test(`${name}: api flow answers JSON without the provider tokens`, async t => {
    const send = await build(t, { mode: 'api', secret: SECRET });
    const start = JSON.parse((await send({ method: 'POST', url: '/auth/google', body: {} })).text);
    assert.equal(start.authorizeUrl, 'https://provider.example/authorize');
    const done = await send({
      method: 'POST',
      url: '/auth/google/callback',
      body: { session: start.session, state: 's', code: 'c' },
    });
    assert.deepEqual(JSON.parse(done.text), { user: { sub: 'u1' }, warnings: [], provider: 'google' });
    assert.deepEqual(done.cookies, []);
  });

  test(`${name}: a failed callback expires the flow cookie`, async t => {
    const send = await build(t, { cookie: { secret: SECRET }, onSuccess: loggedIn });
    const res = await send({
      url: '/auth/google/callback?state=s&code=c',
      headers: { cookie: '__Host-oauth_flow=forged.value' },
    });
    assert.match(res.cookies[0], /^__Host-oauth_flow=;/);
    if (name === 'express') {
      assert.equal(res.status, 419);
      assert.equal(res.text, 'MISSING_STATE');
    } else {
      assert.equal(JSON.parse(res.text).error, 'MISSING_STATE');
    }
  });
}

test('the flow cookie lives as long as the hub accepts the session', () => {
  const hub = security =>
    createOAuth({ baseUrl: 'https://app.example', callback: '/cb/:provider', providers: [preset], security });
  const maxAge = (oauth, cookie = {}) =>
    normalizeLoginConfig({ oauth, cookie: { secret: SECRET, ...cookie } }).cookieOptions.maxAge;
  assert.equal(maxAge(hub({ maxAuthAge: '1h' })), 3600);
  assert.equal(maxAge(hub({ maxAuthAge: '90s' })), 90);
  assert.equal(maxAge(hub()), 600);
  assert.equal(maxAge(hub({ maxAuthAge: '1h' }), { maxAge: 30 }), 30);
});

const failingOauth = () => ({
  authorize: async () => {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'unknown provider "nope"');
  },
  callback: async () => {
    throw new OAuth2Error(ErrorCode.STATE_MISMATCH, 'state does not match');
  },
});

for (const [name, build] of [
  ['express', expressApp],
  ['fastify', fastifyApp],
]) {
  test(`${name}: an api flow failure is a JSON error with its status`, async t => {
    const send = await build(t, { oauth: failingOauth(), mode: 'api', secret: SECRET });
    const start = await send({ method: 'POST', url: '/auth/nope', body: {} });
    assert.equal(start.status, 400);
    assert.deepEqual(JSON.parse(start.text), {
      error: 'INVALID_ARGUMENT',
      error_description: 'unknown provider "nope"',
    });
    const done = await send({ method: 'POST', url: '/auth/google/callback', body: { state: 's', code: 'c' } });
    assert.equal(done.status, 400);
    assert.equal(JSON.parse(done.text).error, 'MISSING_STATE');
  });
}

test('express: onError can restore the old api-mode behaviour with next()', async t => {
  const send = await expressApp(t, {
    oauth: failingOauth(),
    mode: 'api',
    secret: SECRET,
    onError: ({ req, error }) => req.next(error),
  });
  const res = await send({ method: 'POST', url: '/auth/nope', body: {} });
  assert.equal(res.status, 419);
  assert.equal(res.text, 'INVALID_ARGUMENT');
});

const SECRET_MESSAGE = 'connect ECONNREFUSED postgres://admin:hunter2@db.internal';

for (const [name, build] of [
  ['express', expressApp],
  ['fastify', fastifyApp],
]) {
  const callback = async (send, path = '/auth/google/callback') => {
    const start = JSON.parse((await send({ method: 'POST', url: '/auth/google', body: {} })).text);
    return send({ method: 'POST', url: path, body: { session: start.session, state: 's', code: 'c' } });
  };
  const generic = { error: 'server_error', error_description: 'the server could not complete the request' };

  test(`${name}: an api answer never echoes the message of an unexpected error`, async t => {
    const send = await build(t, {
      mode: 'api',
      secret: SECRET,
      // A foreign 4xx status does not make its message safe to send.
      onSuccess: () => {
        throw Object.assign(new Error(SECRET_MESSAGE), { status: 403, code: 'E_DB' });
      },
    });
    const res = await callback(send);
    assert.equal(res.status, 500);
    assert.deepEqual(JSON.parse(res.text), generic);
  });

  test(`${name}: an api answer hides a server-side OAuth2Error but keeps its status`, async t => {
    const oauth = {
      ...fakeOauth(),
      callback: async () => {
        throw new OAuth2Error(ErrorCode.TOKEN_EXCHANGE_FAILED, SECRET_MESSAGE);
      },
    };
    const res = await callback(await build(t, { oauth, mode: 'api', secret: SECRET }));
    assert.equal(res.status, 502);
    assert.deepEqual(JSON.parse(res.text), generic);
  });
}

const webCallback = async (build, t, options) => {
  const send = await build(t, { cookie: { secret: SECRET }, onSuccess: loggedIn, ...options });
  const cookie = (await send({ url: '/auth/google' })).cookies[0].split(';')[0];
  return send({ url: '/auth/google/callback?state=s&code=c', headers: { cookie } });
};

test('fastify: a web answer never echoes the message of an unexpected or server-side error', async t => {
  const generic = { error: 'server_error', error_description: 'the server could not complete the request' };
  const thrown = await webCallback(fastifyApp, t, {
    onSuccess: () => {
      throw Object.assign(new Error(SECRET_MESSAGE), { status: 403, code: 'E_DB' });
    },
  });
  assert.equal(thrown.status, 500);
  assert.deepEqual(JSON.parse(thrown.text), generic);

  const upstream = await webCallback(fastifyApp, t, {
    oauth: {
      ...fakeOauth(),
      callback: async () => {
        throw new OAuth2Error(ErrorCode.TOKEN_EXCHANGE_FAILED, SECRET_MESSAGE);
      },
    },
  });
  assert.equal(upstream.status, 502);
  assert.deepEqual(JSON.parse(upstream.text), generic);
});

test('express: a web failure writes no body of its own, the app error handler gets the error', async t => {
  const thrown = await webCallback(expressApp, t, {
    onSuccess: () => {
      throw Object.assign(new Error(SECRET_MESSAGE), { code: 'E_DB' });
    },
  });
  // The test app's handler answers with `err.code` only.
  assert.equal(thrown.status, 419);
  assert.equal(thrown.text, 'E_DB');
});
