/**
 * The oidc relying-party login adapters on real Express and Fastify, against
 * the stub OP: typed errors, flow cookie attributes, and what the flow
 * carries from the start to the callback.
 */
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';
import { ErrorCode as OAuth2ErrorCode } from '@exortek/oauth2';

import { createClient } from '../src/index.js';
import { oidcLoginPlugin } from '../src/client/fastify.js';
import { mountOidcLogin, oidcLogin } from '../src/client/express.js';
import { oidcLoginPlugin as plugin } from '../src/client/fastify.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

const CLIENT_ID = 'test-client';
const SECRET = 'oidc-flow-secret-0123456789abcdef-xyz';

let as;
let signer;
const holder = { claims: {} };
before(async () => {
  signer = await makeSigner();
  as = await startStubAS({
    publicJwks: [signer.publicJwk],
    token: () => ({ access_token: 'at', token_type: 'Bearer', id_token: holder.idToken }),
    userinfo: () => ({ sub: 'user-1' }),
  });
});
after(() => as.close());

const client = (extra = {}) =>
  createClient({ issuer: as.issuer, clientId: CLIENT_ID, redirectUri: 'https://app.test/callback', ...extra });

/** Mint the id_token the stub OP returns for the flow at `location`. */
async function idTokenFor(location, claims = {}) {
  const nonce = new URL(location).searchParams.get('nonce');
  holder.idToken = await signer.mint(
    { iss: as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce, ...claims },
    { expiresIn: '5m' },
  );
  return new URL(location).searchParams.get('state');
}

/** Express app with the login routes; returns a request function. */
async function expressRig(t, config) {
  const app = express();
  const seen = { errors: [] };
  mountOidcLogin(app, { client: client(), cookie: { secret: SECRET }, ...config });
  app.use((err, _req, res, _next) => {
    seen.errors.push(err);
    res.status(err.status ?? 500).end(String(err.code));
  });
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => server.close());
  const send = async (url, cookie) => {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${url}`, {
      headers: cookie ? { cookie } : {},
      redirect: 'manual',
    });
    return { status: res.status, headers: res.headers, cookies: res.headers.getSetCookie(), text: await res.text() };
  };
  return { send, seen };
}

async function fastifyRig(t, config) {
  const app = Fastify();
  const seen = { errors: [] };
  app.setErrorHandler((err, _request, reply) => {
    seen.errors.push(err);
    reply.status(err.status ?? 500).send(String(err.code));
  });
  await app.register(oidcLoginPlugin, { client: client(), cookie: { secret: SECRET }, ...config });
  t.after(() => app.close());
  const send = async (url, cookie) => {
    const res = await app.inject({ method: 'GET', url, headers: cookie ? { cookie } : {} });
    return {
      status: res.statusCode,
      headers: new Headers(res.headers),
      cookies: [res.headers['set-cookie'] ?? []].flat(),
      text: res.body,
    };
  };
  return { send, seen };
}

const firstCookie = res => res.cookies[0].split(';')[0];

for (const [name, rig] of [
  ['express', expressRig],
  ['fastify', fastifyRig],
]) {
  test(`${name}: a callback without the flow cookie is MISSING_STATE (400), for onError too`, async t => {
    const { send, seen } = await rig(t, {});
    const res = await send('/callback?code=c&state=s');
    assert.equal(res.status, 400);
    assert.equal(seen.errors[0].code, OAuth2ErrorCode.MISSING_STATE);

    const errors = [];
    const withHandler = await rig(t, {
      loginPath: '/l2',
      callbackPath: '/c2',
      onError: ({ error, res: r, reply }) => (errors.push(error), r ? r.status(499).end() : reply.status(499).send()),
    });
    await withHandler.send('/c2?code=c&state=s');
    assert.equal(errors[0].code, OAuth2ErrorCode.MISSING_STATE);
    assert.equal(errors[0].status, 400);
  });

  test(`${name}: a cookie set without Secure is cleared without Secure`, async t => {
    const { send } = await rig(t, { cookie: { secret: SECRET, secure: false }, onSuccess: ok });
    const start = await send('/login');
    const state = await idTokenFor(start.headers.get('location'));
    const done = await send(`/callback?code=c&state=${state}`, firstCookie(start));
    assert.equal(done.status, 200);
    assert.match(done.cookies[0], /^oidc_flow=;.*Max-Age=0/i);
    assert.doesNotMatch(done.cookies[0], /Secure/i);
  });

  test(`${name}: a callback of another flow does not cancel this browser's login`, async t => {
    const { send } = await rig(t, { cookie: { secret: SECRET, secure: false }, onSuccess: ok });
    const start = await send('/login');
    const state = await idTokenFor(start.headers.get('location'));
    const other = await send('/callback?code=c&state=someone-elses', firstCookie(start));
    assert.equal(other.status, 400);
    assert.deepEqual(other.cookies, []);
    const done = await send(`/callback?code=c&state=${state}`, firstCookie(start));
    assert.equal(done.status, 200);
  });
}

function ok({ res, reply }) {
  return res ? res.status(200).end('ok') : reply.status(200).send('ok');
}

test("cookie.sameSite 'strict' and a missing client are refused as INVALID_ARGUMENT", async () => {
  for (const build of [
    () => oidcLogin({ client: client(), cookie: { secret: SECRET, sameSite: 'strict' } }),
    () => oidcLogin({ client: client(), cookie: {} }),
    () => oidcLogin({}),
  ]) {
    assert.throws(build, { name: 'OidcError', code: 'INVALID_ARGUMENT' });
  }
  const app = Fastify();
  await assert.rejects(
    async () => {
      await app.register(plugin, { client: client(), cookie: { secret: SECRET, sameSite: 'Strict' } });
      await app.ready();
    },
    { code: 'INVALID_ARGUMENT' },
  );
  await app.close();
});

for (const [name, rig] of [
  ['express', expressRig],
  ['fastify', fastifyRig],
]) {
  test(`${name}: per-request max_age / acr_values are enforced at the callback`, async t => {
    const { send, seen } = await rig(t, {
      cookie: { secret: SECRET, secure: false },
      authorizeOptions: () => ({ maxAge: 60, acrValues: 'urn:mfa' }),
      onSuccess: ok,
    });
    const start = await send('/login');
    assert.equal(new URL(start.headers.get('location')).searchParams.get('max_age'), '60');
    // The OP ignored both: no auth_time, no acr.
    const state = await idTokenFor(start.headers.get('location'));
    const refused = await send(`/callback?code=c&state=${state}`, firstCookie(start));
    assert.equal(refused.status, 401);
    assert.equal(seen.errors[0].code, 'AUTHENTICATION_REQUIREMENTS_NOT_MET');

    const again = await send('/login');
    const fresh = await idTokenFor(again.headers.get('location'), {
      auth_time: Math.floor(Date.now() / 1000) - 5,
      acr: 'urn:mfa',
    });
    const done = await send(`/callback?code=c&state=${fresh}`, firstCookie(again));
    assert.equal(done.status, 200);
  });

  test(`${name}: a client store is not written, the flow rides in the cookie`, async t => {
    const entries = new Map();
    const store = {
      set: (k, v) => entries.set(k, v),
      get: k => entries.get(k),
      delete: k => entries.delete(k),
    };
    const { send } = await rig(t, {
      client: client({ store }),
      cookie: { secret: SECRET, secure: false },
      onSuccess: ok,
    });
    const start = await send('/login');
    assert.equal(entries.size, 0);
    const state = await idTokenFor(start.headers.get('location'));
    assert.equal((await send(`/callback?code=c&state=${state}`, firstCookie(start))).status, 200);
    assert.equal(entries.size, 0);
  });
}
