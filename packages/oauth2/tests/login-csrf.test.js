import assert from 'node:assert/strict';
import net from 'node:net';
import { test, before, after } from 'node:test';
import express from 'express';
import Fastify from 'fastify';

import { createOAuth, defineProvider } from '../src/index.js';
import { mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLoginPlugin } from '../src/middleware/fastify.js';

// A plain OAuth2 provider on a stub IdP. `?as=` picks who is signed in there.
let idp;
let IDP;
const codes = new Map();

before(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.get('/authorize', (req, res) => {
    const code = `c${codes.size}`;
    codes.set(code, req.query.as ?? 'victim@idp');
    const back = new URL(req.query.redirect_uri);
    back.searchParams.set('code', code);
    back.searchParams.set('state', req.query.state);
    res.redirect(back.toString());
  });
  app.post('/token', (req, res) => res.json({ access_token: codes.get(req.body.code), token_type: 'Bearer' }));
  app.get('/userinfo', (req, res) => res.json({ id: req.headers.authorization.slice(7) }));
  idp = await new Promise(resolve => {
    const server = app.listen(0, '127.0.0.1', () => resolve(server));
  });
  IDP = `http://127.0.0.1:${idp.address().port}`;
});

after(() => idp.close());

function makeOauth(base) {
  const mem = new Map();
  const fake = defineProvider({
    id: 'fake',
    kind: 'oauth2',
    authorizationEndpoint: `${IDP}/authorize`,
    tokenEndpoint: `${IDP}/token`,
    userinfoEndpoint: `${IDP}/userinfo`,
    mapUser: raw => ({ sub: raw.id }),
  });
  return createOAuth({
    baseUrl: base,
    callback: '/auth/{provider}/callback',
    providers: [fake({ clientId: 'rp', clientSecret: 's' })],
    store: { set: (k, v) => mem.set(k, v), get: k => mem.get(k), delete: k => mem.delete(k) },
  });
}

async function listenExpress(cookie) {
  const app = express();
  const server = await new Promise(resolve => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  mountOAuthLogin(app, {
    oauth: makeOauth(base),
    cookie,
    onSuccess: ({ res, user }) => res.json({ loggedInAs: user.sub }),
    onError: ({ res, error }) => res.status(400).json({ error: error.code }),
  });
  return { base, close: () => server.close() };
}

async function freePort() {
  const probe = net.createServer();
  await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await new Promise(resolve => probe.close(resolve));
  return port;
}

async function listenFastify(cookie) {
  // The OAuth hub needs its public base URL before the server starts.
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const app = Fastify();
  await app.register(oauthLoginPlugin, {
    oauth: makeOauth(base),
    cookie,
    onSuccess: ({ reply, user }) => reply.send({ loggedInAs: user.sub }),
    onError: ({ reply, error }) => reply.code(400).send({ error: error.code }),
  });
  await app.listen({ port, host: '127.0.0.1' });
  return { base, close: () => app.close() };
}

// The attacker starts a flow, signs in at the IdP as themselves and keeps the
// callback URL; the victim's browser is lured to it.
async function lure(base) {
  const start = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
  const atIdp = await fetch(`${start.headers.get('location')}&as=attacker@idp`, { redirect: 'manual' });
  const callbackUrl = atIdp.headers.get('location');
  const bindingCookie = start.headers.get('set-cookie');
  return { callbackUrl, bindingCookie };
}

for (const [name, listen] of [
  ['express', listenExpress],
  ['fastify', listenFastify],
]) {
  test(`${name}: store-mode callback without the browser binding is rejected`, async () => {
    const { base, close } = await listen({ secure: false });
    try {
      const { callbackUrl } = await lure(base);
      const victim = await fetch(callbackUrl, { redirect: 'manual' });
      assert.equal(victim.status, 400);
      assert.equal((await victim.json()).error, 'SESSION_MISMATCH');
    } finally {
      await close();
    }
  });

  test(`${name}: store-mode callback from the browser that started the flow succeeds`, async () => {
    const { base, close } = await listen({ secure: false });
    try {
      const start = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
      const cookie = start.headers.get('set-cookie').split(';')[0];
      assert.match(cookie, /^oauth_bind=/);
      const atIdp = await fetch(`${start.headers.get('location')}&as=me@idp`, { redirect: 'manual' });
      const done = await fetch(atIdp.headers.get('location'), { redirect: 'manual', headers: { cookie } });
      assert.equal(done.status, 200);
      assert.equal((await done.json()).loggedInAs, 'me@idp');
    } finally {
      await close();
    }
  });

  test(`${name}: a victim holding their own binding cookie still cannot finish the attacker's flow`, async () => {
    const { base, close } = await listen({ secure: false });
    try {
      const { callbackUrl } = await lure(base);
      const own = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
      const victimCookie = own.headers.get('set-cookie').split(';')[0];
      const victim = await fetch(callbackUrl, { redirect: 'manual', headers: { cookie: victimCookie } });
      assert.equal(victim.status, 400);
    } finally {
      await close();
    }
  });
}

// The attacker's flow: its binding cookie, its `state`, and the callback URL
// the IdP sent back to the attacker.
async function attackerFlow(base) {
  const start = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
  const state = new URL(start.headers.get('location')).searchParams.get('state');
  const atIdp = await fetch(`${start.headers.get('location')}&as=attacker@idp`, { redirect: 'manual' });
  return { state, callbackUrl: atIdp.headers.get('location'), cookie: start.headers.get('set-cookie').split(';')[0] };
}

for (const [name, listen] of [
  ['express', listenExpress],
  ['fastify', listenFastify],
]) {
  test(`${name}: store mode checks the browser binding before reading a provider error`, async () => {
    const { base, close } = await listen({ secure: false });
    try {
      const { state } = await attackerFlow(base);
      const own = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
      const victimCookie = own.headers.get('set-cookie').split(';')[0];
      const forged = `${base}/auth/fake/callback?state=${state}&error=Your+account+is+locked`;
      const victim = await fetch(forged, { redirect: 'manual', headers: { cookie: victimCookie } });
      assert.equal(victim.status, 400);
      assert.equal((await victim.json()).error, 'SESSION_MISMATCH');
    } finally {
      await close();
    }
  });

  test(`${name}: store mode keeps the stored flow when the browser binding does not match`, async () => {
    const { base, close } = await listen({ secure: false });
    try {
      const { callbackUrl, cookie } = await attackerFlow(base);
      const own = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
      const victimCookie = own.headers.get('set-cookie').split(';')[0];
      const victim = await fetch(callbackUrl, { redirect: 'manual', headers: { cookie: victimCookie } });
      assert.equal((await victim.json()).error, 'SESSION_MISMATCH');
      const unbound = await fetch(callbackUrl, { redirect: 'manual' });
      assert.equal((await unbound.json()).error, 'SESSION_MISMATCH');
      // A refused callback from another browser did not consume the flow.
      const owner = await fetch(callbackUrl, { redirect: 'manual', headers: { cookie } });
      assert.equal(owner.status, 200);
      assert.equal((await owner.json()).loggedInAs, 'attacker@idp');
      // The flow is single use once it succeeded.
      const replay = await fetch(callbackUrl, { redirect: 'manual', headers: { cookie } });
      assert.equal((await replay.json()).error, 'STATE_MISMATCH');
    } finally {
      await close();
    }
  });
}

// A browser's own login in progress, up to the callback URL the IdP sends back.
async function ownFlow(base, extraHeaders = {}) {
  const start = await fetch(`${base}/auth/fake`, { redirect: 'manual', headers: extraHeaders });
  const cookie = start.headers.get('set-cookie').split(';')[0];
  const atIdp = await fetch(`${start.headers.get('location')}&as=victim@idp`, { redirect: 'manual' });
  return { cookie, callbackUrl: atIdp.headers.get('location') };
}

for (const [name, listen] of [
  ['express', listenExpress],
  ['fastify', listenFastify],
]) {
  for (const [label, cookieConfig] of [
    ['store mode', { secure: false }],
    ['cookie mode', { secure: false, secret: 'flow-cookie-secret-value-32-bytes!' }],
  ]) {
    test(`${name} ${label}: a callback that is not this browser's leaves its login in progress alone`, async () => {
      const { base, close } = await listen(cookieConfig);
      try {
        const attacker = await attackerFlow(base);
        const victim = await ownFlow(base);
        for (const forged of [
          attacker.callbackUrl,
          `${base}/auth/fake/callback?state=${attacker.state}&error=access_denied`,
          `${base}/auth/fake/callback?code=x`,
        ]) {
          const res = await fetch(forged, { redirect: 'manual', headers: { cookie: victim.cookie } });
          assert.equal(res.status, 400);
          await res.body?.cancel();
          assert.deepEqual(res.headers.getSetCookie(), [], forged);
        }
        const done = await fetch(victim.callbackUrl, { redirect: 'manual', headers: { cookie: victim.cookie } });
        assert.equal(done.status, 200);
        assert.equal((await done.json()).loggedInAs, 'victim@idp');
      } finally {
        await close();
      }
    });
  }

  test(`${name}: a failed callback of this browser's own flow still expires its cookie`, async () => {
    const { base, close } = await listen({ secure: false });
    try {
      const victim = await ownFlow(base);
      const state = new URL(victim.callbackUrl).searchParams.get('state');
      const res = await fetch(`${base}/auth/fake/callback?state=${state}&error=access_denied`, {
        redirect: 'manual',
        headers: { cookie: victim.cookie },
      });
      assert.equal((await res.json()).error, 'PROVIDER_ERROR');
      assert.match(res.headers.getSetCookie()[0], /^oauth_bind=;.*Max-Age=0/i);
    } finally {
      await close();
    }
  });
}
