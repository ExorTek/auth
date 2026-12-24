/**
 * Per-flow cookies (`cookie.perFlow: true`) let concurrent logins in multiple
 * tabs coexist without overwriting each other, and `usedStates` blocks replay
 * if a callback's cookie-clearing response header is lost.
 */
import assert from 'node:assert/strict';
import net from 'node:net';
import { test, before, after } from 'node:test';
import express from 'express';
import Fastify from 'fastify';

import { createOAuth, defineProvider, ErrorCode } from '../src/index.js';
import { createLoginFlow } from '../src/middleware/core.js';
import { mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLoginPlugin } from '../src/middleware/fastify.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';

let idp;
let IDP;
let tokenCalls = 0;
const codes = new Map();

before(async () => {
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  app.get('/authorize', (req, res) => {
    const code = `c${codes.size}`;
    codes.set(code, req.query.as ?? 'user@idp');
    const back = new URL(req.query.redirect_uri);
    back.searchParams.set('code', code);
    back.searchParams.set('state', req.query.state);
    res.redirect(back.toString());
  });
  app.post('/token', (req, res) => {
    tokenCalls++;
    res.json({ access_token: codes.get(req.body.code), token_type: 'Bearer' });
  });
  app.get('/userinfo', (req, res) => res.json({ id: req.headers.authorization.slice(7) }));
  idp = await new Promise(resolve => {
    const server = app.listen(0, '127.0.0.1', () => resolve(server));
  });
  IDP = `http://127.0.0.1:${idp.address().port}`;
});

after(() => idp.close());

function makeOauth(base, security) {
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
    security,
  });
}

function ttlStore() {
  const entries = new Map();
  return {
    entries,
    set: (key, value, ttlMs) => entries.set(key, { value, ttlMs }),
    get: key => entries.get(key)?.value,
  };
}

/** Minimal browser cookie jar: tracks cookies by name, drops Max-Age=0. */
function cookieJar() {
  const map = new Map();
  return {
    apply(setCookies) {
      for (const header of setCookies) {
        const [pair] = header.split(';');
        const eq = pair.indexOf('=');
        const name = pair.slice(0, eq);
        const value = pair.slice(eq + 1);
        if (/Max-Age=0/i.test(header)) {
          map.delete(name);
        } else {
          map.set(name, value);
        }
      }
    },
    header() {
      return [...map.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    },
    names() {
      return [...map.keys()];
    },
  };
}

async function freePort() {
  const probe = net.createServer();
  await new Promise(resolve => probe.listen(0, '127.0.0.1', resolve));
  const { port } = probe.address();
  await new Promise(resolve => probe.close(resolve));
  return port;
}

async function listenExpress(options) {
  const app = express();
  const server = await new Promise(resolve => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  mountOAuthLogin(app, {
    oauth: makeOauth(base, options.security),
    cookie: options.cookie,
    usedStates: options.usedStates,
    onSuccess: ({ res, user }) => res.json({ loggedInAs: user.sub }),
    onError: ({ res, error }) => res.status(400).json({ error: error.code }),
  });
  return { base, close: () => server.close() };
}

async function listenFastify(options) {
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const app = Fastify();
  await app.register(oauthLoginPlugin, {
    oauth: makeOauth(base, options.security),
    cookie: options.cookie,
    usedStates: options.usedStates,
    onSuccess: ({ reply, user }) => reply.send({ loggedInAs: user.sub }),
    onError: ({ reply, error }) => reply.code(400).send({ error: error.code }),
  });
  await app.listen({ port, host: '127.0.0.1' });
  return { base, close: () => app.close() };
}

async function beginFlow(base, jar, asUser) {
  const start = await fetch(`${base}/auth/fake`, { redirect: 'manual' });
  const setCookies = start.headers.getSetCookie();
  jar.apply(setCookies);
  const location = start.headers.get('location');
  const state = new URL(location).searchParams.get('state');
  const atIdp = await fetch(`${location}&as=${encodeURIComponent(asUser)}`, { redirect: 'manual' });
  return { state, callbackUrl: atIdp.headers.get('location'), setCookies };
}

for (const [name, listen] of [
  ['express', listenExpress],
  ['fastify', listenFastify],
]) {
  test(`${name}: without perFlow, a second login overwrites the first flow cookie`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET, secure: false } });
    try {
      const jar = cookieJar();
      const first = await beginFlow(base, jar, 'tab1@idp');
      const second = await beginFlow(base, jar, 'tab2@idp');
      assert.deepEqual(jar.names(), ['oauth_flow']);

      // First tab's callback fails because its cookie was overwritten by tab 2.
      const res1 = await fetch(first.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
      assert.equal(res1.status, 400);
      assert.equal((await res1.json()).error, ErrorCode.STATE_MISMATCH);
      // Tab 2's cookie was not cleared by the mismatched callback.
      assert.deepEqual(res1.headers.getSetCookie(), []);

      // Second tab's callback still succeeds and clears the cookie.
      const res2 = await fetch(second.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
      assert.equal(res2.status, 200);
      assert.equal((await res2.json()).loggedInAs, 'tab2@idp');
      assert.match(res2.headers.getSetCookie()[0], /^oauth_flow=;.*Max-Age=0/i);
    } finally {
      await close();
    }
  });

  test(`${name}: with cookie.perFlow, two concurrent logins both succeed and clear their own cookies`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET, secure: false, perFlow: true } });
    try {
      const jar = cookieJar();
      const first = await beginFlow(base, jar, 'tab1@idp');
      const second = await beginFlow(base, jar, 'tab2@idp');

      const name1 = `oauth_flow.${first.state.slice(0, 16)}`;
      const name2 = `oauth_flow.${second.state.slice(0, 16)}`;
      assert.notEqual(name1, name2);
      assert.deepEqual(new Set(jar.names()), new Set([name1, name2]));

      // Complete tab 1 first; only tab 1's cookie is cleared.
      const res1 = await fetch(first.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
      assert.equal(res1.status, 200);
      assert.equal((await res1.json()).loggedInAs, 'tab1@idp');
      const clear1 = res1.headers.getSetCookie();
      assert.equal(clear1.length, 1);
      assert.match(clear1[0], new RegExp(`^${name1}=;.*Max-Age=0`, 'i'));
      jar.apply(clear1);
      assert.deepEqual(jar.names(), [name2]);

      // Complete tab 2; tab 2's cookie is cleared.
      const res2 = await fetch(second.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
      assert.equal(res2.status, 200);
      assert.equal((await res2.json()).loggedInAs, 'tab2@idp');
      const clear2 = res2.headers.getSetCookie();
      assert.equal(clear2.length, 1);
      assert.match(clear2[0], new RegExp(`^${name2}=;.*Max-Age=0`, 'i'));
      jar.apply(clear2);
      assert.deepEqual(jar.names(), []);
    } finally {
      await close();
    }
  });

  test(`${name}: cookie.perFlow clears the matching cookie on failure without touching another flow`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET, secure: false, perFlow: true } });
    try {
      const jar = cookieJar();
      const first = await beginFlow(base, jar, 'tab1@idp');
      const second = await beginFlow(base, jar, 'tab2@idp');
      const name1 = `oauth_flow.${first.state.slice(0, 16)}`;
      const name2 = `oauth_flow.${second.state.slice(0, 16)}`;

      // Provider error on tab 1 clears tab 1's cookie only.
      const denied = await fetch(`${base}/auth/fake/callback?state=${first.state}&error=access_denied`, {
        redirect: 'manual',
        headers: { cookie: jar.header() },
      });
      assert.equal(denied.status, 400);
      assert.equal((await denied.json()).error, ErrorCode.PROVIDER_ERROR);
      const clearDenied = denied.headers.getSetCookie();
      assert.equal(clearDenied.length, 1);
      assert.match(clearDenied[0], new RegExp(`^${name1}=;.*Max-Age=0`, 'i'));
      jar.apply(clearDenied);
      assert.deepEqual(jar.names(), [name2]);

      // Tampered cookie for a third state clears that cookie on failure.
      const badState = 'AAAAAAAAAAAAAAAA1234567890';
      const tampered = await fetch(`${base}/auth/fake/callback?state=${badState}&code=x`, {
        redirect: 'manual',
        headers: { cookie: `oauth_flow.AAAAAAAAAAAAAAAA=forged.value; ${jar.header()}` },
      });
      assert.equal(tampered.status, 400);
      assert.equal((await tampered.json()).error, ErrorCode.MISSING_STATE);
      assert.match(tampered.headers.getSetCookie()[0], /^oauth_flow\.AAAAAAAAAAAAAAAA=;.*Max-Age=0/i);

      // Tab 2 still succeeds untouched.
      const res2 = await fetch(second.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
      assert.equal(res2.status, 200);
      assert.equal((await res2.json()).loggedInAs, 'tab2@idp');
    } finally {
      await close();
    }
  });

  test(`${name}: cookie.perFlow callback with no matching cookie or unsafe state fails with MISSING_STATE`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET, secure: false, perFlow: true } });
    try {
      const jar = cookieJar();
      await beginFlow(base, jar, 'tab1@idp');

      for (const qs of ['state=unmatched_state_123456&code=c', 'code=c', 'state=bad%3BPath%3D%2F&code=c']) {
        const res = await fetch(`${base}/auth/fake/callback?${qs}`, {
          redirect: 'manual',
          headers: { cookie: jar.header() },
        });
        assert.equal(res.status, 400, qs);
        assert.equal((await res.json()).error, ErrorCode.MISSING_STATE, qs);
        assert.deepEqual(res.headers.getSetCookie(), [], qs);
      }
    } finally {
      await close();
    }
  });

  test(`${name}: usedStates refuses replay even if the cookie clear was lost`, async () => {
    const usedStates = ttlStore();
    const { base, close } = await listen({
      cookie: { secret: SECRET, secure: false, perFlow: true },
      usedStates,
      security: { maxAuthAge: '5m' },
    });
    try {
      const jar = cookieJar();
      const flow = await beginFlow(base, jar, 'alice@idp');
      const savedCookieHeader = jar.header();
      const expectedName = `oauth_flow.${flow.state.slice(0, 16)}`;

      const beforeCalls = tokenCalls;
      const first = await fetch(flow.callbackUrl, { redirect: 'manual', headers: { cookie: savedCookieHeader } });
      assert.equal(first.status, 200);
      assert.equal((await first.json()).loggedInAs, 'alice@idp');
      assert.equal(tokenCalls, beforeCalls + 1);
      assert.equal(usedStates.entries.get(flow.state)?.ttlMs, 300_000);

      // Replay the same callback with the original cookie (as if Set-Cookie clear was lost).
      const replay = await fetch(flow.callbackUrl, { redirect: 'manual', headers: { cookie: savedCookieHeader } });
      assert.equal(replay.status, 400);
      assert.equal((await replay.json()).error, ErrorCode.STATE_MISMATCH);
      // Replay was refused before hitting the token endpoint again.
      assert.equal(tokenCalls, beforeCalls + 1);
      // Stale cookie is still expired on the replay response.
      assert.match(replay.headers.getSetCookie()[0], new RegExp(`^${expectedName}=;.*Max-Age=0`, 'i'));
    } finally {
      await close();
    }
  });
}

test('cookie.perFlow preserves __Host- prefix when Secure + Path=/ and clears form_post with SameSite=None', async () => {
  const state = 'AbCdEfGhIjKlMnOpQrStUvWxYz012345';
  const fakeOauth = {
    authorize: async () => ({
      url: `https://idp.test/authorize?state=${state}`,
      session: 'flow',
      warnings: [],
    }),
    callback: async () => ({ tokens: { access_token: 'AT' }, user: { sub: 'u1' }, warnings: [] }),
    callbackMethod: () => 'POST',
    providers: ['idp'],
  };
  const flow = createLoginFlow({ oauth: fakeOauth, cookie: { secret: SECRET, perFlow: true } });
  const start = await flow.start({ provider: 'idp' });
  assert.equal(start.type, 'redirect');
  const expectedName = `__Host-oauth_flow.${state.slice(0, 16)}`;
  assert.ok(start.setCookies[0].startsWith(`${expectedName}=`), start.setCookies[0]);

  const cookie = start.setCookies[0].split(';')[0];
  const done = await flow.callback({
    provider: 'idp',
    method: 'POST',
    cookieHeader: cookie,
    form: { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `state=${state}&code=c` },
  });
  assert.equal(done.type, 'result');
  assert.match(done.setCookies[0], new RegExp(`^${expectedName}=;.*Max-Age=0`, 'i'));
  assert.match(done.setCookies[0], /SameSite=None/i);
  assert.match(done.setCookies[0], /Secure/i);
});

test('usedStates refuses a Map and invalid store shapes at construction', () => {
  const oauth = makeOauth('https://app.example');
  assert.throws(() => createLoginFlow({ oauth, cookie: { secret: SECRET }, usedStates: new Map() }), {
    code: ErrorCode.INVALID_ARGUMENT,
    message: /expire/,
  });
  assert.throws(() => createLoginFlow({ oauth, cookie: { secret: SECRET }, usedStates: { get: () => {} } }), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
});

test('usedStates in single-cookie mode does not clear an in-progress flow when an old state is replayed', async () => {
  const usedStates = ttlStore();
  const { base, close } = await listenExpress({
    cookie: { secret: SECRET, secure: false },
    usedStates,
  });
  try {
    const jar = cookieJar();
    const first = await beginFlow(base, jar, 'first@idp');
    const res1 = await fetch(first.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
    assert.equal(res1.status, 200);
    assert.equal(usedStates.entries.has(first.state), true);
    jar.apply(res1.headers.getSetCookie());

    // Start a second login; replay of the first callback must not clear the second cookie.
    const second = await beginFlow(base, jar, 'second@idp');
    const replay = await fetch(first.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
    assert.equal(replay.status, 400);
    assert.equal((await replay.json()).error, ErrorCode.STATE_MISMATCH);
    assert.deepEqual(replay.headers.getSetCookie(), []);

    // Second login still completes cleanly.
    const res2 = await fetch(second.callbackUrl, { redirect: 'manual', headers: { cookie: jar.header() } });
    assert.equal(res2.status, 200);
    assert.equal((await res2.json()).loggedInAs, 'second@idp');
  } finally {
    await close();
  }
});
