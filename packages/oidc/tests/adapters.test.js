import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import express from 'express';
import Fastify from 'fastify';

import { createClient, createProvider } from '../src/index.js';
import { mountOidcProvider } from '../src/provider/express.js';
import { oidcProviderPlugin } from '../src/provider/fastify.js';
import { oidcLoginPlugin } from '../src/client/fastify.js';
import { mountOidcLogin, oidcLogin } from '../src/client/express.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

const ISSUER = 'https://auth.example.com';
const CLIENT_ID = 'test-client';

/** @type {Array<() => Promise<unknown>>} */
const cleanups = [];
afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()();
  }
});

async function providerFor(extra = {}) {
  const signer = await makeSigner();
  return createProvider({
    issuer: ISSUER,
    signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
    jwks: [signer.publicJwk],
    endpoints: { authorization: '/authorize', token: '/token' },
    grantTypes: ['authorization_code', 'refresh_token'],
    authMethods: ['client_secret_basic'],
    userinfo: {
      resolve: t => (t === 'ok' ? { sub: 'u1', scope: 'openid email', claims: { email: 'u@e.com' } } : null),
    },
    logout: { postLogoutRedirectUris: ['https://app.example.com/out'] },
    session: {},
    ...extra,
  });
}

describe('provider fastify plugin', () => {
  it('serves discovery, jwks, userinfo, end_session and check_session', async () => {
    const app = Fastify();
    cleanups.push(() => app.close());
    await app.register(oidcProviderPlugin, { provider: await providerFor() });
    await app.ready();

    const disco = await app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    assert.equal(disco.statusCode, 200);
    assert.equal(JSON.parse(disco.body).issuer, ISSUER);

    const jwks = await app.inject({ method: 'GET', url: '/.well-known/jwks.json' });
    assert.equal(JSON.parse(jwks.body).keys.length, 1);

    const ui = await app.inject({ method: 'GET', url: '/userinfo', headers: { authorization: 'Bearer ok' } });
    assert.equal(ui.statusCode, 200);
    assert.equal(JSON.parse(ui.body).email, 'u@e.com');

    const ui401 = await app.inject({ method: 'GET', url: '/userinfo' });
    assert.equal(ui401.statusCode, 401);

    const cs = await app.inject({ method: 'GET', url: '/check_session' });
    assert.match(cs.headers['content-type'], /text\/html/);
  });
});

describe('provider end_session over POST', () => {
  const FORM = 'application/x-www-form-urlencoded';
  const body = 'post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fout&state=xyz';
  const target = 'https://app.example.com/out?state=xyz';

  it('express: reads the parameters from the form body', async () => {
    const app = express();
    app.use(express.urlencoded({ extended: false }));
    mountOidcProvider(app, await providerFor());
    const server = app.listen(0, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    cleanups.push(() => new Promise(resolve => server.close(resolve)));
    const res = await fetch(`http://127.0.0.1:${server.address().port}/end_session`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': FORM },
      body,
    });
    assert.equal(res.status, 302);
    assert.equal(res.headers.get('location'), target);
  });

  it('fastify: reads the parameters from the form body, parsed or raw', async () => {
    for (const parse of [raw => raw, raw => Object.fromEntries(new URLSearchParams(raw))]) {
      const app = Fastify();
      cleanups.push(() => app.close());
      app.addContentTypeParser(FORM, { parseAs: 'string' }, (_req, raw, done) => done(null, parse(raw)));
      await app.register(oidcProviderPlugin, { provider: await providerFor() });
      const res = await app.inject({
        method: 'POST',
        url: '/end_session',
        headers: { 'content-type': FORM },
        payload: body,
      });
      assert.equal(res.statusCode, 302);
      assert.equal(res.headers.location, target);
    }
  });

  it('never reads the query string on POST', async () => {
    const seen = [];
    const provider = await providerFor({
      logout: {
        postLogoutRedirectUris: ['https://app.example.com/out'],
        allowUnauthenticated: true,
        onLogout: ctx => seen.push(ctx),
      },
    });
    const res = await provider.endSessionHandler()({
      method: 'POST',
      url: '/end_session?post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fout&id_token_hint=q&client_id=q',
      headers: { 'content-type': FORM },
      body: '',
    });
    assert.equal(res.status, 200);
    assert.equal(seen[0].idTokenHint, undefined);
    assert.equal(seen[0].clientId, undefined);
  });

  it('ignores a body that is not form-encoded', async () => {
    const handler = (await providerFor()).endSessionHandler();
    const res = await handler({
      method: 'POST',
      url: '/end_session',
      headers: { 'content-type': 'application/json' },
      body: { post_logout_redirect_uri: 'https://app.example.com/out' },
    });
    assert.equal(res.status, 200);
  });
});

describe('provider adapter error boundary', () => {
  const boom = async () => {
    throw new Error('secret internal detail');
  };

  it('express: a throwing handler becomes a 500 server_error, not a rejection', async () => {
    const { expressHandler } = await import('../src/provider/express.js');
    const rec = mockRes();
    await expressHandler(boom)({ method: 'GET', url: '/x', headers: {}, query: {} }, rec);
    assert.equal(rec.statusCode, 500);
    assert.equal(JSON.parse(rec.body).error, 'server_error');
    assert.ok(!rec.body.includes('secret internal detail'));
  });

  it('fastify: a throwing handler becomes a 500 server_error', async () => {
    const app = Fastify();
    cleanups.push(() => app.close());
    const provider = await providerFor();
    await app.register(oidcProviderPlugin, { provider: { ...provider, discoveryHandler: () => boom } });
    const res = await app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    assert.equal(res.statusCode, 500);
    assert.equal(res.json().error, 'server_error');
    assert.ok(!res.body.includes('secret internal detail'));
  });

  it('fastify: the adapter entry exports the plugin only', async () => {
    const entry = await import('../src/provider/fastify.js');
    assert.deepEqual(Object.keys(entry), ['oidcProviderPlugin']);
  });

  it('mounts userinfo for POST as well as GET', async () => {
    const calls = [];
    const app = {};
    for (const m of ['get', 'post', 'options']) {
      app[m] = path => calls.push(`${m.toUpperCase()} ${path}`);
    }
    mountOidcProvider(app, await providerFor());
    assert.ok(calls.includes('GET /userinfo'));
    assert.ok(calls.includes('POST /userinfo'));
  });
});

describe('provider express mount', () => {
  it('registers a route per advertised endpoint and the handler responds', async () => {
    const routes = [];
    const app = {
      get: (path, handler) => routes.push({ path, handler }),
      post: () => {},
    };
    mountOidcProvider(app, await providerFor());
    const paths = routes.map(r => r.path);
    assert.ok(paths.includes('/.well-known/openid-configuration'));
    assert.ok(paths.includes('/.well-known/jwks.json'));
    assert.ok(paths.includes('/userinfo'));
    assert.ok(paths.includes('/end_session'));
    assert.ok(paths.includes('/check_session'));

    // Invoke the discovery handler through a mock res.
    const discovery = routes.find(r => r.path === '/.well-known/openid-configuration').handler;
    const rec = mockRes();
    await discovery({ method: 'GET', url: '/.well-known/openid-configuration', headers: {}, query: {} }, rec);
    assert.equal(rec.statusCode, 200);
    assert.equal(JSON.parse(rec.body).issuer, ISSUER);
  });
});

describe('client fastify login plugin', () => {
  it('runs a browser login round-trip against a stub OP', async () => {
    const signer = await makeSigner();
    const holder = { idToken: '' };
    const as = await startStubAS({
      publicJwks: [signer.publicJwk],
      token: () => ({ access_token: 'at', token_type: 'Bearer', id_token: holder.idToken }),
      userinfo: () => ({ sub: 'user-1', email: 'u@e.com' }),
    });
    cleanups.push(as.close);

    const client = createClient({
      issuer: as.issuer,
      clientId: CLIENT_ID,
      redirectUri: 'https://app.example.com/callback',
      jwksOptions: { allowInsecure: true },
    });

    let captured;
    const app = Fastify();
    cleanups.push(() => app.close());
    await app.register(oidcLoginPlugin, {
      client,
      cookie: { secure: false, secret: 'oidc-flow-secret-0123456789abcdef-xyz' },
      onSuccess: ({ reply, claims }) => {
        captured = claims;
        reply.status(200).send('ok');
      },
    });
    await app.ready();

    const start = await app.inject({ method: 'GET', url: '/login' });
    assert.equal(start.statusCode, 302);
    const authUrl = new URL(start.headers.location);
    const nonce = authUrl.searchParams.get('nonce');
    const state = authUrl.searchParams.get('state');
    const session = cookieValue(start.headers['set-cookie'], 'oidc_flow');

    holder.idToken = await signer.mint({ iss: as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce }, { expiresIn: '5m' });

    const cb = await app.inject({
      method: 'GET',
      url: `/callback?code=abc&state=${encodeURIComponent(state)}`,
      headers: { cookie: `oidc_flow=${session}` },
    });
    assert.equal(cb.statusCode, 200);
    assert.equal(captured.sub, 'user-1');
  });
});

function mockRes() {
  return {
    statusCode: 0,
    headers: {},
    body: '',
    status(code) {
      this.statusCode = code;
      return this;
    },
    getHeader(name) {
      return this.headers[name];
    },
    setHeader(name, value) {
      this.headers[name] = value;
    },
    send(body) {
      this.body = body;
      return this;
    },
  };
}

/** @param {string|string[]|undefined} setCookie @param {string} name */
function cookieValue(setCookie, name) {
  const list = Array.isArray(setCookie) ? setCookie : [setCookie];
  for (const raw of list) {
    if (typeof raw === 'string' && raw.startsWith(`${name}=`)) {
      return raw.slice(name.length + 1).split(';')[0];
    }
  }
  return undefined;
}

describe('oidc flow cookie hardening', () => {
  const SECRET = 'oidc-flow-secret-0123456789abcdef-xyz';
  const fakeClient = {
    authorize: async () => ({ url: 'https://op.example/auth', session: '{"state":"s","createdAt":1}' }),
    handleCallback: async () => {
      throw new Error('callback failed');
    },
  };

  it('requires cookie.secret', () => {
    assert.throws(() => oidcLogin({ client: fakeClient }), /cookie\.secret/);
    assert.throws(() => oidcLogin({ client: fakeClient, cookie: { secret: 'short' } }), /32 bytes/);
  });

  it('signs the session, can encrypt it, and uses a __Host- name by default', async () => {
    const { start } = oidcLogin({ client: fakeClient, cookie: { secret: SECRET } });
    const res = mockRes();
    res.redirect = () => {};
    await start({}, res, () => {});
    const header = String(res.headers['Set-Cookie']);
    assert.ok(header.startsWith('__Host-oidc_flow='), header);
    assert.match(decodeURIComponent(header.split(';')[0]), /\}\.[\w-]{43}$/, 'HMAC signature appended');

    const enc = oidcLogin({ client: fakeClient, cookie: { secret: SECRET, seal: 'jwe' } });
    const res2 = mockRes();
    res2.redirect = () => {};
    await enc.start({}, res2, () => {});
    assert.ok(!decodeURIComponent(String(res2.headers['Set-Cookie'])).includes('state'), 'ciphertext only');
  });

  it('rejects a forged cookie and expires it on failure', async () => {
    const { callback } = oidcLogin({ client: fakeClient, cookie: { secret: SECRET } });
    const res = mockRes();
    let failure;
    await callback({ headers: { cookie: '__Host-oidc_flow=eyJzdGF0ZSI6InMifQ' }, query: {} }, res, e => (failure = e));
    assert.match(failure.message, /tampered/);
    assert.match(String(res.headers['Set-Cookie']), /^__Host-oidc_flow=;.*Max-Age=0/i);
  });
});

describe('client express onError', () => {
  it('receives start and callback failures instead of next()', async () => {
    const failing = {
      authorize: async () => {
        throw new Error('start failed');
      },
      handleCallback: async () => ({}),
    };
    const seen = [];
    const { start, callback } = oidcLogin({
      client: failing,
      cookie: { secret: 'oidc-flow-secret-0123456789abcdef-xyz' },
      onError: ({ error }) => seen.push(error.message),
    });
    const res = { getHeader: () => undefined, setHeader: () => {} };
    const next = () => assert.fail('next() must not run');
    await start({}, res, next);
    await callback({ headers: {}, query: {} }, res, next);
    assert.deepEqual(seen, ['start failed', 'missing or tampered flow cookie']);
  });
});

describe('client express login cookies', () => {
  it('keeps cookies set earlier in the chain', async () => {
    const app = express();
    app.use((_req, res, next) => {
      res.setHeader('Set-Cookie', 'a=1');
      next();
    });
    const client = {
      authorize: async () => ({ url: 'https://op.example/auth', session: '{"state":"s","createdAt":1}' }),
      handleCallback: async () => ({}),
    };
    mountOidcLogin(app, { client, cookie: { secret: 'oidc-flow-secret-0123456789abcdef-xyz' } });
    const server = app.listen(0, '127.0.0.1');
    await new Promise(resolve => server.once('listening', resolve));
    cleanups.push(() => new Promise(resolve => server.close(resolve)));
    const base = `http://127.0.0.1:${server.address().port}`;

    const start = await fetch(`${base}/login`, { redirect: 'manual' });
    const [first, flow, ...rest] = start.headers.getSetCookie();
    assert.equal(first, 'a=1');
    assert.ok(flow.startsWith('__Host-oidc_flow='), flow);
    assert.equal(rest.length, 0);

    const cb = await fetch(`${base}/callback`, { headers: { cookie: flow.split(';')[0] } });
    const cookies = cb.headers.getSetCookie();
    assert.equal(cb.status, 204);
    assert.equal(cookies[0], 'a=1');
    assert.ok(cookies[1].startsWith('__Host-oidc_flow=;'), cookies[1]);
    assert.equal(cookies.length, 2);
  });
});

describe('client fastify onError', () => {
  const cookie = { secure: false, secret: 'oidc-flow-secret-0123456789abcdef-xyz' };
  const failing = {
    authorize: async () => {
      throw new Error('authorize failed');
    },
    handleCallback: async () => ({}),
  };

  async function appWith(options) {
    const app = Fastify();
    cleanups.push(() => app.close());
    await app.register(oidcLoginPlugin, { client: failing, cookie, ...options });
    await app.ready();
    return app;
  }

  it('hands start and callback failures to onError', async () => {
    const seen = [];
    const app = await appWith({
      onError: ({ request, reply, error }) => {
        seen.push([request.method, error.message]);
        return reply.status(418).send('handled');
      },
    });

    const start = await app.inject({ method: 'GET', url: '/login' });
    assert.equal(start.statusCode, 418);

    const cb = await app.inject({ method: 'GET', url: '/callback?code=abc' });
    assert.equal(cb.statusCode, 418);
    assert.match(String(cb.headers['set-cookie']), /^oidc_flow=;.*Max-Age=0/i);
    assert.deepEqual(seen, [
      ['GET', 'authorize failed'],
      ['GET', 'missing or tampered flow cookie'],
    ]);
  });

  it('leaves failures to Fastify without onError', async () => {
    const app = await appWith({});
    const res = await app.inject({ method: 'GET', url: '/login' });
    assert.equal(res.statusCode, 500);
    assert.equal(JSON.parse(res.body).message, 'authorize failed');
  });
});

describe('client express async onSuccess', () => {
  const SECRET = 'oidc-flow-secret-0123456789abcdef-xyz';
  const client = {
    authorize: async () => ({ url: 'https://op.example/auth', session: '{"state":"s","createdAt":1}' }),
    handleCallback: async () => ({ claims: { sub: 'user-1' } }),
  };
  const failing = async () => {
    throw new Error('db down');
  };

  /**
   * Run start for a sealed flow cookie, then call the callback the way
   * Express 4 does: its returned promise is ignored.
   */
  async function dispatch(config) {
    const login = oidcLogin({ client, cookie: { secret: SECRET }, ...config });
    const started = mockRes();
    started.redirect = () => {};
    await login.start({}, started, () => {});
    const cookie = String(started.headers['Set-Cookie']).split(';')[0];

    const rejections = [];
    const onRejection = reason => rejections.push(reason);
    process.on('unhandledRejection', onRejection);
    const nextCalls = [];
    try {
      login.callback({ headers: { cookie }, query: { code: 'c', state: 's' } }, mockRes(), err => nextCalls.push(err));
      await new Promise(resolve => setTimeout(resolve, 20));
    } finally {
      process.off('unhandledRejection', onRejection);
    }
    return { nextCalls, rejections };
  }

  it('routes a rejecting async onSuccess to onError', async () => {
    const seen = [];
    const { nextCalls, rejections } = await dispatch({
      onSuccess: failing,
      onError: ({ error }) => seen.push(error.message),
    });
    assert.deepEqual(seen, ['db down']);
    assert.deepEqual(nextCalls, []);
    assert.deepEqual(rejections, []);
  });

  it('routes a rejecting async onSuccess to next without onError', async () => {
    const { nextCalls, rejections } = await dispatch({ onSuccess: failing });
    assert.deepEqual(
      nextCalls.map(e => e.message),
      ['db down'],
    );
    assert.deepEqual(rejections, []);
  });

  it('routes a rejecting async onError to next', async () => {
    const { nextCalls, rejections } = await dispatch({
      onSuccess: failing,
      onError: async () => {
        throw new Error('logger down');
      },
    });
    assert.deepEqual(
      nextCalls.map(e => e.message),
      ['logger down'],
    );
    assert.deepEqual(rejections, []);
  });

  it('does not touch the cookie header again once onSuccess has answered', async () => {
    const login = oidcLogin({
      client,
      cookie: { secret: SECRET },
      onSuccess: async ({ res }) => {
        res.headersSent = true;
        throw new Error('after send');
      },
      onError: () => {},
    });
    const started = mockRes();
    started.redirect = () => {};
    await login.start({}, started, () => {});
    const cookie = String(started.headers['Set-Cookie']).split(';')[0];
    const res = mockRes();
    const writes = [];
    res.setHeader = (name, value) => {
      if (res.headersSent) {
        throw new Error('ERR_HTTP_HEADERS_SENT');
      }
      writes.push(value);
    };
    await login.callback({ headers: { cookie }, query: {} }, res, () => {});
    assert.equal(writes.length, 1);
  });
});

describe('provider fastify plugin with a slow onSend hook', () => {
  it('sends each response once', async () => {
    // An async route handler that sends without returning the reply makes
    // Fastify send a second time while `onSend` hooks still hold the first
    // response (reply.sent is false until it has ended).
    const { setImmediate: tick } = await import('node:timers/promises');
    const app = Fastify({ logger: false });
    cleanups.push(() => app.close());
    await app.register(oidcProviderPlugin, { provider: await providerFor() });
    let sends = 0;
    let errors = 0;
    app.addHook('onSend', async (_req, _reply, payload) => {
      sends++;
      await tick();
      return payload;
    });
    app.addHook('onError', async () => {
      errors++;
    });
    await app.ready();
    const res = await app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    await tick();
    assert.equal(res.statusCode, 200);
    assert.equal(JSON.parse(res.body).issuer, ISSUER);
    assert.equal(sends, 1, 'one response only');
    assert.equal(errors, 0);
  });
});

describe('provider discovery path', () => {
  it('serves openid-configuration below an issuer that has a path (OIDC Discovery §4)', async () => {
    const { providerRoutes } = await import('../src/provider/routes.js');
    const root = providerRoutes(await providerFor());
    assert.equal(root.discovery.path, '/.well-known/openid-configuration');
    const tenant = providerRoutes(await providerFor({ issuer: 'https://auth.example.com/t1/' }));
    assert.equal(tenant.discovery.path, '/t1/.well-known/openid-configuration');
    const multiSlash = providerRoutes(await providerFor({ issuer: 'https://auth.example.com/t1///' }));
    assert.equal(multiSlash.discovery.path, '/t1/.well-known/openid-configuration');

    const slashes = '/'.repeat(50_000);
    const provider = await providerFor({ issuer: `https://auth.example.com${slashes}a` });
    const start = performance.now();
    const routes = providerRoutes(provider);
    assert.ok(performance.now() - start < 50, 'providerRoutes must finish in < 50 ms on adversarial issuer');
    assert.equal(routes.discovery.path, `${slashes}a/.well-known/openid-configuration`);
  });
});

describe('discovery ownership does not depend on mount order', () => {
  async function serverAndProvider() {
    const { createServer } = await import('@exortek/oauth2/server');
    const { generateKeyPairSync } = await import('node:crypto');
    const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const server = createServer({
      issuer: ISSUER,
      jwksUri: `${ISSUER}/.well-known/jwks.json`,
      clients: [
        {
          clientId: 'app',
          clientSecret: 's3cret-value-strong',
          tokenEndpointAuthMethod: 'client_secret_post',
          redirectUris: ['https://app.example.com/cb'],
          grantTypes: ['authorization_code'],
          scope: ['openid'],
        },
      ],
      grants: ['authorization_code'],
      tokens: { issue() {}, introspect() {} },
      authenticateUser: () => null,
      oidc: { idToken: { signingKey: kp.privateKey, alg: 'ES256' } },
    });
    const signer = await makeSigner();
    const create = () =>
      createProvider({
        issuer: ISSUER,
        server,
        jwks: [signer.publicJwk],
        logout: { postLogoutRedirectUris: ['https://app.example.com/out'] },
      });
    return { server, create };
  }

  it('fastify: server mounted before the provider exists', async () => {
    const { oauth2ServerPlugin } = await import('@exortek/oauth2/server/fastify');
    const { server, create } = await serverAndProvider();
    const app = Fastify();
    cleanups.push(() => app.close());
    await app.register(oauth2ServerPlugin, { server });
    await app.register(oidcProviderPlugin, { provider: create() });
    await app.ready();
    const res = await app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
    assert.equal(JSON.parse(res.body).end_session_endpoint, `${ISSUER}/end_session`);
  });

  it('express: server mounted before the provider exists', async () => {
    const { mountOAuth2Server } = await import('@exortek/oauth2/server/express');
    const { server, create } = await serverAndProvider();
    const app = express();
    mountOAuth2Server(app, server);
    mountOidcProvider(app, create());
    const listener = app.listen(0, '127.0.0.1');
    await new Promise(resolve => listener.once('listening', resolve));
    cleanups.push(() => new Promise(resolve => listener.close(resolve)));
    const res = await fetch(`http://127.0.0.1:${listener.address().port}/.well-known/openid-configuration`);
    assert.equal((await res.json()).end_session_endpoint, `${ISSUER}/end_session`);
  });
});
