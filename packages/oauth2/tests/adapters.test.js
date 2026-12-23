// Coverage for the framework adapters — the thin req/res translation layer
// around the framework-agnostic server core (audit §4.5).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { expressHandler, mountOAuth2Server } from '../src/server/middleware/express.js';
import { oauth2ServerPlugin } from '../src/server/middleware/fastify.js';
import { buildServer } from './helpers/server.js';

/** A minimal Express `res` double. */
function fakeRes() {
  return {
    statusCode: undefined,
    headers: {},
    body: undefined,
    status(code) {
      this.statusCode = code;
      return this;
    },
    setHeader(name, value) {
      this.headers[name] = value;
    },
    send(body) {
      this.body = body;
    },
  };
}

test('express: a handler writes status, headers, and body onto res', async () => {
  const { server } = buildServer();
  const res = fakeRes();
  await expressHandler(server.metadata)(
    { method: 'GET', url: '/.well-known/oauth-authorization-server', headers: {} },
    res,
  );
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['content-type'], 'application/json');
  assert.equal(JSON.parse(res.body).issuer, 'https://as.example.com');
});

test('express: an unexpected throw is masked as server_error, not leaked', async () => {
  const res = fakeRes();
  const boom = () => {
    throw new Error('internal detail that must not leak');
  };
  await expressHandler(boom)({ method: 'GET', url: '/x', headers: {} }, res);
  assert.equal(res.statusCode, 500);
  assert.equal(JSON.parse(res.body).error, 'server_error');
  assert.doesNotMatch(res.body, /internal detail/);
});

test('express: mountOAuth2Server registers every endpoint', () => {
  const routes = [];
  const app = { get: p => routes.push(['GET', p]), post: p => routes.push(['POST', p]) };
  const { server } = buildServer({
    grants: ['authorization_code', 'refresh_token', 'urn:ietf:params:oauth:grant-type:device_code'],
  });
  mountOAuth2Server(app, server);
  const paths = routes.map(r => r[1]);
  for (const p of ['/authorize', '/token', '/revoke', '/introspect', '/par', '/device_authorization']) {
    assert.ok(paths.includes(p), `mounts ${p}`);
  }
});

test('fastify: the server plugin registers routes and drives one end-to-end', async () => {
  const routes = new Map();
  const fastify = {
    route({ method, url, handler }) {
      routes.set(`${method} ${url}`, handler);
    },
  };
  const { server } = buildServer();
  await oauth2ServerPlugin(fastify, { server });
  assert.ok(routes.has('GET /authorize'));
  assert.ok(routes.has('POST /token'));

  // Drive the metadata route through a fake reply.
  const reply = {
    statusCode: undefined,
    headers: {},
    body: undefined,
    status(code) {
      this.statusCode = code;
      return this;
    },
    header(name, value) {
      this.headers[name] = value;
    },
    send(body) {
      this.body = body;
    },
  };
  await routes.get('GET /.well-known/oauth-authorization-server')(
    { method: 'GET', url: '/.well-known/oauth-authorization-server', headers: {} },
    reply,
  );
  assert.equal(reply.statusCode, 200);
  assert.equal(JSON.parse(reply.body).issuer, 'https://as.example.com');
});

test('fastify: the server plugin requires a { server }', async () => {
  await assert.rejects(() => oauth2ServerPlugin({ route() {} }, {}), /createServer/);
});

function openidRoutes(server, options) {
  const paths = [];
  const app = {};
  for (const m of ['get', 'post']) {
    app[m] = p => paths.push(p);
  }
  mountOAuth2Server(app, server, options);
  return paths.filter(p => p.endsWith('openid-configuration'));
}

test('express: a single owner serves openid-configuration', () => {
  const { server } = buildServer();
  server._config.oidcEnabled = true;
  assert.equal(openidRoutes(server).length, 1, 'OP serves it by default');
  assert.equal(openidRoutes(server, { openidConfiguration: false }).length, 0, 'explicit opt-out');
  server._config.oidcDiscoveryClaimed = true;
  assert.equal(openidRoutes(server).length, 0, 'a provider that claimed the path owns it');
  assert.equal(openidRoutes(server, { openidConfiguration: true }).length, 1, 'explicit opt-in wins');
});

test('fastify: a claimed discovery path is not registered twice', async () => {
  const { default: Fastify } = await import('fastify');
  const { server } = buildServer();
  server._config.oidcEnabled = true;
  server._config.oidcDiscoveryClaimed = true;
  const app = Fastify();
  await app.register(oauth2ServerPlugin, { server });
  await app.ready();
  const res = await app.inject({ method: 'GET', url: '/.well-known/openid-configuration' });
  assert.equal(res.statusCode, 404);
  await app.close();
});

/** The authorization request a form-encoded POST carries. */
function authorizationForm() {
  return new URLSearchParams({
    client_id: 'app',
    redirect_uri: 'https://app.example.com/cb',
    response_type: 'code',
    code_challenge: 'a'.repeat(43),
    code_challenge_method: 'S256',
  }).toString();
}

test('express: mountOAuth2Server answers a form-encoded POST to /authorize', async () => {
  const { default: express } = await import('express');
  const app = express();
  app.use(express.urlencoded({ extended: false }));
  mountOAuth2Server(app, buildServer().server);
  const listener = app.listen(0, '127.0.0.1');
  await new Promise(resolve => listener.once('listening', resolve));
  try {
    const res = await fetch(`http://127.0.0.1:${listener.address().port}/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: authorizationForm(),
    });
    assert.equal(res.status, 302);
    assert.ok(new URL(res.headers.get('location')).searchParams.get('code'));
  } finally {
    await new Promise(resolve => listener.close(resolve));
  }
});

test('fastify: the server plugin answers a form-encoded POST to /authorize', async () => {
  const { default: Fastify } = await import('fastify');
  const app = Fastify();
  app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) =>
    done(null, body),
  );
  await app.register(oauth2ServerPlugin, { server: buildServer().server });
  try {
    const res = await app.inject({
      method: 'POST',
      url: '/authorize',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: authorizationForm(),
    });
    assert.equal(res.statusCode, 302);
    assert.ok(new URL(res.headers.location).searchParams.get('code'));
  } finally {
    await app.close();
  }
});

test('fastify: the server plugin answers a form-encoded token request', async () => {
  const { default: Fastify } = await import('fastify');
  const app = Fastify();
  app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) =>
    done(null, body),
  );
  await app.register(oauth2ServerPlugin, { server: buildServer().server });
  try {
    const res = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'grant_type=client_credentials&client_id=app&client_secret=s3cret-value-strong',
    });
    assert.equal(res.statusCode, 200);
    assert.equal(res.json().token_type, 'Bearer');
  } finally {
    await app.close();
  }
});

test('fastify: the server plugin sends once while a slow onSend hook holds the response', async () => {
  // An async route handler that sends without returning the reply makes
  // Fastify send a second time while `onSend` hooks still hold the first
  // response (reply.sent is false until it has ended).
  const { default: Fastify } = await import('fastify');
  const { setImmediate: tick } = await import('node:timers/promises');
  const app = Fastify({ logger: false });
  await app.register(oauth2ServerPlugin, { server: buildServer().server });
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
  try {
    const res = await app.inject({ method: 'GET', url: '/.well-known/oauth-authorization-server' });
    await tick();
    assert.equal(res.statusCode, 200);
    assert.ok(JSON.parse(res.body).issuer);
    assert.equal(sends, 1, 'one response only');
    assert.equal(errors, 0);
  } finally {
    await app.close();
  }
});

test('fastify: the server plugin parses form bodies on an app without a form parser', async () => {
  const Fastify = (await import('fastify')).default;
  const { oauth2ServerPlugin } = await import('../src/server/middleware/fastify.js');
  const { server } = buildServer();
  const app = Fastify();
  await app.register(oauth2ServerPlugin, { server });
  app.post('/elsewhere', async () => 'ok');
  await app.ready();
  try {
    const res = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'grant_type=client_credentials&client_id=app&client_secret=s3cret-value-strong&scope=read',
    });
    assert.notEqual(res.statusCode, 415);
    assert.equal(JSON.parse(res.body).token_type, 'Bearer');
    // The parser is scoped to the plugin's routes, not added to the whole app.
    const other = await app.inject({
      method: 'POST',
      url: '/elsewhere',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'a=b',
    });
    assert.equal(other.statusCode, 415);
  } finally {
    await app.close();
  }
});
