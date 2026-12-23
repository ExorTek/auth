// Pins the route table both server adapters register: methods, paths, order,
// handler wiring and the openid-configuration decision, on real app instances.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';

import { mountOAuth2Server } from '../src/server/middleware/express.js';
import { oauth2ServerPlugin } from '../src/server/middleware/fastify.js';

const HANDLERS = [
  'metadata',
  'openidConfiguration',
  'authorize',
  'token',
  'revoke',
  'introspect',
  'par',
  'deviceAuthorization',
  'register',
];

const ENDPOINT_URLS = {
  authorization: 'https://as.example.com/authz',
  token: 'https://as.example.com/t/token',
  introspection: 'https://as.example.com/introspect',
  revocation: 'https://as.example.com/revoke',
  par: 'https://as.example.com/par',
  deviceAuthorization: 'https://as.example.com/device_authorization',
  registration: 'https://as.example.com/register',
};

/** A server double whose handlers answer with their own name. */
function stubServer(config = {}) {
  const server = {
    _config: {
      issuer: 'https://as.example.com',
      endpoints: ENDPOINT_URLS,
      grantTypes: ['authorization_code', 'urn:ietf:params:oauth:grant-type:device_code'],
      oidcEnabled: false,
      registrationEnabled: false,
      ...config,
    },
  };
  for (const name of HANDLERS) {
    server[name] = () => ({ status: 200, headers: { 'x-handler': name }, body: '' });
  }
  return server;
}

const AS_METADATA = ['GET /.well-known/oauth-authorization-server metadata'];
const OPENID = ['GET /.well-known/openid-configuration openidConfiguration'];
const ENDPOINTS = [
  'GET /authz authorize',
  'POST /authz authorize',
  'POST /t/token token',
  'POST /revoke revoke',
  'POST /introspect introspect',
  'POST /par par',
  'POST /device_authorization deviceAuthorization',
];
const REGISTER = ['POST /register register'];

const CASES = [
  { name: 'plain authorization server', config: {}, expected: [...AS_METADATA, ...ENDPOINTS] },
  {
    name: 'OpenID Provider with registration',
    config: { oidcEnabled: true, registrationEnabled: true },
    expected: [...AS_METADATA, ...OPENID, ...ENDPOINTS, ...REGISTER],
  },
  {
    name: 'claimed discovery path',
    config: { oidcEnabled: true, oidcDiscoveryClaimed: true },
    expected: [...AS_METADATA, ...ENDPOINTS],
  },
  {
    name: 'openidConfiguration: false',
    config: { oidcEnabled: true },
    options: { openidConfiguration: false },
    expected: [...AS_METADATA, ...ENDPOINTS],
  },
  {
    name: 'openidConfiguration: true with a basePath',
    config: {},
    options: { openidConfiguration: true, basePath: '/oauth' },
    expected: [...AS_METADATA, ...OPENID, ...ENDPOINTS].map(route => route.replace(' /', ' /oauth/')),
  },
  {
    name: 'issuer with a path (RFC 8414 §3.1, OIDC Discovery §4)',
    config: { issuer: 'https://as.example.com/t1/', oidcEnabled: true },
    expected: [
      'GET /.well-known/oauth-authorization-server/t1 metadata',
      'GET /t1/.well-known/openid-configuration openidConfiguration',
      ...ENDPOINTS,
    ],
  },
  {
    name: 'an endpoint switched off with an empty string',
    config: { endpoints: { ...ENDPOINT_URLS, par: '', deviceAuthorization: undefined } },
    expected: [...AS_METADATA, ...ENDPOINTS.filter(route => !/ par$| deviceAuthorization$/.test(route))],
  },
];

async function expressRoutes(server, options) {
  const app = express();
  mountOAuth2Server(app, server, options);
  // Express 5 exposes the router as `app.router`; Express 4 keeps it in
  // `app._router` and throws on `app.router`.
  const registered = (app._router ?? app.router).stack
    .filter(layer => layer.route)
    .map(layer => ({ method: layer.route.stack[0].method.toUpperCase(), path: layer.route.path }));

  const listener = app.listen(0, '127.0.0.1');
  await new Promise(resolve => listener.once('listening', resolve));
  try {
    const out = [];
    for (const { method, path } of registered) {
      const res = await fetch(`http://127.0.0.1:${listener.address().port}${path}`, { method });
      out.push(`${method} ${path} ${res.headers.get('x-handler')}`);
    }
    return out;
  } finally {
    await new Promise(resolve => listener.close(resolve));
  }
}

async function fastifyRoutes(server, options) {
  const app = Fastify();
  const registered = [];
  app.addHook('onRoute', ({ method, url }) => {
    // Fastify adds a HEAD twin for every GET on its own.
    if (method !== 'HEAD') {
      registered.push({ method, url });
    }
  });
  await app.register(oauth2ServerPlugin, { server, ...options });
  try {
    await app.ready();
    const out = [];
    for (const { method, url } of registered) {
      const res = await app.inject({ method, url });
      out.push(`${method} ${url} ${res.headers['x-handler']}`);
    }
    return out;
  } finally {
    await app.close();
  }
}

for (const { name, config, options, expected } of CASES) {
  test(`both adapters register the same routes: ${name}`, async () => {
    assert.deepEqual(await expressRoutes(stubServer(config), options), expected);
    assert.deepEqual(await fastifyRoutes(stubServer(config), options), expected);
  });
}

test('createServer: an empty endpoint string switches the endpoint off; authorization and token cannot be', async () => {
  const { buildServer, body } = await import('./helpers/server.js');
  const { server } = buildServer({ endpoints: { par: '' } });
  assert.equal(body(server.metadata()).pushed_authorization_request_endpoint, undefined);
  assert.equal(body(server.metadata()).require_pushed_authorization_requests, undefined);
  for (const name of ['authorization', 'token']) {
    assert.throws(
      () => buildServer({ endpoints: { [name]: '' } }),
      err => err.code === 'INVALID_ARGUMENT',
    );
  }
});
