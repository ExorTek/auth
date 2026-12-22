import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import Fastify from 'fastify';
import { corsMiddleware, securityMiddleware } from '../src/middleware/express.js';
import { corsPlugin, securityPlugin } from '../src/middleware/fastify.js';

const ALLOWED = { origin: 'https://other.example.com' };

// `fetch` refuses to set Host, so both adapters are driven through node:http / inject.
async function expressRequest({ headers, method = 'POST', trustProxy = false, middleware = corsMiddleware(ALLOWED) }) {
  const app = express();
  app.set('trust proxy', trustProxy);
  app.use(middleware);
  app.all('/x', (_req, res) => res.json({ ok: true }));
  // Loopback, not the wildcard: see the helper in middleware.express.test.js.
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  try {
    return await new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: server.address().port, path: '/x', method, headers }, res => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
      });
      req.on('error', reject);
      req.end();
    });
  } finally {
    server.close();
  }
}

async function fastifyRequest({
  headers,
  method = 'POST',
  trustProxy = false,
  plugin = corsPlugin,
  options = ALLOWED,
}) {
  const app = Fastify({ logger: false, trustProxy });
  await app.register(plugin, options);
  app.route({ method: ['GET', 'POST'], url: '/x', handler: async () => ({ ok: true }) });
  await app.ready();
  try {
    const res = await app.inject({ method, url: '/x', headers });
    return { status: res.statusCode, headers: res.headers };
  } finally {
    await app.close();
  }
}

const PASS = [
  ['exact match', { host: 'app.example.com', origin: 'http://app.example.com' }],
  ['with a port', { host: 'app.example.com:3000', origin: 'http://app.example.com:3000' }],
  ['host case differs', { host: 'App.Example.COM', origin: 'http://app.example.com' }],
  ['default port spelled out in Host', { host: 'app.example.com:80', origin: 'http://app.example.com' }],
  ['IPv6 literal', { host: '[::1]:3000', origin: 'http://[::1]:3000' }],
];

const DENY = [
  ['other host', { host: 'app.example.com', origin: 'http://evil.example.com' }],
  ['other scheme', { host: 'app.example.com', origin: 'https://app.example.com' }],
  ['other port', { host: 'app.example.com', origin: 'http://app.example.com:8080' }],
  ['opaque origin', { host: 'app.example.com', origin: 'null' }],
  ['Host carrying userinfo', { host: 'x@app.example.com', origin: 'http://app.example.com' }],
  ['Host carrying a path', { host: 'app.example.com/x', origin: 'http://app.example.com' }],
  [
    'forwarded headers from an untrusted client',
    {
      host: 'app.example.com',
      origin: 'https://evil.example.com',
      'x-forwarded-host': 'evil.example.com',
      'x-forwarded-proto': 'https',
    },
  ],
];

const FORWARDED = {
  host: 'internal:3000',
  origin: 'https://app.example.com',
  'x-forwarded-host': 'app.example.com',
  'x-forwarded-proto': 'https',
};

for (const [adapter, request] of [
  ['express', expressRequest],
  ['fastify', fastifyRequest],
]) {
  for (const [name, headers] of PASS) {
    test(`${adapter}: same-origin request passes without CORS headers (${name})`, async () => {
      const res = await request({ headers });
      assert.equal(res.status, 200);
      assert.equal(res.headers['access-control-allow-origin'], undefined);
      assert.equal(res.headers.vary, 'Origin');
    });
  }

  for (const [name, headers] of DENY) {
    test(`${adapter}: still 403 (${name})`, async () => {
      assert.equal((await request({ headers })).status, 403);
    });
  }

  test(`${adapter}: a trusted proxy's forwarded host and proto define the own origin`, async () => {
    assert.equal((await request({ headers: FORWARDED, trustProxy: true })).status, 200);
    assert.equal((await request({ headers: FORWARDED })).status, 403);
  });
}

test('express: securityMiddleware passes a same-origin request', async () => {
  const res = await expressRequest({
    headers: { host: 'app.example.com', origin: 'http://app.example.com' },
    middleware: securityMiddleware({ cors: ALLOWED }),
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers['access-control-allow-origin'], undefined);
});

test('fastify: securityPlugin passes a same-origin request', async () => {
  const res = await fastifyRequest({
    headers: { host: 'app.example.com', origin: 'http://app.example.com' },
    plugin: securityPlugin,
    options: { cors: ALLOWED },
  });
  assert.equal(res.status, 200);
  assert.equal(res.headers['access-control-allow-origin'], undefined);
});
