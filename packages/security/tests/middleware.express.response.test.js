import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import express from 'express';
import { rateLimit } from '../src/index.js';
import { corsMiddleware, csrfMiddleware, rateLimitMiddleware } from '../src/middleware/express.js';

/*
 * Pins the exact wire form of every JSON denial the Express adapter writes.
 * `Content-Length` matters: a writer that commits headers before `end()`
 * would switch these responses to chunked encoding.
 */

const SECRET = 'x'.repeat(32);
const VOLATILE = new Set(['date', 'connection', 'keep-alive']);

async function send(port, method, headers) {
  const req = http.request({ host: '127.0.0.1', port, method, path: '/', headers, agent: false });
  req.end();
  const [res] = await once(req, 'response');
  const chunks = [];
  for await (const chunk of res) {
    chunks.push(chunk);
  }
  const sent = [];
  for (let i = 0; i < res.rawHeaders.length; i += 2) {
    const name = res.rawHeaders[i];
    if (!VOLATILE.has(name.toLowerCase())) {
      sent.push(`${name}: ${res.rawHeaders[i + 1]}`);
    }
  }
  return { status: res.statusCode, headers: sent, body: Buffer.concat(chunks).toString('utf8') };
}

/** The response to the last of `requests` sequential requests. */
async function lastResponse(middleware, requests) {
  const app = express();
  app.disable('x-powered-by');
  app.use(middleware);
  app.use((_req, res) => res.end());
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    let res;
    for (const { method = 'GET', headers = {} } of requests) {
      res = await send(server.address().port, method, headers);
    }
    return res;
  } finally {
    server.close();
  }
}

function assertJson(res, status, body, extraHeaders = []) {
  assert.equal(res.status, status);
  assert.equal(res.body, body);
  assert.deepEqual(res.headers, [
    ...extraHeaders,
    'Content-Type: application/json',
    `Content-Length: ${Buffer.byteLength(body)}`,
  ]);
}

test('express wire: a refused origin', async () => {
  const res = await lastResponse(corsMiddleware({ origin: 'https://app.example.com' }), [
    { headers: { origin: 'https://evil.example' } },
  ]);
  assertJson(res, 403, '{"error":"ForbiddenOrigin"}', ['Vary: Origin']);
});

test('express wire: every CSRF refusal', async () => {
  const cases = [
    [{}, {}],
    [{ fetchMetadata: true }, { 'sec-fetch-site': 'cross-site' }],
    [{ mode: 'session', getSessionId: () => 's1' }, {}],
  ];
  for (const [options, headers] of cases) {
    const res = await lastResponse(csrfMiddleware({ secret: SECRET, ...options }), [{ method: 'POST', headers }]);
    assertJson(res, 403, '{"error":"CsrfInvalid"}');
  }
});

const noHeaders = { retryAfter: false, remaining: false, limit: false, reset: false };

function limited(options, storeOptions) {
  const store = rateLimit.stores.memory(storeOptions);
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  return { store, middleware: rateLimitMiddleware({ limiter, keyGenerator: () => 'k', ...options }) };
}

test('express wire: over the limit, with and without an onDenied that sends nothing', async () => {
  for (const onDenied of [undefined, () => undefined]) {
    const { store, middleware } = limited({ headers: noHeaders, onDenied });
    const res = await lastResponse(middleware, [{}, {}]);
    const { retryAfter } = JSON.parse(res.body);
    const body = `{"error":"RateLimited","message":"Rate limit exceeded. Retry in ${retryAfter}s.","retryAfter":${retryAfter}}`;
    assertJson(res, 429, body);
    store._stop();
  }
});

test('express wire: an unattributable request refused', async () => {
  const { store, middleware } = limited({ keyGenerator: () => '', onMissingKey: 'deny' });
  const res = await lastResponse(middleware, [{}]);
  assertJson(res, 429, '{"error":"RateLimited","message":"Request could not be attributed to a client"}');
  store._stop();
});

test('express wire: a full store', async () => {
  const { store, middleware } = limited({ keyGenerator: req => req.headers['x-key'] }, { maxKeys: 1 });
  const a = { headers: { 'x-key': 'a' } };
  const res = await lastResponse(middleware, [a, a, { headers: { 'x-key': 'b' } }]);
  assertJson(res, 429, '{"error":"RateLimited","message":"Too many clients are being tracked; try again later"}');
  store._stop();
});
