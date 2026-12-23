/**
 * A form_post callback body past the cap is refused without reading the rest
 * of the upload, and web and API mode cannot share one POST callback route.
 */
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';

import { ErrorCode } from '../src/internal/errors.js';
import { mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLoginPlugin } from '../src/middleware/fastify.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';

const formPostOauth = () => ({
  authorize: async () => ({ url: 'https://idp.test/authorize', session: 'flow', warnings: [] }),
  callback: async () => ({ tokens: { access_token: 'AT' }, user: { sub: 'u1' }, warnings: [] }),
  callbackMethod: () => 'POST',
  providers: ['apple'],
});

async function expressServer(t) {
  const app = express();
  mountOAuthLogin(app, { oauth: formPostOauth(), cookie: { secret: SECRET }, onSuccess: ({ res }) => res.end('ok') });
  app.use((err, _req, res, _next) => res.status(400).end(err.code));
  const server = app.listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => server.close());
  return server.address().port;
}

/**
 * Send the request head and `body`, never the rest; resolve with the
 * response text once the server answers and closes the connection.
 */
function partialPost(port, head, body) {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1', () => socket.write(`${head}\r\n\r\n${body}`));
    let text = '';
    socket.on('data', chunk => (text += chunk));
    socket.on('close', () => resolve(text));
    socket.on('error', reject);
    socket.setTimeout(3000, () => {
      socket.destroy();
      reject(new Error(`no answer before timeout; got ${JSON.stringify(text.slice(0, 80))}`));
    });
  });
}

test('express: a declared body over the cap is answered before it is read', async t => {
  const port = await expressServer(t);
  const head = [
    'POST /auth/apple/callback HTTP/1.1',
    'Host: 127.0.0.1',
    'Content-Type: application/x-www-form-urlencoded',
    `Content-Length: ${64 * 1024 * 1024}`,
  ].join('\r\n');
  const text = await partialPost(port, head, 'state=s&code=c');
  assert.match(text, /^HTTP\/1\.1 400/);
  assert.match(text, /connection: close/i);
});

test('express: a chunked body that passes the cap is answered without waiting for its end', async t => {
  const port = await expressServer(t);
  const head = [
    'POST /auth/apple/callback HTTP/1.1',
    'Host: 127.0.0.1',
    'Content-Type: application/x-www-form-urlencoded',
    'Transfer-Encoding: chunked',
  ].join('\r\n');
  const chunk = 'x'.repeat(20 * 1024);
  const text = await partialPost(port, head, `${chunk.length.toString(16)}\r\n${chunk}\r\n`);
  assert.match(text, /^HTTP\/1\.1 400/);
});

test('express: web and api mode on one POST callback path are refused', () => {
  const app = express();
  mountOAuthLogin(app, { oauth: formPostOauth(), cookie: { secret: SECRET }, onSuccess: () => {} });
  assert.throws(() => mountOAuthLogin(app, { oauth: formPostOauth(), mode: 'api', secret: SECRET }), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
  mountOAuthLogin(app, {
    oauth: formPostOauth(),
    mode: 'api',
    secret: SECRET,
    loginPath: '/api/auth/:provider',
    callbackPath: '/api/auth/:provider/callback',
  });
});

test('fastify: web and api mode on one POST callback path are refused with INVALID_ARGUMENT', async t => {
  const app = Fastify();
  t.after(() => app.close());
  await app.register(oauthLoginPlugin, { oauth: formPostOauth(), cookie: { secret: SECRET }, onSuccess: () => {} });
  await assert.rejects(
    async () => {
      await app.register(oauthLoginPlugin, { oauth: formPostOauth(), mode: 'api', secret: SECRET });
      await app.ready();
    },
    { code: ErrorCode.INVALID_ARGUMENT },
  );
});
