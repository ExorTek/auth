/**
 * Opt-in RFC 6749 JSON error and not-found handlers for the Express and
 * Fastify authorization-server adapters.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ProtocolError, ServerError } from '../src/server/index.js';
import {
  mountOAuth2Server,
  oauth2ErrorHandler as expressErrorHandler,
  oauth2NotFoundHandler as expressNotFoundHandler,
} from '../src/server/middleware/express.js';
import {
  oauth2ErrorHandler as fastifyErrorHandler,
  oauth2NotFoundHandler as fastifyNotFoundHandler,
  oauth2ServerPlugin,
  setOAuth2ErrorHandlers,
} from '../src/server/middleware/fastify.js';
import { buildServer } from './helpers/server.js';

/** Listen on an ephemeral loopback port and return `{ baseUrl, close }`. */
async function listen(app) {
  const listener = app.listen(0, '127.0.0.1');
  await new Promise(resolve => listener.once('listening', resolve));
  const { port } = listener.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise(resolve => listener.close(resolve)),
  };
}

// EXPRESS

test('express: default 404 behaviour is unchanged until handlers are mounted', async () => {
  const { default: express } = await import('express');
  const app = express();
  mountOAuth2Server(app, buildServer().server);
  const { baseUrl, close } = await listen(app);
  try {
    const res = await fetch(`${baseUrl}/does-not-exist`);
    assert.equal(res.status, 404);
    assert.doesNotMatch(res.headers.get('content-type') ?? '', /application\/json/);
  } finally {
    await close();
  }
});

test('express: oauth2NotFoundHandler and oauth2ErrorHandler answer 404, 400, 413, 500 and ServerError as RFC 6749 JSON', async () => {
  const { default: express } = await import('express');
  const app = express();
  app.use(express.urlencoded({ extended: false, limit: '32b' }));
  app.use(express.json({ limit: '32b' }));
  mountOAuth2Server(app, buildServer().server);
  app.get('/boom', () => {
    throw new Error('secret database password');
  });
  app.get('/protocol-err', () => {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'bad client credentials');
  });
  app.use(expressNotFoundHandler());
  app.use(expressErrorHandler());

  const { baseUrl, close } = await listen(app);
  try {
    // 404 not_found
    const nf = await fetch(`${baseUrl}/unknown`);
    assert.equal(nf.status, 404);
    assert.match(nf.headers.get('content-type') ?? '', /^application\/json/);
    assert.equal(nf.headers.get('cache-control'), 'no-store');
    const nfBody = await nf.json();
    assert.equal(nfBody.error, 'not_found');
    assert.equal(typeof nfBody.error_description, 'string');
    assert.ok(nfBody.error_description.length > 0);

    // 400 malformed JSON
    const badJson = await fetch(`${baseUrl}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{not-json',
    });
    assert.equal(badJson.status, 400);
    assert.match(badJson.headers.get('content-type') ?? '', /^application\/json/);
    assert.equal(badJson.headers.get('cache-control'), 'no-store');
    const badJsonBody = await badJson.json();
    assert.equal(badJsonBody.error, 'invalid_request');
    assert.equal(typeof badJsonBody.error_description, 'string');

    // 413 form body too large
    const bigForm = await fetch(`${baseUrl}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `grant_type=client_credentials&pad=${'x'.repeat(64)}`,
    });
    assert.equal(bigForm.status, 413);
    assert.match(bigForm.headers.get('content-type') ?? '', /^application\/json/);
    const bigFormBody = await bigForm.json();
    assert.equal(bigFormBody.error, 'invalid_request');
    assert.match(bigFormBody.error_description, /too large/i);

    // 413 JSON body too large
    const bigJson = await fetch(`${baseUrl}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data: 'x'.repeat(64) }),
    });
    assert.equal(bigJson.status, 413);
    const bigJsonBody = await bigJson.json();
    assert.equal(bigJsonBody.error, 'invalid_request');

    // 500 masks internal message
    const boom = await fetch(`${baseUrl}/boom`);
    assert.equal(boom.status, 500);
    const boomText = await boom.text();
    assert.doesNotMatch(boomText, /secret database password/);
    const boomBody = JSON.parse(boomText);
    assert.equal(boomBody.error, 'server_error');
    assert.equal(typeof boomBody.error_description, 'string');

    // ServerError keeps protocol code, status and headers
    const proto = await fetch(`${baseUrl}/protocol-err`);
    assert.equal(proto.status, 401);
    assert.match(proto.headers.get('www-authenticate') ?? '', /^Basic /);
    const protoBody = await proto.json();
    assert.equal(protoBody.error, 'invalid_client');
    assert.equal(protoBody.error_description, 'bad client credentials');
  } finally {
    await close();
  }
});

test('express: oauth2ErrorHandler delegates to next(err) when headers are already sent', () => {
  const handler = expressErrorHandler();
  assert.equal(handler.length, 4, 'Express identifies error handlers by 4-argument arity');
  const err = new Error('late failure');
  let forwarded;
  let wrote = false;
  handler(
    err,
    {},
    {
      headersSent: true,
      status() {
        wrote = true;
        return this;
      },
      setHeader() {
        wrote = true;
      },
      send() {
        wrote = true;
      },
    },
    e => {
      forwarded = e;
    },
  );
  assert.equal(forwarded, err);
  assert.equal(wrote, false);
});

// FASTIFY

test('fastify: default 404 behaviour is unchanged unless setOAuth2ErrorHandlers is called', async () => {
  const { default: Fastify } = await import('fastify');
  const app = Fastify();
  await app.register(oauth2ServerPlugin, { server: buildServer().server });
  try {
    const res = await app.inject({ method: 'GET', url: '/does-not-exist' });
    assert.equal(res.statusCode, 404);
    assert.equal(res.json().error, 'Not Found');
    assert.equal(res.json().error_description, undefined);
  } finally {
    await app.close();
  }
});

test('fastify: setOAuth2ErrorHandlers answers 404, 400, 413, 415, 500 and ServerError as RFC 6749 JSON', async () => {
  const { default: Fastify } = await import('fastify');
  const app = Fastify({ bodyLimit: 96 });
  setOAuth2ErrorHandlers(app);
  await app.register(oauth2ServerPlugin, { server: buildServer().server });
  app.get('/boom', async () => {
    throw new Error('secret database password');
  });
  app.get('/protocol-err', async () => {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'bad client credentials');
  });

  try {
    // Valid token request still succeeds
    const ok = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'grant_type=client_credentials&client_id=app&client_secret=s3cret-value-strong',
    });
    assert.equal(ok.statusCode, 200);
    assert.equal(ok.json().token_type, 'Bearer');

    // 404 not_found
    const nf = await app.inject({ method: 'GET', url: '/unknown' });
    assert.equal(nf.statusCode, 404);
    assert.match(nf.headers['content-type'] ?? '', /^application\/json/);
    assert.equal(nf.headers['cache-control'], 'no-store');
    assert.equal(nf.json().error, 'not_found');
    assert.equal(typeof nf.json().error_description, 'string');

    // 400 malformed JSON
    const badJson = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/json' },
      payload: '{not-json',
    });
    assert.equal(badJson.statusCode, 400);
    assert.match(badJson.headers['content-type'] ?? '', /^application\/json/);
    assert.equal(badJson.headers['cache-control'], 'no-store');
    assert.equal(badJson.json().error, 'invalid_request');
    assert.equal(typeof badJson.json().error_description, 'string');

    // 413 form body too large on /token (encapsulated child scope)
    const bigForm = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      payload: `grant_type=client_credentials&pad=${'x'.repeat(128)}`,
    });
    assert.equal(bigForm.statusCode, 413);
    assert.match(bigForm.headers['content-type'] ?? '', /^application\/json/);
    assert.equal(bigForm.json().error, 'invalid_request');
    assert.match(bigForm.json().error_description, /too large/i);

    // 413 JSON body too large
    const bigJson = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ data: 'x'.repeat(128) }),
    });
    assert.equal(bigJson.statusCode, 413);
    assert.equal(bigJson.json().error, 'invalid_request');

    // 415 unsupported media type
    const badType = await app.inject({
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'text/xml' },
      payload: '<a/>',
    });
    assert.equal(badType.statusCode, 415);
    assert.equal(badType.json().error, 'invalid_request');
    assert.match(badType.json().error_description, /media type/i);

    // 500 masks internal message
    const boom = await app.inject({ method: 'GET', url: '/boom' });
    assert.equal(boom.statusCode, 500);
    assert.doesNotMatch(boom.body, /secret database password/);
    assert.equal(boom.json().error, 'server_error');
    assert.equal(typeof boom.json().error_description, 'string');

    // ServerError keeps protocol code, status and headers
    const proto = await app.inject({ method: 'GET', url: '/protocol-err' });
    assert.equal(proto.statusCode, 401);
    assert.match(proto.headers['www-authenticate'] ?? '', /^Basic /);
    assert.equal(proto.json().error, 'invalid_client');
    assert.equal(proto.json().error_description, 'bad client credentials');
  } finally {
    await app.close();
  }
});

test('fastify: oauth2ErrorHandler and oauth2NotFoundHandler can be mounted individually', async () => {
  const { default: Fastify } = await import('fastify');
  const app = Fastify({ bodyLimit: 16 });
  app.setErrorHandler(fastifyErrorHandler());
  app.setNotFoundHandler(fastifyNotFoundHandler());
  app.post('/echo', async () => 'ok');
  try {
    const nf = await app.inject({ method: 'GET', url: '/missing' });
    assert.equal(nf.statusCode, 404);
    assert.equal(nf.json().error, 'not_found');

    const tooBig = await app.inject({
      method: 'POST',
      url: '/echo',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ data: 'x'.repeat(32) }),
    });
    assert.equal(tooBig.statusCode, 413);
    assert.equal(tooBig.json().error, 'invalid_request');
  } finally {
    await app.close();
  }
});

test('fastify: setOAuth2ErrorHandlers throws INVALID_ARGUMENT for non-Fastify input', () => {
  assert.throws(() => setOAuth2ErrorHandlers(null), { name: 'OAuth2Error', code: 'INVALID_ARGUMENT' });
  assert.throws(() => setOAuth2ErrorHandlers({}), { name: 'OAuth2Error', code: 'INVALID_ARGUMENT' });
});
