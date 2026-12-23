import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';
import Fastify from 'fastify';

import { csrfMiddleware } from '../src/middleware/express.js';
import { csrfPlugin } from '../src/middleware/fastify.js';

const SECRET = 'x'.repeat(32);

// Routes: a cacheable page that renders no form, and a form page whose
// handler sets its own cache policy after asking for a token.
async function viaExpress(path, headers = {}) {
  const app = express();
  app.use(csrfMiddleware({ secret: SECRET }));
  app.get('/landing', (_req, res) => res.set('Cache-Control', 'public, max-age=300').send('hi'));
  app.get('/form', (req, res) => {
    const token = req.csrfToken();
    res.set('Cache-Control', 'public, max-age=300').json({ token });
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { headers });
    await res.text();
    return { cookie: res.headers.get('set-cookie'), cacheControl: res.headers.get('cache-control') };
  } finally {
    server.close();
  }
}

async function viaFastify(path, headers = {}) {
  const app = Fastify();
  await app.register(csrfPlugin, { secret: SECRET });
  app.get('/landing', async (_req, reply) => reply.header('cache-control', 'public, max-age=300').send('hi'));
  app.get('/form', async (req, reply) => {
    const token = req.csrfToken();
    return reply.header('cache-control', 'public, max-age=300').send({ token });
  });
  const res = await app.inject({ url: path, headers });
  await app.close();
  return { cookie: res.headers['set-cookie'] ?? null, cacheControl: res.headers['cache-control'] };
}

for (const [name, run] of [
  ['express', viaExpress],
  ['fastify', viaFastify],
]) {
  test(`${name}: a page that renders no token sets no CSRF cookie and keeps its cache policy`, async () => {
    const res = await run('/landing');
    assert.equal(res.cookie, null);
    assert.equal(res.cacheControl, 'public, max-age=300');
  });

  test(`${name}: a page that renders a token is private, no-store whatever the handler sets`, async () => {
    const res = await run('/form');
    assert.match(String(res.cookie), /__Host-csrf=/);
    assert.equal(res.cacheControl, 'private, no-store');
  });
}

test('the CSRF cookie defaults to SameSite=Lax, and strict stays available', async () => {
  const issue = async options => {
    const app = Fastify();
    await app.register(csrfPlugin, { secret: SECRET, ...options });
    app.get('/', async req => ({ token: req.csrfToken() }));
    const res = await app.inject({ url: '/' });
    await app.close();
    return String(res.headers['set-cookie']);
  };
  assert.match(await issue({}), /; SameSite=Lax/i);
  assert.match(await issue({ cookieOptions: { sameSite: 'strict' } }), /; SameSite=Strict/i);
});

test('fastify: the csrf plugins declare the csrfToken request decorator', async () => {
  const app = Fastify();
  await app.register(csrfPlugin, { secret: SECRET });
  await app.ready();
  assert.equal(app.hasRequestDecorator('csrfToken'), true);
  await app.close();
});
