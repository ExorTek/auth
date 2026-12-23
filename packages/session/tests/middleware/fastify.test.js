import { test } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import { sessionPlugin } from '../../src/middleware/fastify.js';

const SECRET = 'thirty-two-byte-secret-for-session-tests';

// Minimal Fastify mock — captures the hooks the plugin registers so we
// can invoke them manually. Not a full fastify runtime; validates the
// plugin's contract with fastify's plugin surface.
function mkFastify() {
  const decoratedRequest = {};
  const decoratedReply = {};
  const hooks = { preHandler: [] };
  return {
    decorateRequest(name, val) {
      decoratedRequest[name] = val;
    },
    decorateReply(name, val) {
      decoratedReply[name] = val;
    },
    addHook(name, fn) {
      hooks[name] = hooks[name] ?? [];
      hooks[name].push(fn);
    },
    __invoke: async (req, reply) => {
      for (const fn of hooks.preHandler) {
        await fn(req, reply);
      }
    },
  };
}

test('fastify plugin: decorates request + reply and populates session', async () => {
  const { manager, plugin } = sessionPlugin({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
  });
  const { token } = await manager.issue({ userId: 'u1' });
  const fastify = mkFastify();
  await plugin(fastify);

  const request = { headers: { cookie: `__Host-sid=${encodeURIComponent(token)}` } };
  const replyHeaders = {};
  const reply = {
    header(name, value) {
      replyHeaders[name.toLowerCase()] = value;
    },
    getHeader(name) {
      return replyHeaders[name.toLowerCase()];
    },
  };
  await fastify.__invoke(request, reply);
  assert.equal(request.session?.userId, 'u1');
  assert.equal(Object.getPrototypeOf(request.sessions), manager);
  assert.equal(typeof reply.setSessionCookie, 'function');

  reply.setSessionCookie('__Host-sid=fresh; Path=/; Secure');
  assert.equal(replyHeaders['set-cookie'], '__Host-sid=fresh; Path=/; Secure');
  manager.store._stop();
});

test('fastify plugin: setSessionCookie appends to existing Set-Cookie values', async () => {
  const { manager, plugin } = sessionPlugin({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
    anonymous: true,
  });
  const fastify = mkFastify();
  await plugin(fastify);

  const replyHeaders = {};
  const reply = {
    // Like Fastify: `set-cookie` appends, every other header replaces.
    header(name, value) {
      const key = name.toLowerCase();
      replyHeaders[key] = key === 'set-cookie' && replyHeaders[key] ? [replyHeaders[key], value].flat() : value;
    },
    getHeader(name) {
      return replyHeaders[name.toLowerCase()];
    },
  };
  await fastify.__invoke({ headers: {} }, reply);

  // A route sets an unrelated cookie first — ours must not clobber it.
  reply.header('Set-Cookie', 'csrf=abc; Path=/; Secure');
  reply.setSessionCookie('__Host-sid=fresh; Path=/; Secure');
  assert.deepEqual(replyHeaders['set-cookie'], ['csrf=abc; Path=/; Secure', '__Host-sid=fresh; Path=/; Secure']);
  manager.store._stop();
});

test('fastify plugin: skip-override symbol set', async () => {
  const { plugin, manager } = sessionPlugin({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  assert.equal(plugin[Symbol.for('skip-override')], true);
  manager.store._stop();
});

test('fastify plugin: real app gets each Set-Cookie exactly once', async () => {
  const { manager, plugin } = sessionPlugin({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const app = Fastify();
  app.addHook('onRequest', async (_request, reply) => {
    reply.header('set-cookie', 'a=1');
  });
  await app.register(plugin);
  app.get('/', async (_request, reply) => {
    reply.setSessionCookie('b=2');
    await reply.clearSessionCookie();
    return 'ok';
  });
  const res = await app.inject({ method: 'GET', url: '/' });
  assert.deepEqual(res.headers['set-cookie'], ['a=1', 'b=2', manager.deleteCookie()]);
  await app.close();
  manager.store._stop();
});

test('fastify plugin: request.session follows a login made through request.sessions', async () => {
  const { manager, plugin } = sessionPlugin({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const app = Fastify();
  await app.register(plugin);
  app.post('/login', async (request, reply) => {
    const before = request.session;
    const { cookie, session } = await request.sessions.issue({ userId: 'u1' });
    reply.setSessionCookie(cookie);
    return { before, after: request.session?.id, issued: session.id };
  });
  app.post('/rotate', async request => {
    const { session } = await request.sessions.rotate(request);
    return { after: request.session.id, rotated: session.id };
  });
  const login = await app.inject({ method: 'POST', url: '/login' });
  const body = login.json();
  assert.equal(body.before, null);
  assert.equal(body.after, body.issued);
  const cookie = login.headers['set-cookie'].split(';')[0];
  const rotated = (await app.inject({ method: 'POST', url: '/rotate', headers: { cookie } })).json();
  assert.equal(rotated.after, rotated.rotated);
  await app.close();
  manager.store._stop();
});

test('fastify plugin: declares the Fastify range it supports', () => {
  const { manager, plugin } = sessionPlugin({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  assert.equal(plugin[Symbol.for('plugin-meta')].fastify, '^4.28.0 || ^5.0.0');
  manager.store._stop();
});
