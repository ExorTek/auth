import { test } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import fastifyCookie from '@fastify/cookie';
import { rateLimit } from '../src/index.js';
import { securityPlugin, corsPlugin, headersPlugin, csrfPlugin, rateLimitPlugin } from '../src/middleware/fastify.js';

const SECRET = 'x'.repeat(32);

async function build(register) {
  const app = Fastify({ logger: false });
  await register(app);
  app.get('/ping', async () => ({ ok: true }));
  app.post('/echo', async req => ({ echo: req.body ?? null }));
  await app.ready();
  return app;
}

test('fastify: headersPlugin sets security headers', async () => {
  const app = await build(a => a.register(headersPlugin));
  const res = await app.inject({ method: 'GET', url: '/ping' });
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.equal(res.headers['x-frame-options'], 'DENY');
  await app.close();
});

test('fastify: corsPlugin echoes allowlisted origin', async () => {
  const app = await build(a => a.register(corsPlugin, { origin: 'https://app.example.com' }));
  const res = await app.inject({
    method: 'GET',
    url: '/ping',
    headers: { origin: 'https://app.example.com' },
  });
  assert.equal(res.headers['access-control-allow-origin'], 'https://app.example.com');
  await app.close();
});

test('fastify: corsPlugin ends preflight with 204', async () => {
  const app = await build(a => a.register(corsPlugin, { origin: 'https://app.example.com' }));
  const res = await app.inject({
    method: 'OPTIONS',
    url: '/ping',
    headers: {
      origin: 'https://app.example.com',
      'access-control-request-method': 'POST',
      'access-control-request-headers': 'content-type',
    },
  });
  assert.equal(res.statusCode, 204);
  assert.equal(res.headers['access-control-allow-methods']?.length > 0, true);
  await app.close();
});

test('fastify: corsPlugin rejects non-allowlisted origin with 403', async () => {
  const app = await build(a => a.register(corsPlugin, { origin: 'https://app.example.com' }));
  const res = await app.inject({
    method: 'GET',
    url: '/ping',
    headers: { origin: 'https://evil.com' },
  });
  assert.equal(res.statusCode, 403);
  await app.close();
});

test('fastify: rateLimitPlugin allows under limit and denies over', async () => {
  const store = rateLimit.stores.memory();
  const app = await build(a =>
    a.register(rateLimitPlugin, {
      limiter: rateLimit.fixed({ requests: 2, window: '1m', store }),
      keyGenerator: () => 'test-key',
    }),
  );

  const r1 = await app.inject({ method: 'GET', url: '/ping' });
  const r2 = await app.inject({ method: 'GET', url: '/ping' });
  const r3 = await app.inject({ method: 'GET', url: '/ping' });
  assert.equal(r1.statusCode, 200);
  assert.equal(r2.statusCode, 200);
  assert.equal(r3.statusCode, 429);
  assert.ok(r3.headers['retry-after']);
  // Default preset is 'legacy' → X-RateLimit-Remaining is emitted.
  assert.ok(r1.headers['x-ratelimit-remaining']);
  await app.close();
  store._stop();
});

test('fastify: rateLimitPlugin honors headers preset "draft"', async () => {
  const store = rateLimit.stores.memory();
  const app = await build(a =>
    a.register(rateLimitPlugin, {
      limiter: rateLimit.fixed({ requests: 5, window: '1m', store }),
      keyGenerator: () => 'k',
      headers: 'draft',
    }),
  );
  const r = await app.inject({ method: 'GET', url: '/ping' });
  assert.ok(r.headers['ratelimit-remaining'], 'draft preset emits RateLimit-Remaining');
  assert.equal(r.headers['x-ratelimit-remaining'], undefined);
  assert.equal(r.headers['ratelimit-limit'], '5');
  assert.equal(r.headers['ratelimit-remaining'], '4');
  // draft-06: Reset is delta-seconds, not an epoch timestamp.
  const reset = Number(r.headers['ratelimit-reset']);
  assert.ok(Number.isInteger(reset) && reset >= 0 && reset <= 60, `delta seconds, got ${reset}`);
  await app.close();
  store._stop();
});

test('fastify: rateLimitPlugin honors headers: false (emit nothing)', async () => {
  const store = rateLimit.stores.memory();
  const app = await build(a =>
    a.register(rateLimitPlugin, {
      limiter: rateLimit.fixed({ requests: 5, window: '1m', store }),
      keyGenerator: () => 'k',
      headers: false,
    }),
  );
  const r = await app.inject({ method: 'GET', url: '/ping' });
  assert.equal(r.headers['x-ratelimit-remaining'], undefined);
  assert.equal(r.headers['ratelimit-remaining'], undefined);
  await app.close();
  store._stop();
});

test('fastify: rateLimitPlugin honors custom header names via object', async () => {
  const store = rateLimit.stores.memory();
  const app = await build(a =>
    a.register(rateLimitPlugin, {
      limiter: rateLimit.fixed({ requests: 5, window: '1m', store }),
      keyGenerator: () => 'k',
      headers: { remaining: 'X-Quota-Remaining', reset: false },
    }),
  );
  const r = await app.inject({ method: 'GET', url: '/ping' });
  assert.ok(r.headers['x-quota-remaining']);
  assert.equal(r.headers['x-ratelimit-reset'], undefined);
  await app.close();
  store._stop();
});

test('fastify: csrfPlugin issues cookie on GET, verifies on POST', async () => {
  const app = await build(async a => {
    await a.register(fastifyCookie);
    await a.register(csrfPlugin, { secret: SECRET, eager: true });
  });

  // GET issues cookie.
  const g = await app.inject({ method: 'GET', url: '/ping' });
  assert.equal(g.statusCode, 200);
  const setCookie = g.headers['set-cookie'];
  assert.ok(setCookie, 'GET must set a CSRF cookie');
  const cookieHeader = Array.isArray(setCookie) ? setCookie[0] : setCookie;
  const cookieValue = cookieHeader.match(/__Host-csrf=([^;]+)/)?.[1];
  assert.ok(cookieValue, 'CSRF cookie value must be present');

  // POST without header → 403.
  const denied = await app.inject({
    method: 'POST',
    url: '/echo',
    headers: { cookie: `__Host-csrf=${cookieValue}` },
    payload: {},
  });
  assert.equal(denied.statusCode, 403);

  // POST with matching header → allowed.
  const ok = await app.inject({
    method: 'POST',
    url: '/echo',
    headers: {
      cookie: `__Host-csrf=${cookieValue}`,
      'x-csrf-token': cookieValue,
    },
    payload: { hello: 'world' },
  });
  assert.equal(ok.statusCode, 200);
  await app.close();
});

test('fastify: req.csrfToken() reuses a valid cookie and sets no new one', async () => {
  const app = Fastify({ logger: false });
  await app.register(fastifyCookie);
  await app.register(csrfPlugin, { secret: SECRET });
  app.get('/form', async req => ({ token: req.csrfToken() }));
  await app.ready();

  const first = await app.inject({ method: 'GET', url: '/form' });
  const cookie = [first.headers['set-cookie']].flat()[0].match(/__Host-csrf=([^;]+)/)[1];
  assert.equal(first.json().token, cookie);

  const second = await app.inject({ method: 'GET', url: '/form', headers: { cookie: `__Host-csrf=${cookie}` } });
  assert.equal(second.json().token, cookie, 'second tab must get the same token');
  assert.equal(second.headers['set-cookie'], undefined, 'no cookie rotation');

  // A forged or stale cookie is not reused.
  const forged = await app.inject({ method: 'GET', url: '/form', headers: { cookie: '__Host-csrf=bogus.value' } });
  assert.notEqual(forged.json().token, 'bogus.value');
  assert.ok(forged.headers['set-cookie']);
  await app.close();
});

test('fastify: securityPlugin composes all four when enabled', async () => {
  const store = rateLimit.stores.memory();
  const app = await build(async a => {
    await a.register(fastifyCookie);
    await a.register(securityPlugin, {
      headers: {},
      cors: { origin: 'https://app.example.com' },
      csrf: { secret: SECRET, eager: true },
      rateLimit: {
        limiter: rateLimit.fixed({ requests: 10, window: '1m', store }),
        keyGenerator: () => 'user',
      },
    });
  });
  const res = await app.inject({
    method: 'GET',
    url: '/ping',
    headers: { origin: 'https://app.example.com' },
  });
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.equal(res.headers['access-control-allow-origin'], 'https://app.example.com');
  assert.ok(res.headers['x-ratelimit-remaining']);
  assert.ok(res.headers['set-cookie']);
  await app.close();
  store._stop();
});

test('fastify: csrfPlugin accepts the token from the parsed body', async () => {
  const app = await build(async a => {
    await a.register(fastifyCookie);
    await a.register(csrfPlugin, { secret: SECRET, formField: '_csrf', eager: true });
  });
  const get = await app.inject({ method: 'GET', url: '/ping' });
  const token = get.headers['set-cookie'].match(/__Host-csrf=([^;]+)/)?.[1];
  const res = await app.inject({
    method: 'POST',
    url: '/echo',
    headers: { cookie: `__Host-csrf=${token}`, 'content-type': 'application/json' },
    payload: JSON.stringify({ _csrf: token }),
  });
  assert.equal(res.statusCode, 200);
  await app.close();
});

test('fastify: a denial is terminal even when onDenied sends nothing', async () => {
  const store = rateLimit.stores.memory();
  let ran = 0;
  const app = await build(async a => {
    await a.register(rateLimitPlugin, {
      limiter: rateLimit.fixed({ requests: 1, window: '1m', store }),
      keyGenerator: () => 'k',
      onDenied: () => undefined,
    });
    a.get('/work', async () => {
      ran += 1;
      return { ok: true };
    });
  });
  await app.inject({ method: 'GET', url: '/work' });
  const denied = await app.inject({ method: 'GET', url: '/work' });
  assert.equal(denied.statusCode, 429);
  assert.equal(ran, 1);
  await app.close();
  store._stop();
});

test('fastify: onDenied returning false lets the request continue (explicit opt-out)', async () => {
  const store = rateLimit.stores.memory();
  let ran = 0;
  const app = await build(async a => {
    await a.register(rateLimitPlugin, {
      limiter: rateLimit.fixed({ requests: 1, window: '1m', store }),
      keyGenerator: () => 'k',
      onDenied: () => false,
    });
    a.get('/work', async () => {
      ran += 1;
      return { ok: true };
    });
  });
  await app.inject({ method: 'GET', url: '/work' });
  const res = await app.inject({ method: 'GET', url: '/work' });
  assert.equal(res.statusCode, 200);
  assert.equal(ran, 2);
  await app.close();
  store._stop();
});

test('fastify: CORS keeps a Vary an earlier hook already set, on allowed and denied origins', async () => {
  const app = Fastify({ logger: false });
  app.addHook('onRequest', async (_req, reply) => {
    reply.header('Vary', 'Accept-Encoding');
  });
  await app.register(corsPlugin, { origin: 'https://app.example.com' });
  app.get('/ping', async () => ({ ok: true }));
  await app.ready();

  const ok = await app.inject({ method: 'GET', url: '/ping', headers: { origin: 'https://app.example.com' } });
  assert.match(ok.headers.vary, /Accept-Encoding/i);
  assert.match(ok.headers.vary, /Origin/i);

  const denied = await app.inject({ method: 'GET', url: '/ping', headers: { origin: 'https://evil.example' } });
  assert.equal(denied.statusCode, 403);
  assert.match(denied.headers.vary, /Accept-Encoding/i);
  assert.match(denied.headers.vary, /Origin/i);
  await app.close();
});

test('fastify: csrf cookie response is marked private, no-store', async () => {
  const app = await build(async a => {
    await a.register(fastifyCookie);
    await a.register(csrfPlugin, { secret: SECRET, eager: true });
  });
  const res = await app.inject({ method: 'GET', url: '/ping' });
  assert.match(String(res.headers['set-cookie']), /__Host-csrf=/);
  assert.equal(res.headers['cache-control'], 'private, no-store');
  await app.close();
});

test("fastify: csrf mode 'session' refuses a logged-out request whose session lookup throws", async () => {
  const app = Fastify();
  app.decorateRequest('session', null);
  app.addHook('onRequest', async req => {
    req.session = req.headers['x-sid'] ? { id: req.headers['x-sid'] } : null;
  });
  await app.register(csrfPlugin, { secret: 'x'.repeat(32), mode: 'session', getSessionId: req => req.session.id });
  app.post('/p', async () => ({ ok: true }));
  const res = await app.inject({ method: 'POST', url: '/p', headers: { 'x-csrf-token': 'x' } });
  assert.equal(res.statusCode, 403);
  await app.close();
});

test("fastify: csrf mode 'session' works without @fastify/cookie", async () => {
  const app = Fastify();
  await app.register(csrfPlugin, {
    secret: 'x'.repeat(32),
    mode: 'session',
    getSessionId: req => req.headers['x-sid'],
  });
  app.get('/token', async req => ({ token: req.csrfToken() }));
  app.post('/p', async () => ({ ok: true }));
  const { token } = (await app.inject({ url: '/token', headers: { 'x-sid': 's1' } })).json();
  const post = sid => app.inject({ method: 'POST', url: '/p', headers: { 'x-sid': sid, 'x-csrf-token': token } });
  assert.equal((await post('s1')).statusCode, 200);
  assert.equal((await post('s2')).statusCode, 403);
  await app.close();
});

for (const [label, register] of [
  ['csrfPlugin', app => app.register(csrfPlugin, { secret: SECRET, eager: true })],
  ['securityPlugin', app => app.register(securityPlugin, { csrf: { secret: SECRET, eager: true } })],
]) {
  test(`fastify: ${label} issues and verifies the CSRF cookie without @fastify/cookie`, async () => {
    const app = Fastify();
    await register(app);
    app.addHook('onRequest', async (_req, reply) => {
      reply.header('set-cookie', 'other=1');
    });
    app.get('/ping', async () => ({ ok: true }));
    app.post('/echo', async () => ({ ok: true }));

    const issued = await app.inject('/ping');
    assert.equal(issued.statusCode, 200);
    const setCookies = [issued.headers['set-cookie']].flat();
    assert.ok(setCookies.includes('other=1'), 'other cookies are kept');
    const csrfCookie = setCookies.find(c => c.startsWith('__Host-csrf='));
    for (const flag of [/; Path=\//i, /; HttpOnly/i, /; Secure/i, /; SameSite=Strict/i]) {
      assert.match(csrfCookie, flag);
    }
    const cookie = csrfCookie.split(';')[0];
    const token = cookie.slice(cookie.indexOf('=') + 1);

    const ok = await app.inject({ method: 'POST', url: '/echo', headers: { cookie, 'x-csrf-token': token } });
    assert.equal(ok.statusCode, 200);
    const bad = await app.inject({ method: 'POST', url: '/echo', headers: { cookie, 'x-csrf-token': 'no' } });
    assert.equal(bad.statusCode, 403);
    await app.close();
  });
}

test('fastify: a keyGenerator that reads the body keys every client apart', async () => {
  const app = Fastify();
  const store = rateLimit.stores.memory();
  await app.register(rateLimitPlugin, {
    limiter: rateLimit.fixed({ requests: 1, window: '1h', store }),
    keyGenerator: req => req.body?.email,
  });
  app.post('/login', async () => ({ ok: true }));
  const codes = [];
  for (const email of ['a@x', 'b@x', 'c@x', 'd@x']) {
    codes.push((await app.inject({ method: 'POST', url: '/login', payload: { email } })).statusCode);
  }
  assert.deepEqual(codes, [200, 200, 200, 200]);
  assert.equal((await app.inject({ method: 'POST', url: '/login', payload: { email: 'a@x' } })).statusCode, 429);
  await app.close();
  store._stop();
});

test('fastify: a keyGenerator that reads a session set in an earlier preHandler keys users apart', async () => {
  const app = Fastify();
  const store = rateLimit.stores.memory();
  // Stands in for the session plugin: it fills request.session in preHandler.
  app.decorateRequest('session', null);
  app.addHook('preHandler', async request => {
    request.session = { userId: request.headers['x-user'] };
  });
  await app.register(securityPlugin, {
    rateLimit: { limiter: rateLimit.fixed({ requests: 1, window: '1h', store }), keyGenerator: r => r.session?.userId },
  });
  app.get('/', async () => ({ ok: true }));
  const get = user => app.inject({ url: '/', headers: { 'x-user': user } });
  assert.equal((await get('u1')).statusCode, 200);
  assert.equal((await get('u2')).statusCode, 200);
  assert.equal((await get('u1')).statusCode, 429);
  await app.close();
  store._stop();
});

test('fastify: rateLimit.hook picks the hook, and an unattributed request warns once', async t => {
  const warn = t.mock.method(process, 'emitWarning', () => {});
  const app = Fastify();
  const store = rateLimit.stores.memory();
  await app.register(rateLimitPlugin, {
    limiter: rateLimit.fixed({ requests: 5, window: '1h', store }),
    keyGenerator: req => req.body?.email,
    hook: 'onRequest',
  });
  app.post('/login', async () => ({ ok: true }));
  for (let i = 0; i < 2; i++) {
    await app.inject({ method: 'POST', url: '/login', payload: { email: `${i}@x` } });
  }
  const unattributed = warn.mock.calls.filter(c => c.arguments[1]?.code === 'EXORTEK_SECURITY_UNATTRIBUTED_RATE_LIMIT');
  assert.equal(unattributed.length, 1);
  await app.close();
  store._stop();
  const bad = Fastify();
  bad.register(rateLimitPlugin, { limiter: rateLimit.fixed({ requests: 1, window: '1h', store }), hook: 'later' });
  await assert.rejects(bad.ready(), /hook/);
});
