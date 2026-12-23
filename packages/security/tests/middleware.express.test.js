import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import express from 'express';
import cookieParser from 'cookie-parser';
import { csrf, rateLimit } from '../src/index.js';
import {
  securityMiddleware,
  corsMiddleware,
  headersMiddleware,
  csrfMiddleware,
  rateLimitMiddleware,
} from '../src/middleware/express.js';

const SECRET = 'x'.repeat(32);

function makeApp(register) {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json());
  register(app);
  app.get('/ping', (_req, res) => res.json({ ok: true }));
  app.post('/echo', (req, res) => res.json({ echo: req.body ?? null }));
  return app;
}

async function fetchTest(app, { method = 'GET', path = '/', headers = {}, body }) {
  // Bind the loopback address itself: a wildcard bind can share a port with another
  // process that listens on 127.0.0.1, and that process would answer the request.
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: text ? tryJson(text) : null,
    };
  } finally {
    server.close();
  }
}

function tryJson(s) {
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}

test('express: headersMiddleware sets security headers', async () => {
  const app = makeApp(a => a.use(headersMiddleware()));
  const r = await fetchTest(app, { path: '/ping' });
  assert.equal(r.status, 200);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['x-frame-options'], 'DENY');
});

test('express: corsMiddleware handles preflight + rejects bad origin', async () => {
  const app = makeApp(a => a.use(corsMiddleware({ origin: 'https://app.example.com' })));

  const pf = await fetchTest(app, {
    method: 'OPTIONS',
    path: '/ping',
    headers: {
      origin: 'https://app.example.com',
      'access-control-request-method': 'POST',
    },
  });
  assert.equal(pf.status, 204);

  const bad = await fetchTest(app, {
    path: '/ping',
    headers: { origin: 'https://evil.com' },
  });
  assert.equal(bad.status, 403);
});

test('express: rateLimitMiddleware denies over limit', async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 2, window: '1m', store }),
        keyGenerator: () => 'k',
      }),
    ),
  );
  await fetchTest(app, { path: '/ping' });
  await fetchTest(app, { path: '/ping' });
  const r = await fetchTest(app, { path: '/ping' });
  assert.equal(r.status, 429);
  assert.ok(r.headers['retry-after']);
  store._stop();
});

test('express: csrfMiddleware issues + verifies', async () => {
  const app = makeApp(a => {
    a.use(cookieParser());
    a.use(csrfMiddleware({ secret: SECRET, eager: true }));
  });

  const g = await fetchTest(app, { path: '/ping' });
  assert.equal(g.status, 200);
  const setCookie = g.headers['set-cookie'];
  const token = setCookie?.match(/__Host-csrf=([^;]+)/)?.[1];
  assert.ok(token);

  const bad = await fetchTest(app, {
    method: 'POST',
    path: '/echo',
    headers: { cookie: `__Host-csrf=${token}`, 'Content-Type': 'application/json' },
    body: {},
  });
  assert.equal(bad.status, 403);

  const ok = await fetchTest(app, {
    method: 'POST',
    path: '/echo',
    headers: {
      cookie: `__Host-csrf=${token}`,
      'x-csrf-token': token,
      'Content-Type': 'application/json',
    },
    body: { x: 1 },
  });
  assert.equal(ok.status, 200);
});

test('express: securityMiddleware composes all four', async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a => {
    a.use(cookieParser());
    a.use(
      securityMiddleware({
        cors: { origin: 'https://app.example.com' },
        csrf: { secret: SECRET },
        rateLimit: {
          limiter: rateLimit.fixed({ requests: 10, window: '1m', store }),
          keyGenerator: () => 'k',
        },
      }),
    );
  });

  const r = await fetchTest(app, {
    path: '/ping',
    headers: { origin: 'https://app.example.com' },
  });
  assert.equal(r.status, 200);
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['access-control-allow-origin'], 'https://app.example.com');
  assert.ok(r.headers['x-ratelimit-remaining']);
  store._stop();
});

test('express: an unattributable request is still rate-limited (shared bucket)', async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 1, window: '1m', store }),
        keyGenerator: () => undefined,
      }),
    ),
  );
  assert.equal((await fetchTest(app, { path: '/ping' })).status, 200);
  assert.equal((await fetchTest(app, { path: '/ping' })).status, 429);
  store._stop();
});

test("express: onMissingKey 'deny' refuses an unattributable request", async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 10, window: '1m', store }),
        keyGenerator: () => '',
        onMissingKey: 'deny',
      }),
    ),
  );
  assert.equal((await fetchTest(app, { path: '/ping' })).status, 429);
  store._stop();
});

test('express: IPv6 clients in one /64 share a bucket', async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(rateLimitMiddleware({ limiter: rateLimit.fixed({ requests: 1, window: '1m', store }) })),
  );
  const from = ip => fetchTest(app, { path: '/ping', headers: { 'x-forwarded-for': ip } });
  assert.equal((await from('2001:db8:1:2::1')).status, 200);
  assert.equal((await from('2001:db8:1:2::ffff')).status, 429);
  assert.equal((await from('2001:db8:1:3::1')).status, 200);
  store._stop();
});

test('express: the unused rateLimit.trustProxy option is refused', () => {
  const store = rateLimit.stores.memory();
  assert.throws(
    () => rateLimitMiddleware({ limiter: rateLimit.fixed({ requests: 1, window: '1m', store }), trustProxy: true }),
    /trust-proxy/,
  );
  store._stop();
});

test('express: a full store denies the new key with 429 instead of a 500', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 1 });
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  const app = makeApp(a =>
    a.use(
      rateLimitMiddleware({
        limiter,
        keyGenerator: req => req.headers['x-key'],
      }),
    ),
  );
  await fetchTest(app, { path: '/ping', headers: { 'x-key': 'a' } });
  const second = await fetchTest(app, { path: '/ping', headers: { 'x-key': 'a' } }); // over limit: protected
  assert.equal(second.status, 429);
  const fresh = await fetchTest(app, { path: '/ping', headers: { 'x-key': 'b' } });
  assert.equal(fresh.status, 429);
  store._stop();
});

test('express: an async keyGenerator is awaited — each tenant gets its own bucket', async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 1, window: '1m', store }),
        keyGenerator: async req => req.headers['x-tenant'],
      }),
    ),
  );
  for (const tenant of ['alice', 'bob', 'carol']) {
    const r = await fetchTest(app, { path: '/ping', headers: { 'x-tenant': tenant } });
    assert.equal(r.status, 200, tenant);
  }
  const again = await fetchTest(app, { path: '/ping', headers: { 'x-tenant': 'alice' } });
  assert.equal(again.status, 429);
  store._stop();
});

test('express: a rejecting keyGenerator never reaches the handler', async () => {
  const store = rateLimit.stores.memory();
  let ran = 0;
  const app = makeApp(a => {
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 5, window: '1m', store }),
        keyGenerator: async () => {
          throw new Error('lookup failed');
        },
      }),
    );
    a.get('/guarded', (_req, res) => {
      ran += 1;
      res.json({ ok: true });
    });
  });
  const r = await fetchTest(app, { path: '/guarded' });
  assert.ok(r.status >= 400);
  assert.equal(ran, 0);
  store._stop();
});

function denyingApp(onDenied, counter) {
  const store = rateLimit.stores.memory();
  const app = makeApp(a => {
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 1, window: '1m', store }),
        keyGenerator: () => 'k',
        onDenied,
      }),
    );
    a.post('/work', (_req, res) => {
      counter.n += 1;
      res.json({ ok: true });
    });
  });
  return { app, store };
}

test('express: a denial is terminal even when onDenied returns nothing', async () => {
  const counter = { n: 0 };
  const { app, store } = denyingApp((_req, res) => {
    res.status(429).end();
  }, counter);
  await fetchTest(app, { method: 'POST', path: '/work' });
  const denied = await fetchTest(app, { method: 'POST', path: '/work' });
  assert.equal(denied.status, 429);
  assert.equal(counter.n, 1, 'handler must not run for a denied request');
  store._stop();
});

test('express: onDenied that sends nothing gets the default 429', async () => {
  const counter = { n: 0 };
  const { app, store } = denyingApp(() => undefined, counter);
  await fetchTest(app, { method: 'POST', path: '/work' });
  const denied = await fetchTest(app, { method: 'POST', path: '/work' });
  assert.equal(denied.status, 429);
  assert.equal(counter.n, 1);
  store._stop();
});

test('express: onDenied returning false lets the request continue (explicit opt-out)', async () => {
  const counter = { n: 0 };
  const { app, store } = denyingApp(() => false, counter);
  await fetchTest(app, { method: 'POST', path: '/work' });
  const r = await fetchTest(app, { method: 'POST', path: '/work' });
  assert.equal(r.status, 200);
  assert.equal(counter.n, 2);
  store._stop();
});

test('express: CORS keeps a Vary an earlier middleware already set', async () => {
  const app = makeApp(a => {
    a.use((_req, res, next) => {
      res.setHeader('Vary', 'Accept-Encoding');
      next();
    });
    a.use(corsMiddleware({ origin: 'https://app.example.com' }));
  });
  const r = await fetchTest(app, { path: '/ping', headers: { origin: 'https://app.example.com' } });
  assert.equal(r.status, 200);
  assert.match(r.headers.vary, /Accept-Encoding/i);
  assert.match(r.headers.vary, /Origin/i);
});

test('express: a denied origin still carries Vary: Origin next to the earlier Vary', async () => {
  const app = makeApp(a => {
    a.use((_req, res, next) => {
      res.setHeader('Vary', 'Accept-Encoding');
      next();
    });
    a.use(corsMiddleware({ origin: 'https://app.example.com' }));
  });
  const r = await fetchTest(app, { path: '/ping', headers: { origin: 'https://evil.example' } });
  assert.equal(r.status, 403);
  assert.match(r.headers.vary, /Accept-Encoding/i);
  assert.match(r.headers.vary, /Origin/i);
});

test('express: req.csrfToken() reuses a valid cookie and sets no new one', async () => {
  const app = makeApp(a => {
    a.use(cookieParser());
    a.use(csrfMiddleware({ secret: SECRET }));
    a.get('/form', (req, res) => res.json({ token: req.csrfToken() }));
  });
  const first = await fetchTest(app, { path: '/form' });
  const cookie = first.headers['set-cookie'].match(/__Host-csrf=([^;]+)/)[1];
  assert.equal(first.body.token, cookie);

  const second = await fetchTest(app, { path: '/form', headers: { cookie: `__Host-csrf=${cookie}` } });
  assert.equal(second.body.token, cookie, 'a second tab gets the same token');
  assert.equal(second.headers['set-cookie'], undefined, 'no cookie rotation');
});

test('express: the draft rate-limit preset sends delta-seconds and the limit, not an epoch', async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(
      rateLimitMiddleware({
        limiter: rateLimit.fixed({ requests: 5, window: '1m', store }),
        keyGenerator: () => 'k',
        headers: 'draft',
      }),
    ),
  );
  const r = await fetchTest(app, { path: '/ping' });
  assert.equal(r.headers['ratelimit-limit'], '5');
  assert.equal(r.headers['ratelimit-remaining'], '4');
  const reset = Number(r.headers['ratelimit-reset']);
  assert.ok(Number.isInteger(reset) && reset >= 0 && reset <= 60, `delta seconds, got ${reset}`);
  store._stop();
});

test('express: csrf cookie response is marked private, no-store', async () => {
  const app = makeApp(a => {
    a.use(cookieParser());
    a.use(csrfMiddleware({ secret: SECRET, eager: true }));
  });
  const g = await fetchTest(app, { path: '/ping' });
  assert.match(g.headers['set-cookie'], /__Host-csrf=/);
  assert.equal(g.headers['cache-control'], 'private, no-store');
});

test('express: csrf keeps a Cache-Control the app already set', async () => {
  const app = makeApp(a => {
    a.use(cookieParser());
    a.use((_req, res, next) => {
      res.setHeader('Cache-Control', 'max-age=60');
      next();
    });
    a.use(csrfMiddleware({ secret: SECRET }));
  });
  const g = await fetchTest(app, { path: '/ping' });
  assert.equal(g.headers['cache-control'], 'max-age=60');
});

test('express: bad csrf cookieOptions throw at construction, not on the first request', () => {
  const bad = [
    { sameSite: 'bogus' },
    { sameSite: 'none', secure: false },
    { secure: false },
    { path: '/app' },
    { domain: 'example.com' },
    { path: '/; Domain=evil.example' },
    { expires: new Date('nope') },
  ];
  const expected = { name: 'SecurityError', code: 'INVALID_ARGUMENT' };
  for (const cookieOptions of bad) {
    const csrf = { secret: SECRET, cookieOptions };
    assert.throws(() => csrfMiddleware(csrf), expected, JSON.stringify(cookieOptions));
    assert.throws(() => securityMiddleware({ csrf }), expected, JSON.stringify(cookieOptions));
  }
});

test('csrfMiddleware accepts a Uint8Array secret, like csrf.generate', () => {
  assert.doesNotThrow(() => csrfMiddleware({ secret: new Uint8Array(32).fill(7) }));
});

test('express: csrf fetchMetadata trusts Sec-Fetch-Site and falls back to the token', async () => {
  const app = makeApp(a => a.use(csrfMiddleware({ secret: SECRET, fetchMetadata: true, eager: true })));
  const post = site =>
    fetchTest(app, { method: 'POST', path: '/echo', headers: site ? { 'sec-fetch-site': site } : {} });
  assert.equal((await post('same-origin')).status, 200);
  assert.equal((await post('none')).status, 200);
  // Without the header, or from a sibling subdomain, the token still decides.
  assert.equal((await post()).status, 403);
  assert.equal((await post('same-site')).status, 403);

  const issued = await fetchTest(app, { path: '/ping' });
  const cookie = issued.headers['set-cookie'].split(';')[0];
  const token = cookie.slice(cookie.indexOf('=') + 1);
  const withToken = site =>
    fetchTest(app, {
      method: 'POST',
      path: '/echo',
      headers: { cookie, 'x-csrf-token': token, ...(site && { 'sec-fetch-site': site }) },
    });
  assert.equal((await withToken()).status, 200);
  assert.equal((await withToken('same-site')).status, 200);
  // Cross-site is refused even with a valid pair.
  assert.equal((await withToken('cross-site')).status, 403);
});

test('express: csrf ignores Sec-Fetch-Site unless fetchMetadata is on', async () => {
  const app = makeApp(a => a.use(csrfMiddleware({ secret: SECRET })));
  const r = await fetchTest(app, { method: 'POST', path: '/echo', headers: { 'sec-fetch-site': 'same-origin' } });
  assert.equal(r.status, 403);
  assert.throws(() => csrfMiddleware({ secret: SECRET, fetchMetadata: 'yes' }), /fetchMetadata/);
});

function sessionApp(options) {
  return makeApp(a => {
    a.use((req, _res, next) => {
      if (req.headers['x-sid']) req.sessionID = req.headers['x-sid'];
      next();
    });
    a.use(csrfMiddleware({ secret: SECRET, mode: 'session', getSessionId: req => req.sessionID, ...options }));
    a.get('/token', (req, res) => res.json({ token: req.csrfToken() ?? null }));
  });
}

test("express: csrf mode 'session' binds the token to the session and sets no cookie", async () => {
  const app = sessionApp();
  const issued = await fetchTest(app, { path: '/token', headers: { 'x-sid': 's1' } });
  const token = issued.body.token;
  assert.equal(token, csrf.generateForSession('s1', SECRET));
  assert.equal(issued.headers['set-cookie'], undefined);
  assert.equal(issued.headers['cache-control'], 'private, no-store');

  const post = headers => fetchTest(app, { method: 'POST', path: '/echo', headers });
  assert.equal((await post({ 'x-sid': 's1', 'x-csrf-token': token })).status, 200);
  assert.equal((await post({ 'x-sid': 's2', 'x-csrf-token': token })).status, 403);
  assert.equal((await post({ 'x-csrf-token': token })).status, 403);
  assert.equal((await post({ 'x-sid': 's1' })).status, 403);

  const anonymous = await fetchTest(app, { path: '/token' });
  assert.equal(anonymous.body.token, null);
});

test("express: csrf mode 'session' refuses a logged-out request whose session lookup throws", async () => {
  // `req.session` is null without a session, so `req.session.id` throws.
  const app = makeApp(a => {
    a.use((req, _res, next) => {
      req.session = req.headers['x-sid'] ? { id: req.headers['x-sid'] } : null;
      next();
    });
    a.use(csrfMiddleware({ secret: SECRET, mode: 'session', getSessionId: req => req.session.id }));
  });
  const res = await fetchTest(app, { method: 'POST', path: '/echo', headers: { 'x-csrf-token': 'x' } });
  assert.equal(res.status, 403);
  const token = csrf.generateForSession('s1', SECRET);
  const ok = await fetchTest(app, { method: 'POST', path: '/echo', headers: { 'x-sid': 's1', 'x-csrf-token': token } });
  assert.equal(ok.status, 200);
});

test("express: csrf mode 'session' rejects a misconfigured session lookup", async () => {
  assert.throws(() => csrfMiddleware({ secret: SECRET, mode: 'session' }), /getSessionId/);
  assert.throws(() => csrfMiddleware({ secret: SECRET, getSessionId: () => 'x' }), /getSessionId/);
  assert.throws(() => csrfMiddleware({ secret: SECRET, mode: 'cookie' }), /mode/);
  // An async lookup would otherwise look like "no session" on every request.
  const app = sessionApp({ getSessionId: async () => 's1' });
  app.use((err, _req, res, _next) => res.status(500).json({ code: err.code }));
  const r = await fetchTest(app, { method: 'POST', path: '/echo', headers: { 'x-csrf-token': 't' } });
  assert.equal(r.status, 500);
  assert.equal(r.body.code, 'INVALID_ARGUMENT');
});

test("express: headers 'draft-8' sends the structured RateLimit and RateLimit-Policy fields", async () => {
  const store = rateLimit.stores.memory();
  const app = makeApp(a =>
    a.use(rateLimitMiddleware({ limiter: rateLimit.fixed({ requests: 1, window: '1m', store }), headers: 'draft-8' })),
  );
  const ok = await fetchTest(app, { path: '/ping' });
  assert.equal(ok.headers['ratelimit-policy'], '"default";q=1;w=60');
  assert.match(ok.headers.ratelimit, /^"default";r=0;t=([1-9]|[1-5]\d|60)$/);
  assert.equal(ok.headers['ratelimit-remaining'], undefined);
  assert.equal(ok.headers['x-ratelimit-remaining'], undefined);
  const denied = await fetchTest(app, { path: '/ping' });
  assert.equal(denied.status, 429);
  assert.ok(denied.headers['retry-after']);
  assert.match(denied.headers.ratelimit, /^"default";r=0;t=\d+$/);
  store._stop();
});

test("express: headers 'draft-8' rounds a fractional window up and omits the policy when the quota is unknown", async () => {
  const results = [
    { allowed: true, remaining: 2, limit: 5, window: 2.5, reset: null, retryAfter: null },
    { allowed: true, remaining: 2, reset: null, retryAfter: null },
  ];
  const app = makeApp(a =>
    a.use(rateLimitMiddleware({ limiter: { check: async () => results.shift() }, headers: 'draft-8' })),
  );
  const first = await fetchTest(app, { path: '/ping' });
  assert.equal(first.headers['ratelimit-policy'], '"default";q=5;w=3');
  assert.equal(first.headers.ratelimit, '"default";r=2');
  const second = await fetchTest(app, { path: '/ping' });
  assert.equal(second.headers['ratelimit-policy'], undefined);
  assert.equal(second.headers.ratelimit, '"default";r=2');
});
