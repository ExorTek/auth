import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sessionMiddleware } from '../../src/middleware/express.js';

const SECRET = 'thirty-two-byte-secret-for-session-tests';

// Minimal Express-shaped request/response mocks.
function mkReq(cookie) {
  return {
    headers: cookie ? { cookie } : {},
  };
}
function mkRes() {
  const headers = {};
  return {
    setHeader(name, value) {
      headers[name] = value;
    },
    getHeader(name) {
      return headers[name];
    },
    get __headers() {
      return headers;
    },
  };
}

test('express: populates req.session on valid cookie', async () => {
  const { manager, middleware } = sessionMiddleware({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
  });
  const { token } = await manager.issue({ userId: 'u1' });
  const req = mkReq(`__Host-sid=${encodeURIComponent(token)}`);
  const res = mkRes();
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  assert.equal(req.session?.userId, 'u1');
  assert.equal(Object.getPrototypeOf(req.sessions), manager);
  manager.store._stop();
});

test('express: req.session is null for missing cookie', async () => {
  const { manager, middleware } = sessionMiddleware({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
  });
  const req = mkReq();
  const res = mkRes();
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  assert.equal(req.session, null);
  manager.store._stop();
});

test('express: setSessionCookie writes Set-Cookie without clobbering existing', async () => {
  const { manager, middleware } = sessionMiddleware({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
  });
  const req = mkReq();
  const res = mkRes();
  res.setHeader('Set-Cookie', 'other=1');
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  res.setSessionCookie('__Host-sid=abc; Path=/; Secure');
  const val = res.__headers['Set-Cookie'];
  assert.ok(Array.isArray(val));
  assert.equal(val.length, 2);
  manager.store._stop();
});

test('express: clearSessionCookie installs delete-cookie header', async () => {
  const { manager, middleware } = sessionMiddleware({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
  });
  const { token } = await manager.issue({ userId: 'u1' });
  const req = mkReq(`__Host-sid=${encodeURIComponent(token)}`);
  const res = mkRes();
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  await res.clearSessionCookie();
  const val = res.__headers['Set-Cookie'];
  assert.ok(val.includes('Max-Age=0') || (Array.isArray(val) && val.some(v => v.includes('Max-Age=0'))));
  manager.store._stop();
});

test('express: accepts a pre-built manager', async () => {
  const { createSessionManager } = await import('../../src/index.js');
  const manager = createSessionManager({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const { middleware, manager: attached } = sessionMiddleware(manager);
  assert.equal(attached, manager);
  const req = mkReq();
  const res = mkRes();
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  manager.store._stop();
});

test('express: clearSessionCookie writes the header synchronously, so a missing await cannot crash', async () => {
  const { manager, middleware } = sessionMiddleware({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const { token } = await manager.issue({ userId: 'u1' });
  const req = mkReq(`__Host-sid=${encodeURIComponent(token)}`);
  const res = mkRes();
  let sent = false;
  const setHeader = res.setHeader;
  res.setHeader = (name, value) => {
    if (sent) {
      throw Object.assign(new Error('Cannot set headers after they are sent'), { code: 'ERR_HTTP_HEADERS_SENT' });
    }
    setHeader(name, value);
  };
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  const unhandled = [];
  const onUnhandled = err => unhandled.push(err);
  process.on('unhandledRejection', onUnhandled);
  try {
    res.clearSessionCookie(); // no await, like `res.clearSessionCookie(); res.json(...)`
    assert.ok(String(res.__headers['Set-Cookie']).includes('Max-Age=0'), 'cookie must be set before any await');
    sent = true; // the handler already answered
    await new Promise(r => setTimeout(r, 20));
    assert.deepEqual(unhandled, []);
  } finally {
    process.off('unhandledRejection', onUnhandled);
    manager.store._stop();
  }
});

test('express: a failing revoke rejects for callers that await it, and crashes nobody that does not', async () => {
  const { manager, middleware } = sessionMiddleware({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const { token } = await manager.issue({ userId: 'u1' });
  manager.store.revoke = async () => {
    throw new Error('store down');
  };
  const req = mkReq(`__Host-sid=${encodeURIComponent(token)}`);
  const res = mkRes();
  await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
  const unhandled = [];
  const onUnhandled = err => unhandled.push(err);
  process.on('unhandledRejection', onUnhandled);
  try {
    res.clearSessionCookie(); // floating
    await new Promise(r => setTimeout(r, 20));
    assert.deepEqual(unhandled, []);
    await assert.rejects(res.clearSessionCookie(), /store down/);
  } finally {
    process.off('unhandledRejection', onUnhandled);
    manager.store._stop();
  }
});

test('express: req.session follows issue, rotate and revoke made through req.sessions', async () => {
  const { manager, middleware } = sessionMiddleware({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const run = async req => {
    const res = mkRes();
    await new Promise((resolve, reject) => middleware(req, res, err => (err ? reject(err) : resolve())));
    return res;
  };

  // A login: the request had no session; the page rendered next needs the new one.
  const login = mkReq();
  await run(login);
  assert.equal(login.session, null);
  const issued = await login.sessions.issue({ userId: 'u1' });
  assert.equal(login.session.id, issued.session.id);

  // A rotation: req.session moves to the successor.
  const next = mkReq(`__Host-sid=${encodeURIComponent(issued.token)}`);
  await run(next);
  assert.equal(next.session.id, issued.session.id);
  const rotated = await next.sessions.rotate(next);
  assert.equal(next.session.id, rotated.session.id);
  assert.notEqual(rotated.session.id, issued.session.id);

  // A logout: req.session is gone.
  const out = mkReq(`__Host-sid=${encodeURIComponent(rotated.token)}`);
  await run(out);
  await out.sessions.revoke(out);
  assert.equal(out.session, null);
  const again = mkReq(`__Host-sid=${encodeURIComponent((await manager.issue({ userId: 'u1' })).token)}`);
  const res = await run(again);
  assert.ok(again.session);
  await res.clearSessionCookie();
  assert.equal(again.session, null);

  // The manager methods still work on the request's copy, and a call for another
  // request leaves this one's session alone.
  assert.equal(login.sessions.cookieName, manager.cookieName);
  const other = mkReq(`__Host-sid=${encodeURIComponent((await manager.issue({ userId: 'u2' })).token)}`);
  const before = login.session.id;
  await login.sessions.rotate(other);
  assert.equal(login.session.id, before);
  manager.store._stop();
});
