import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createSessionManager, SessionError, ErrorCode } from '../src/index.js';

const SECRET = 'thirty-two-byte-secret-for-session-tests';
const cookie = token => ({ headers: { cookie: `__Host-sid=${encodeURIComponent(token)}` } });
const make = (extra = {}) => createSessionManager({ secret: SECRET, ttl: '7d', idleTtl: '30m', ...extra });
const invalid = err => err instanceof SessionError && err.code === ErrorCode.INVALID_ARGUMENT;

test('claims that are not JSON data are refused as a caller mistake, not a store failure', async () => {
  const sessions = make();
  class User {
    constructor() {
      this.id = 1;
    }
  }
  for (const claims of [
    { fn: () => 1 },
    { user: new User() },
    { n: Number.NaN },
    { big: 1n },
    { m: new Map() },
    { s: Symbol('x') },
    'not-an-object',
    [1, 2],
  ]) {
    await assert.rejects(sessions.issue({ userId: 'u', claims }), invalid, String(Object.keys(claims)));
  }
  const ok = await sessions.issue({ userId: 'u' });
  await assert.rejects(sessions.rotate(cookie(ok.token), { claims: { fn: () => 1 } }), invalid);
  sessions.store._stop();
});

test('a Date claim reads back as its ISO string, as from Redis', async () => {
  const sessions = make();
  const at = new Date(0);
  const issued = await sessions.issue({ userId: 'u', claims: { at, nested: { list: [at] }, gone: undefined } });
  const session = await sessions.verify(cookie(issued.token));
  assert.deepEqual(session.claims, { at: at.toISOString(), nested: { list: [at.toISOString()] } });
  sessions.store._stop();
});

test('claims are limited by maxClaimsBytes (16 KB by default)', async () => {
  const sessions = make();
  await assert.rejects(sessions.issue({ userId: 'u', claims: { blob: 'x'.repeat(1024 * 1024) } }), invalid);
  await sessions.issue({ userId: 'u', claims: { blob: 'x'.repeat(16_000) } });
  sessions.store._stop();

  const small = make({ maxClaimsBytes: 64 });
  await assert.rejects(small.issue({ userId: 'u', claims: { blob: 'x'.repeat(100) } }), invalid);
  small.store._stop();
  assert.throws(() => make({ maxClaimsBytes: 0 }), invalid);
});

test('a deeply nested claim is refused, not a stack overflow', async () => {
  const sessions = make({ maxClaimsBytes: 10 * 1024 * 1024 });
  let deep = {};
  for (let i = 0; i < 100_000; i++) deep = { d: deep };
  await assert.rejects(sessions.issue({ userId: 'u', claims: deep }), invalid);
  sessions.store._stop();
});
