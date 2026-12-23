import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSessionManager } from '../src/index.js';

const SECRET = 'thirty-two-byte-secret-for-session-tests';

function mkReq({ cookie, ip, ua } = {}) {
  return {
    ip,
    headers: {
      ...(cookie ? { cookie } : {}),
      ...(ua ? { 'user-agent': ua } : {}),
    },
  };
}

test('bindStrictness soft: mismatch does not revoke, fires onSuspicious', async () => {
  const alerts = [];
  const sessions = createSessionManager({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
    bindTo: ['ip', 'ua'],
    bindStrictness: 'soft',
    suspiciousActivity: {
      onDetected: e => alerts.push(e),
    },
  });
  const issueReq = mkReq({ ip: '10.0.0.1', ua: 'MyBrowser/1.0' });
  const { token, session } = await sessions.issue({ userId: 'u1', req: issueReq });

  const drift = mkReq({
    cookie: `__Host-sid=${encodeURIComponent(token)}`,
    ip: '10.0.0.99',
    ua: 'MyBrowser/1.0',
  });
  const verified = await sessions.verify(drift);
  assert.ok(verified, 'soft mode keeps session alive');
  assert.equal(verified.id, session.id);
  // Two alerts: one for the fingerprint change (soft mode), one for ip-change
  // detected by the general suspicious-activity check.
  const kinds = alerts.map(a => a.reason);
  assert.ok(kinds.includes('fingerprint-mismatch'));

  // Store still has the session; not marked revoked.
  const stored = await sessions.store.get(session.id);
  assert.equal(stored.revoked, false);
  sessions.store._stop();
});

test('bindStrictness strict is default and still hard-revokes', async () => {
  const sessions = createSessionManager({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
    bindTo: ['ip', 'ua'],
  });
  const issueReq = mkReq({ ip: '10.0.0.1', ua: 'MyBrowser/1.0' });
  const { token, session } = await sessions.issue({ userId: 'u1', req: issueReq });

  const drift = mkReq({
    cookie: `__Host-sid=${encodeURIComponent(token)}`,
    ip: '10.0.0.99',
    ua: 'MyBrowser/1.0',
  });
  assert.equal(await sessions.verify(drift), null);
  const stored = await sessions.store.get(session.id);
  assert.equal(stored.revoked, true);
  sessions.store._stop();
});

test('rejects unknown bindStrictness value', () => {
  assert.throws(() =>
    createSessionManager({
      secret: SECRET,
      ttl: '7d',
      idleTtl: '30m',
      bindStrictness: 'medium',
    }),
  );
});

test('bindStrictness soft: refused at construction when nothing would report a mismatch', () => {
  const base = { secret: SECRET, ttl: '7d', idleTtl: '30m', bindTo: ['ip'], bindStrictness: 'soft' };
  const refused = err => err.code === 'INVALID_ARGUMENT' && /suspiciousActivity/.test(err.message);
  // events.onSuspicious alone is never called: soft mode reports through suspiciousActivity.
  assert.throws(() => createSessionManager({ ...base, events: { onSuspicious: () => {} } }), refused);
  assert.throws(() => createSessionManager(base), refused);
  assert.throws(() => createSessionManager({ ...base, suspiciousActivity: true }), refused);
  assert.throws(() => createSessionManager({ ...base, suspiciousActivity: {} }), refused);

  createSessionManager({ ...base, suspiciousActivity: true, events: { onSuspicious: () => {} } }).store._stop();
  createSessionManager({ ...base, suspiciousActivity: { onDetected: () => {} } }).store._stop();
  // Strict binding and soft mode without bindTo need no handler.
  createSessionManager({ ...base, bindStrictness: 'strict' }).store._stop();
  createSessionManager({ ...base, bindTo: undefined }).store._stop();
});

test('bindStrictness soft: suspiciousActivity: true reports a mismatch through events.onSuspicious', async () => {
  const alerts = [];
  const sessions = createSessionManager({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
    bindTo: ['ip'],
    bindStrictness: 'soft',
    suspiciousActivity: true,
    events: { onSuspicious: e => alerts.push(e.reason) },
  });
  const { token } = await sessions.issue({ userId: 'u1', req: mkReq({ ip: '10.0.0.1' }) });
  const verified = await sessions.verify(mkReq({ cookie: `__Host-sid=${encodeURIComponent(token)}`, ip: '10.0.0.2' }));
  assert.ok(verified);
  assert.ok(alerts.includes('fingerprint-mismatch'));
  sessions.store._stop();
});
