import { test } from 'node:test';
import assert from 'node:assert/strict';

import { getClientIp } from '../src/index.js';

// Own file: the warning is emitted once per process.

/** Collect warnings emitted while `fn` runs. */
async function warningsFrom(fn) {
  const warnings = [];
  const onWarning = w => warnings.push(w);
  process.on('warning', onWarning);
  try {
    fn();
    await new Promise(resolve => setImmediate(resolve));
  } finally {
    process.off('warning', onWarning);
  }
  return warnings.filter(w => w.code === 'EXORTEK_SECURITY_TRUST_PROXY_TRUE');
}

test('getClientIp: does not warn for false, a CIDR list, or proxyCount', async () => {
  const req = {
    socket: { remoteAddress: '10.0.0.1' },
    headers: { 'x-forwarded-for': '1.2.3.4, 198.51.100.7' },
  };
  const ours = await warningsFrom(() => {
    getClientIp(req);
    getClientIp(req, { trustProxy: false });
    getClientIp(req, { trustProxy: ['10.0.0.0/8'] });
    getClientIp(req, { trustProxy: ['loopback'] });
    getClientIp(req, { proxyCount: 1 });
    getClientIp(req, { trustProxy: true, proxyCount: 1 });
  });
  assert.deepEqual(ours, []);
});

test('getClientIp: trustProxy: true emits a one-time process warning', async () => {
  const req = {
    socket: { remoteAddress: '10.0.0.1' },
    headers: { 'x-forwarded-for': '1.2.3.4, 10.0.0.2' },
  };
  const ours = await warningsFrom(() => {
    assert.equal(getClientIp(req, { trustProxy: true }), '1.2.3.4');
    assert.equal(getClientIp(req, { trustProxy: true }), '1.2.3.4');
    assert.equal(getClientIp({}, { trustProxy: true }), undefined);
  });
  assert.equal(ours.length, 1);
  assert.equal(ours[0].code, 'EXORTEK_SECURITY_TRUST_PROXY_TRUE');
  assert.match(ours[0].message, /CIDR/i);
  assert.match(ours[0].message, /proxyCount/);
});
