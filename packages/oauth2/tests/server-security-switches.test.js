/**
 * Security switches are booleans: a truthy string or number (an environment
 * variable passed through, say) must not build a server with the
 * protection silently off.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer } from './helpers/server.js';

const BAD = {
  'security.fapi': { security: { fapi: 'true' } },
  'security.par.required': { security: { par: { required: 1 } } },
  'security.dpop.required': { security: { dpop: { required: 'yes' } } },
  'security.dpop.nonce': { security: { dpop: { nonce: 1 } } },
  'security.resolveJwksHost': { security: { resolveJwksHost: 'true' } },
  'security.dpop.algs': { security: { dpop: { algs: 'ES256' } } },
  'security.dpop.algs (unknown alg)': { security: { dpop: { algs: ['ES256', 'HS256'] } } },
  'device.interval': { device: { interval: 'fast' } },
  'device.interval (negative)': { device: { interval: -1 } },
};

for (const [name, overrides] of Object.entries(BAD)) {
  test(`createServer refuses a non-boolean or malformed ${name}`, () => {
    assert.throws(
      () => buildServer(overrides),
      err => err.code === 'INVALID_ARGUMENT',
    );
  });
}

test('booleans, undefined and valid values are accepted', () => {
  for (const value of [true, false, undefined]) {
    assert.ok(
      buildServer({
        security: { fapi: value, par: { required: value }, dpop: { required: value }, resolveJwksHost: value },
      }).server,
    );
  }
  assert.ok(buildServer({ security: { dpop: { algs: ['ES256', 'EdDSA'] } }, device: { interval: 0 } }).server);
});
