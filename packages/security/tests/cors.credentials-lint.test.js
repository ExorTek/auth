import { test } from 'node:test';
import assert from 'node:assert/strict';

import { cors, SecurityError } from '../src/index.js';

const invalid = err => err instanceof SecurityError && err.code === 'INVALID_ARGUMENT';
const check = (options, origin) => cors(options)({ method: 'GET', origin });

test('cors: credentials with a policy that lets every origin in throws, whatever its spelling', () => {
  for (const options of [
    { origin: /.*/ },
    { origin: [/^https:\/\//] },
    { origin: ['https://app.example.com', /.+/] },
    { originHosts: ['*.invalid'] },
    { origin: () => true },
  ]) {
    assert.throws(
      () => cors({ ...options, credentials: true }),
      invalid,
      String(options.origin ?? options.originHosts),
    );
  }
});

test('cors: a wildcard over a top-level domain in originHosts throws', () => {
  assert.throws(() => cors({ originHosts: ['*.com'], credentials: true }), invalid);
  assert.throws(() => cors({ originHosts: ['*.com'] }), invalid);
});

test("cors: '*' means any origin without credentials and throws with them", () => {
  const anyOrigin = check({ origin: '*' }, 'https://a.example');
  assert.equal(anyOrigin.allowed, true);
  assert.equal(anyOrigin.headers['Access-Control-Allow-Origin'], '*');
  assert.equal(check({ origin: ['*'] }, 'https://b.example').allowed, true);
  assert.throws(() => cors({ origin: '*', credentials: true }), invalid);
  assert.throws(() => cors({ origin: ['https://a.example', '*'], credentials: true }), invalid);
});

test("cors: credentials with 'null' or an origin pattern that does not pin https warn", t => {
  const warn = t.mock.method(process, 'emitWarning', () => {});
  cors({ origin: ['null', 'https://app.example.com'], credentials: true });
  cors({ origin: /\.example\.com$/, credentials: true });
  const codes = warn.mock.calls.map(c => c.arguments[1]?.code);
  assert.ok(codes.includes('EXORTEK_SECURITY_CORS_NULL_ORIGIN'));
  assert.ok(codes.includes('EXORTEK_SECURITY_CORS_PATTERN_SCHEME'));
  warn.mock.resetCalls();
  cors({ origin: [/^https:\/\/([a-z]+\.)?example\.com$/, 'https://app.example.com'], credentials: true });
  cors({ origin: 'null' });
  assert.deepEqual(
    warn.mock.calls.map(c => c.arguments[1]?.code).filter(c => c?.startsWith('EXORTEK_SECURITY_CORS')),
    [],
  );
});
