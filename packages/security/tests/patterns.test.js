import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cors, SecurityError } from '../src/index.js';

/** Collect the EXORTEK_SECURITY_* warnings emitted while `fn` runs. */
async function warningsFrom(fn) {
  const seen = [];
  const onWarning = w => {
    if (String(w.code).startsWith('EXORTEK_SECURITY_')) {
      seen.push(w.code);
    }
  };
  process.on('warning', onWarning);
  try {
    fn();
    await new Promise(resolve => setImmediate(resolve));
  } finally {
    process.off('warning', onWarning);
  }
  return seen;
}

test('a pattern without ^ matches a look-alike host and warns', async () => {
  const pattern = /example\.com$/;
  assert.equal(pattern.test('https://evilexample.com'), true, 'the hazard is real');
  const codes = await warningsFrom(() => cors({ origin: pattern }));
  assert.deepEqual(codes, ['EXORTEK_SECURITY_UNANCHORED_ORIGIN_START']);
});

test('an unescaped dot in a host name warns', async () => {
  const pattern = /^https:\/\/app.example\.com$/;
  assert.equal(pattern.test('https://appxexample.com'), true, 'the hazard is real');
  const codes = await warningsFrom(() => cors({ origin: pattern }));
  assert.deepEqual(codes, ['EXORTEK_SECURITY_UNESCAPED_DOT_ORIGIN']);
});

test('a missing $ still warns (existing behaviour)', async () => {
  const codes = await warningsFrom(() => cors({ origin: /^https:\/\/app\.example\.com/ }));
  assert.deepEqual(codes, ['EXORTEK_SECURITY_UNANCHORED_ORIGIN']);
});

test('well-formed patterns stay quiet', async () => {
  const codes = await warningsFrom(() => {
    cors({ origin: /^https:\/\/app\.example\.com$/ });
    cors({ origin: /^https:\/\/[a-z0-9-]+\.example\.com$/ });
    cors({ origin: /\.example\.com$/ }); // a deliberate subdomain suffix match
    cors({ origin: /^https:\/\/.*\.example\.com$/ }); // `.*` is a wildcard, not a literal dot
  });
  assert.deepEqual(codes, []);
});

test('credentials with a predicate that accepts any origin is refused', () => {
  assert.throws(
    () => cors({ origin: () => true, credentials: true }),
    err => err instanceof SecurityError && err.code === 'INVALID_ARGUMENT' && /every origin/.test(err.message),
  );
  assert.throws(() => cors({ origin: o => Boolean(o), credentials: true }), SecurityError);
});

test('credentials with a real predicate, and an any-origin predicate without credentials, are fine', () => {
  assert.doesNotThrow(() => cors({ origin: o => o === 'https://app.example.com', credentials: true }));
  assert.doesNotThrow(() => cors({ origin: () => true }));
  assert.doesNotThrow(() => cors({ origin: async () => true, credentials: true }), 'async predicates are not probed');
});
