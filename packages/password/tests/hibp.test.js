import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createHibpClient } from '../src/hibp.js';
import { PasswordError, ErrorCode } from '../src/errors.js';

// Mock fetch that returns a canned HIBP response for a given SHA-1
// prefix. HIBP's real API responds with lines of `<suffix>:<count>`.
function mockFetchWithSuffix(suffix, count) {
  return async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    text: async () => `${suffix}:${count}\r\nABCDEF0000000000000000000000000000000:1`,
  });
}

test('hibp.check: matched suffix → pwned true with count', async () => {
  const sha1 = createHash('sha1').update('password', 'utf8').digest('hex').toUpperCase();
  const suffix = sha1.slice(5);
  const client = createHibpClient({ fetch: mockFetchWithSuffix(suffix, 100000) });
  const r = await client.check('password');
  assert.equal(r.pwned, true);
  assert.equal(r.count, 100000);
});

test('hibp.check: unmatched suffix → pwned false', async () => {
  const client = createHibpClient({ fetch: mockFetchWithSuffix('DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEA', 42) });
  const r = await client.check('probably-not-in-hibp-random-1234567');
  assert.equal(r.pwned, false);
  assert.equal(r.count, 0);
});

test('hibp.check: network failure without failOpen → HIBP_UNAVAILABLE', async () => {
  const client = createHibpClient({
    fetch: async () => {
      throw new Error('network down');
    },
  });
  await assert.rejects(
    client.check('password'),
    err => err instanceof PasswordError && err.code === ErrorCode.HIBP_UNAVAILABLE,
  );
});

test('hibp.check: failOpen returns { pwned: false } on network failure', async () => {
  const client = createHibpClient({
    fetch: async () => {
      throw new Error('network down');
    },
  });
  const r = await client.check('password', { failOpen: true });
  assert.deepEqual(r, { pwned: false, count: 0 });
});

test('hibp.check: non-200 response → HIBP_UNAVAILABLE', async () => {
  const client = createHibpClient({
    fetch: async () => ({ ok: false, status: 503, headers: new Headers(), text: async () => 'busy' }),
  });
  await assert.rejects(client.check('password'));
});

test('hibp: rejects malformed endpoint (no trailing slash)', () => {
  assert.throws(() => createHibpClient({ endpoint: 'https://api.example.com/range' }));
});

test('hibp: rejects invalid timeout', () => {
  assert.throws(() => createHibpClient({ timeoutMs: 50 }));
  assert.throws(() => createHibpClient({ timeoutMs: 999999 }));
});

test('hibp: rejects missing fetch when no global available', () => {
  // globalThis.fetch exists on Node 22 so this normally doesn't fire.
  // Verify by injecting an obviously-wrong value:
  assert.throws(() => createHibpClient({ fetch: 'not-a-function' }));
});

function sha1Prefix(bytes) {
  return createHash('sha1').update(bytes).digest('hex').toUpperCase().slice(0, 5);
}

test('hibp.check: checks the NFKC-normalised password, like hash() stores it', async () => {
  let requested;
  const client = createHibpClient({
    fetch: async url => {
      requested = url;
      return { ok: true, status: 200, headers: new Headers(), text: async () => '' };
    },
  });
  await client.check('\uFB01sh'); // "ﬁsh" with the fi ligature normalises to "fish"
  assert.equal(requested.endsWith(sha1Prefix(Buffer.from('fish'))), true);
});

test('hibp.check: a NUL byte is rejected like hash() rejects it', async () => {
  const client = createHibpClient({ fetch: mockFetchWithSuffix('A'.repeat(35), 1) });
  await assert.rejects(client.check('pass\u0000word'), err => err instanceof PasswordError);
});

test('hibp: refuses a cleartext http endpoint unless allowInsecureEndpoint is set', () => {
  assert.throws(
    () => createHibpClient({ endpoint: 'http://hibp.internal/range/' }),
    err => err instanceof PasswordError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
  assert.doesNotThrow(() => createHibpClient({ endpoint: 'http://hibp.internal/range/', allowInsecureEndpoint: true }));
});

test('hibp: rejects an endpoint that is not a URL', () => {
  assert.throws(() => createHibpClient({ endpoint: 'not a url/' }));
});

test('hibp.check: a response over maxBytes is refused as HIBP_UNAVAILABLE', async () => {
  const big = 'A'.repeat(300 * 1024);
  const client = createHibpClient({
    fetch: async () => ({ ok: true, status: 200, headers: new Headers(), text: async () => big }),
  });
  await assert.rejects(
    client.check('password'),
    err => err instanceof PasswordError && err.code === ErrorCode.HIBP_UNAVAILABLE,
  );
  const lenient = createHibpClient({
    maxBytes: 1024 * 1024,
    fetch: async () => ({ ok: true, status: 200, headers: new Headers(), text: async () => big }),
  });
  assert.deepEqual(await lenient.check('password'), { pwned: false, count: 0 });
});

test('hibp.check: a redirect is refused', async () => {
  let init;
  const client = createHibpClient({
    fetch: async (url, i) => {
      init = i;
      return { ok: false, status: 302, headers: new Headers({ location: 'http://evil.example/' }) };
    },
  });
  await assert.rejects(
    client.check('password'),
    err => err instanceof PasswordError && err.code === ErrorCode.HIBP_UNAVAILABLE,
  );
  assert.equal(init.redirect, 'manual');
});

test('hibp: rejects an invalid maxBytes', () => {
  assert.throws(() => createHibpClient({ maxBytes: 10 }));
  assert.throws(() => createHibpClient({ maxBytes: 1.5 }));
});

test('hibp.check: a matching suffix with a malformed count fails closed as pwned', async () => {
  const sha1 = createHash('sha1').update('password', 'utf8').digest('hex').toUpperCase();
  const suffix = sha1.slice(5);
  for (const count of ['abc', '1e3', '7 trailing', '-5', '']) {
    const client = createHibpClient({ fetch: mockFetchWithSuffix(suffix, count) });
    const r = await client.check('password');
    assert.equal(r.pwned, true, JSON.stringify(count));
    assert.equal(r.count, 1, JSON.stringify(count));
  }
  const padded = createHibpClient({ fetch: mockFetchWithSuffix(suffix, '0') });
  assert.deepEqual(await padded.check('password'), { pwned: false, count: 0 });
});
