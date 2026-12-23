import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';

import { fetchCapped, fetchJsonCapped, redactUrl } from '../src/fetch-capped.js';

const fail = (reason, message) => Object.assign(new Error(message), { reason });

const server = createServer((req, res) => {
  if (req.url === '/drip') {
    // Headers immediately, then one byte every 100 ms — forever.
    res.writeHead(200, { 'content-type': 'application/json' });
    const t = setInterval(() => res.write(' '), 100);
    res.on('close', () => clearInterval(t));
    return;
  }
  if (req.url === '/big') {
    res.writeHead(200); // chunked, no content-length
    res.end('x'.repeat(10_000));
    return;
  }
  if (req.url === '/redirect') {
    res.writeHead(302, { location: 'http://169.254.169.254/' });
    res.end();
    return;
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end('{"ok":true}');
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
after(() => server.close());

test('fetchCapped: the deadline covers a body that is still dripping', async () => {
  const started = Date.now();
  await assert.rejects(fetchCapped(`${base}/drip`, {}, { timeoutMs: 300, maxBytes: 1_000_000, fail }), {
    reason: 'timeout',
  });
  assert.ok(Date.now() - started < 2000);
});

test('fetchCapped: an undeclared oversized body stops at maxBytes', async () => {
  await assert.rejects(fetchCapped(`${base}/big`, {}, { timeoutMs: 2000, maxBytes: 1000, fail }), {
    reason: 'too_large',
  });
});

test('fetchCapped: redirects are refused', async () => {
  await assert.rejects(fetchCapped(`${base}/redirect`, {}, { timeoutMs: 2000, maxBytes: 1000, fail }), {
    reason: 'redirect',
  });
});

test('fetchCapped: returns the response and text', async () => {
  const { response, text } = await fetchCapped(`${base}/ok`, {}, { timeoutMs: 2000, maxBytes: 1000, fail });
  assert.equal(response.status, 200);
  assert.deepEqual(JSON.parse(text), { ok: true });
});

test('redactUrl keeps origin and path, drops credentials, query and fragment', () => {
  assert.equal(redactUrl('https://user:pw@example.com/jwks.json?token=abc#frag'), 'https://example.com/jwks.json');
  assert.equal(redactUrl('http://localhost:8080/a'), 'http://localhost:8080/a');
  assert.equal(redactUrl('not a url'), '[invalid url]');
});

test('fetchCapped error messages never carry credentials or the query string', async () => {
  const url = 'https://user:pw@example.com/jwks.json?token=secret';
  const seen = [];
  const fail = (reason, message) => {
    seen.push(message);
    return new Error(message);
  };
  const fetchImpl = async () => {
    throw new Error('boom');
  };
  await assert.rejects(fetchCapped(url, {}, { timeoutMs: 1000, maxBytes: 10, fail, fetchImpl }));
  const redirect = async () => ({ status: 302, headers: new Headers(), body: null });
  await assert.rejects(fetchCapped(url, {}, { timeoutMs: 1000, maxBytes: 10, fail, fetchImpl: redirect }));
  assert.equal(seen.length, 2);
  for (const m of seen) {
    assert.ok(!m.includes('secret') && !m.includes('pw@') && !m.includes('user:'), m);
    assert.ok(m.includes('https://example.com/jwks.json'), m);
  }
});

test('fetchJsonCapped parses JSON and reports empty and non-JSON bodies', async () => {
  const run = body =>
    fetchJsonCapped(
      'https://example.test/x',
      {},
      {
        timeoutMs: 1000,
        maxBytes: 100,
        fetchImpl: async () => new Response(body),
        fail: reason => new Error(reason),
      },
    );
  assert.deepEqual((await run('{"a":1}')).body, { a: 1 });
  assert.deepEqual(await run('').then(r => [r.body, r.invalidJson]), [undefined, false]);
  assert.deepEqual(await run('<html>').then(r => [r.body, r.invalidJson]), [undefined, true]);
});

test('fetchCapped: a network failure keeps the URL secrets out of the message and the error as cause', async () => {
  const url = 'https://user:s3cr3t@jwks.example/keys?token=abc';
  const original = new TypeError(`Request cannot be constructed from a URL that includes credentials: ${url}`);
  const failWithCause = (reason, message, cause) => Object.assign(new Error(message, { cause }), { reason });
  const err = await fetchCapped(
    url,
    {},
    {
      timeoutMs: 2000,
      maxBytes: 1000,
      fail: failWithCause,
      fetchImpl: async () => {
        throw original;
      },
    },
  ).catch(e => e);
  assert.equal(err.reason, 'network');
  assert.doesNotMatch(err.message, /s3cr3t|token=abc|user/);
  assert.match(err.message, /https:\/\/jwks\.example\/keys/);
  assert.equal(err.cause, original);
});

test('fetchCapped: a maxBytes or timeoutMs that would switch a guard off throws before any request', async () => {
  let calls = 0;
  const fetchImpl = async () => {
    calls += 1;
    return new Response('{}');
  };
  for (const maxBytes of [NaN, undefined, '1mb', '1000', 0, -1, 1.5, Infinity, 2 ** 53]) {
    await assert.rejects(
      fetchCapped(`${base}/ok`, {}, { timeoutMs: 1000, maxBytes: /** @type {any} */ (maxBytes), fetchImpl, fail }),
      err => err instanceof TypeError && /maxBytes/.test(err.message),
      `maxBytes ${String(maxBytes)}`,
    );
  }
  for (const timeoutMs of [NaN, undefined, '1000', 0, -1, Infinity, 2_147_483_648]) {
    await assert.rejects(
      fetchCapped(`${base}/ok`, {}, { timeoutMs: /** @type {any} */ (timeoutMs), maxBytes: 1000, fetchImpl, fail }),
      err => err instanceof TypeError && /timeoutMs/.test(err.message),
      `timeoutMs ${String(timeoutMs)}`,
    );
  }
  assert.equal(calls, 0);
  const { text } = await fetchCapped(`${base}/ok`, {}, { timeoutMs: 2_147_483_647, maxBytes: 1000, fetchImpl, fail });
  assert.equal(text, '{}');
});
