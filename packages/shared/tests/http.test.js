import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import {
  appendSetCookieHeader,
  mergeVary,
  parseBearer,
  normalizeHeaders,
  lowerCaseHeaderNames,
  pathOf,
  sendExpressResponse,
  sendFastifyResponse,
  sendNodeJson,
} from '../src/http.js';

describe('appendSetCookieHeader', () => {
  test('undefined → returns new value as string', () => {
    assert.equal(appendSetCookieHeader(undefined, 'a=1'), 'a=1');
  });

  test('null → returns new value as string', () => {
    assert.equal(appendSetCookieHeader(null, 'a=1'), 'a=1');
  });

  test('empty string → returns new value as string', () => {
    // Empty string is falsy; treat like "nothing there yet".
    assert.equal(appendSetCookieHeader('', 'a=1'), 'a=1');
  });

  test('single existing string → returns [existing, value]', () => {
    assert.deepEqual(appendSetCookieHeader('a=1', 'b=2'), ['a=1', 'b=2']);
  });

  test('existing array → returns copy with value appended', () => {
    const existing = ['a=1', 'b=2'];
    const out = appendSetCookieHeader(existing, 'c=3');
    assert.deepEqual(out, ['a=1', 'b=2', 'c=3']);
    // Does not mutate the input.
    assert.deepEqual(existing, ['a=1', 'b=2']);
  });
});

describe('mergeVary', () => {
  test('nothing existing → the new value', () => {
    assert.equal(mergeVary(undefined, 'Origin'), 'Origin');
    assert.equal(mergeVary('', 'Origin'), 'Origin');
  });

  test('tokens are unioned, case-insensitively, keeping the first spelling', () => {
    assert.equal(mergeVary('Accept-Encoding', 'Origin'), 'Accept-Encoding, Origin');
    assert.equal(mergeVary('origin, Accept-Encoding', 'Origin, Sec-CH-UA'), 'origin, Accept-Encoding, Sec-CH-UA');
  });

  test('an array of header values is accepted', () => {
    assert.equal(mergeVary(['Accept-Encoding', 'Origin'], 'Cookie'), 'Accept-Encoding, Origin, Cookie');
  });

  test('* wins in either direction', () => {
    assert.equal(mergeVary('*', 'Origin'), '*');
    assert.equal(mergeVary('Origin', '*'), '*');
  });

  test('no change when every token is already there', () => {
    assert.equal(mergeVary('Origin, Accept-Encoding', 'accept-encoding'), 'Origin, Accept-Encoding');
  });
});

test('parseBearer returns the token for a Bearer header, whatever the case or padding', () => {
  assert.equal(parseBearer('Bearer abc'), 'abc');
  assert.equal(parseBearer('bEARER   abc  '), 'abc');
});

test('parseBearer returns null for anything else', () => {
  for (const value of [undefined, null, '', 'Bearer', 'Bearer ', 'Bearer\tabc', 'Basic abc']) {
    assert.equal(parseBearer(value), null);
  }
});

test('normalizeHeaders lower-cases names, joins repeats and ignores a missing object', () => {
  assert.deepEqual(normalizeHeaders({ Accept: ['a', 'b'], 'X-N': 1 }), { accept: 'a, b', 'x-n': '1' });
  assert.deepEqual(normalizeHeaders(undefined), {});
});

test('lowerCaseHeaderNames keeps values', () => {
  assert.deepEqual(lowerCaseHeaderNames({ 'Set-Cookie': 'a=1' }), { 'set-cookie': 'a=1' });
});

test('pathOf takes the path of a URL or a path', () => {
  assert.equal(pathOf('https://as.example.com/oauth/token?x=1'), '/oauth/token');
  assert.equal(pathOf('token'), '/token');
  assert.equal(pathOf(undefined), '/');
});

test('response writers send status, headers and the serialized body', () => {
  for (const [send, setter] of [
    [sendExpressResponse, 'setHeader'],
    [sendFastifyResponse, 'header'],
  ]) {
    const calls = [];
    const res = {
      status: v => calls.push(['status', v]),
      [setter]: (n, v) => calls.push([n, v]),
      send: v => calls.push(['send', v]),
    };
    send(res, { status: 201, headers: { a: '1' }, body: '{}' });
    assert.deepEqual(calls, [
      ['status', 201],
      ['a', '1'],
      ['send', '{}'],
    ]);
  }
});

test('sendNodeJson writes a JSON response', () => {
  const calls = [];
  sendNodeJson({ writeHead: (...a) => calls.push(a), end: v => calls.push(v) }, 403, { error: 'x' });
  assert.deepEqual(calls, [[403, { 'Content-Type': 'application/json' }], '{"error":"x"}']);
});

test('isLoopbackHost: the loopback names URL.hostname reports, nothing else', async () => {
  const { isLoopbackHost } = await import('../src/http.js');
  for (const url of ['http://localhost:1', 'http://127.0.0.1', 'http://[::1]:8080']) {
    assert.equal(isLoopbackHost(new URL(url).hostname), true, url);
  }
  for (const host of ['127.0.0.2', 'localhost.example', 'example.com', '']) {
    assert.equal(isLoopbackHost(host), false, host);
  }
});
