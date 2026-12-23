import assert from 'node:assert/strict';
import { test, afterEach } from 'node:test';

import { ErrorCode, discover as publicDiscover } from '../src/index.js';
import { discover, _clearDiscoveryCache } from '../src/internal/discovery.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

afterEach(() => _clearDiscoveryCache());

test('pulls endpoints from /.well-known/openid-configuration', async () => {
  const signer = await makeSigner();
  const as = await startStubAS({ publicJwks: [signer.publicJwk] });
  try {
    const doc = await discover(as.issuer);
    assert.equal(doc.issuer, as.issuer);
    assert.equal(doc.authorizationEndpoint, `${as.base}/authorize`);
    assert.equal(doc.tokenEndpoint, `${as.base}/token`);
    assert.equal(doc.userinfoEndpoint, `${as.base}/userinfo`);
    assert.equal(doc.jwksUri, `${as.base}/.well-known/jwks.json`);
  } finally {
    await as.close();
  }
});

test('rejects an issuer that does not match the document', async () => {
  const signer = await makeSigner();
  // Serve a discovery doc whose `issuer` is a lie.
  const as = await startStubAS({ publicJwks: [signer.publicJwk], extraDiscovery: { issuer: 'https://evil.example' } });
  try {
    await assert.rejects(discover(as.issuer), err => {
      assert.equal(err.code, ErrorCode.DISCOVERY_FAILED);
      assert.match(err.message, /does not match/);
      return true;
    });
  } finally {
    await as.close();
  }
});

test('rejects a discovered endpoint that is not https', async () => {
  const signer = await makeSigner();
  const as = await startStubAS({
    publicJwks: [signer.publicJwk],
    extraDiscovery: { token_endpoint: 'http://as.example.com/token' },
  });
  try {
    await assert.rejects(discover(as.issuer), err => {
      assert.equal(err.code, ErrorCode.DISCOVERY_FAILED);
      return true;
    });
  } finally {
    await as.close();
  }
});

/** A `fetch` that answers with headers at once and then streams `chunks`. */
function streamingFetch(chunks, { never = false } = {}) {
  return async (_url, init) =>
    new Response(
      new ReadableStream({
        pull(controller) {
          if (chunks.length) {
            controller.enqueue(new TextEncoder().encode(chunks.shift()));
          } else if (!never) {
            controller.close();
          } else {
            return new Promise((_resolve, reject) => {
              init.signal.addEventListener('abort', () => reject(init.signal.reason));
            });
          }
        },
      }),
      { status: 200 },
    );
}

/** A `fetch` serving a minimal document for whatever issuer is asked, counting calls. */
function countingFetch() {
  const fetchImpl = async url => {
    fetchImpl.calls++;
    const issuer = new URL(url).origin;
    return new Response(
      JSON.stringify({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token` }),
    );
  };
  fetchImpl.calls = 0;
  return fetchImpl;
}

test('discover is public and takes a fetch override', async () => {
  const fetchImpl = countingFetch();
  const doc = await publicDiscover('https://op.example.com', { fetchImpl });
  assert.equal(doc.tokenEndpoint, 'https://op.example.com/token');
  assert.equal(fetchImpl.calls, 1);
});

test('times out a document body that never finishes', async () => {
  const fetchImpl = streamingFetch(['{"issuer":'], { never: true });
  await assert.rejects(discover('https://op.example.com', { timeout: 50, fetchImpl }), /timed out/);
});

test('refuses a document larger than 1 MB', async () => {
  const huge = Array.from({ length: 20 }, () => 'x'.repeat(64 * 1024));
  const fetchImpl = streamingFetch(['{"pad":"', ...huge, '"}']);
  await assert.rejects(discover('https://op.example.com', { fetchImpl }), /exceeds/);
});

test('keeps a bounded number of issuers cached', async () => {
  const fetchImpl = countingFetch();
  for (let i = 0; i <= 100; i++) {
    await discover(`https://op${i}.example.com`, { fetchImpl });
  }
  await discover('https://op100.example.com', { fetchImpl });
  assert.equal(fetchImpl.calls, 101);
  await discover('https://op0.example.com', { fetchImpl });
  assert.equal(fetchImpl.calls, 102);
});

test('refetches once the ttl has passed', async () => {
  const fetchImpl = countingFetch();
  await discover('https://op.example.com', { fetchImpl, ttl: 20 });
  await discover('https://op.example.com', { fetchImpl, ttl: 20 });
  assert.equal(fetchImpl.calls, 1);
  await new Promise(r => setTimeout(r, 40));
  await discover('https://op.example.com', { fetchImpl, ttl: 20 });
  assert.equal(fetchImpl.calls, 2);
});

/** A `fetch` serving `doc` (with `issuer` filled in from the URL), counting calls. */
function docFetch(doc = {}) {
  const fetchImpl = async url => {
    fetchImpl.calls++;
    const u = new URL(url);
    const issuer = `${u.origin}${u.pathname.replace('/.well-known/openid-configuration', '')}`;
    return new Response(
      JSON.stringify({
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        ...doc,
      }),
    );
  };
  fetchImpl.calls = 0;
  return fetchImpl;
}

test('a plain-http issuer on a remote host is refused before any fetch', async () => {
  const fetchImpl = docFetch();
  await assert.rejects(discover('http://idp.example', { fetchImpl }), { code: ErrorCode.INVALID_ARGUMENT });
  assert.equal(fetchImpl.calls, 0);
});

test('an issuer with credentials, a query or a fragment is refused (OIDC Discovery §3)', async () => {
  const fetchImpl = docFetch();
  for (const issuer of ['https://u:p@idp.example', 'https://idp.example?x=1', 'https://idp.example#f', 'not a url']) {
    await assert.rejects(discover(issuer, { fetchImpl }), { code: ErrorCode.INVALID_ARGUMENT }, issuer);
  }
  assert.equal(fetchImpl.calls, 0);
});

test('a remote https issuer may not name http loopback endpoints', async () => {
  for (const key of ['token_endpoint', 'userinfo_endpoint', 'jwks_uri']) {
    _clearDiscoveryCache();
    const fetchImpl = docFetch({ [key]: 'http://127.0.0.1:6379/x' });
    await assert.rejects(discover('https://idp.example', { fetchImpl }), { code: ErrorCode.DISCOVERY_FAILED }, key);
  }
});

test('a loopback http issuer keeps its loopback http endpoints', async () => {
  const fetchImpl = docFetch({ jwks_uri: 'http://localhost:9/jwks' });
  const doc = await discover('http://127.0.0.1:9', { fetchImpl });
  assert.equal(doc.tokenEndpoint, 'http://127.0.0.1:9/token');
});

test('allowHost gates the issuer before the fetch, and every endpoint', async () => {
  const fetchImpl = docFetch({ userinfo_endpoint: 'https://other.example/userinfo' });
  await assert.rejects(discover('https://idp.example', { fetchImpl, allowHost: () => false }), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
  assert.equal(fetchImpl.calls, 0);

  const allowHost = host => host === 'idp.example';
  await assert.rejects(discover('https://idp.example', { fetchImpl, allowHost }), {
    code: ErrorCode.DISCOVERY_FAILED,
  });
  // A document cached by a call without allowHost is still checked.
  _clearDiscoveryCache();
  await discover('https://idp.example', { fetchImpl });
  await assert.rejects(discover('https://idp.example', { fetchImpl, allowHost }), {
    code: ErrorCode.DISCOVERY_FAILED,
  });
  const both = await discover('https://idp.example', {
    fetchImpl,
    allowHost: host => host.endsWith('.example'),
  });
  assert.equal(both.userinfoEndpoint, 'https://other.example/userinfo');
});

test('a returned document is a copy: a caller cannot change what the next one gets', async () => {
  const fetchImpl = docFetch({ end_session_endpoint: 'https://idp.example/logout' });
  const first = await discover('https://idp.example', { fetchImpl });
  first.raw.end_session_endpoint = 'https://evil.example/logout';
  first.tokenEndpoint = 'https://evil.example/token';
  const second = await discover('https://idp.example', { fetchImpl });
  assert.equal(second.raw.end_session_endpoint, 'https://idp.example/logout');
  assert.equal(second.tokenEndpoint, 'https://idp.example/token');
  assert.equal(fetchImpl.calls, 1);
});
