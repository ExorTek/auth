// `userAgent` on the github and reddit presets: the header reaches the token and
// profile calls, the default is unchanged, and a non-string is refused.
import assert from 'node:assert/strict';
import { mock, test } from 'node:test';

import { ErrorCode, OAuth2Error } from '../src/index.js';
import { buildAuthorization } from '../src/flow/authorize.js';
import { handleCallback } from '../src/flow/callback.js';
import { github } from '../src/providers/github.js';
import { reddit } from '../src/providers/reddit.js';

const CREDS = { clientId: 'id', clientSecret: 'secret' };
const REDIRECT = 'https://app.com/cb';

const PRESETS = [
  { name: 'github', preset: github, profile: { id: 5, login: 'octo' } },
  { name: 'reddit', preset: reddit, profile: { id: 'abc', name: 'spez' } },
];

/** Run a login with `fetch` stubbed; returns the headers of every outgoing request. */
async function loginHeaders(provider, profile) {
  const seen = [];
  const fetchMock = mock.method(globalThis, 'fetch', async (url, init) => {
    seen.push({ url: String(url), headers: Object.fromEntries(new Headers(init?.headers)) });
    const body = String(url).includes('token') ? { access_token: 'AT', token_type: 'bearer' } : profile;
    return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
  });
  try {
    const { session } = await buildAuthorization(provider, { redirectUri: REDIRECT });
    await handleCallback(provider, { redirectUri: REDIRECT, query: { code: 'c', state: session.state }, session });
  } finally {
    fetchMock.mock.restore();
  }
  return seen;
}

for (const { name, preset, profile } of PRESETS) {
  test(`${name}: a custom userAgent reaches the token and profile requests`, async () => {
    const seen = await loginHeaders(preset({ ...CREDS, userAgent: 'my-app/1.0' }), profile);
    const userinfo = seen.find(r => !r.url.includes('token') && !r.url.includes('/emails'));
    assert.ok(userinfo);
    assert.equal(userinfo.headers['user-agent'], 'my-app/1.0');
    assert.equal(seen.find(r => r.url.includes('token')).headers['user-agent'], 'my-app/1.0');
  });

  test(`${name}: the default User-Agent is unchanged`, async () => {
    const seen = await loginHeaders(preset(CREDS), profile);
    for (const request of seen) {
      assert.equal(request.headers['user-agent'], 'exortek-oauth2');
    }
  });

  test(`${name}: a non-string or empty userAgent throws the package error`, () => {
    for (const userAgent of [42, true, {}, ['x'], '']) {
      assert.throws(
        () => preset({ ...CREDS, userAgent }),
        err => err instanceof OAuth2Error && err.code === ErrorCode.INVALID_ARGUMENT,
      );
    }
  });
}
