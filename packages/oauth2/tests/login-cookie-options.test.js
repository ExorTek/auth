/**
 * Flow cookie options that cannot work are refused when the middleware is
 * built, and a cookie is cleared with the attributes it was set with.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { ErrorCode } from '../src/internal/errors.js';
import { createLoginFlow } from '../src/middleware/core.js';

const SECRET = 'flow-cookie-secret-value-32-bytes!';

/** @param {'GET'|'POST'} method  how the one provider, `idp`, answers */
const fakeOauth = (method = 'GET') => ({
  authorize: async () => ({ url: 'https://idp.test/authorize', session: 'flow', warnings: [] }),
  callback: async () => ({ tokens: { access_token: 'AT' }, user: { sub: 'u1' }, warnings: [] }),
  callbackMethod: () => method,
  providers: ['idp'],
});

test("cookie.sameSite 'strict' is refused: the provider's redirect back would never carry it", () => {
  for (const cookie of [{ secret: SECRET, sameSite: 'strict' }, { sameSite: 'Strict' }]) {
    assert.throws(() => createLoginFlow({ oauth: fakeOauth(), cookie }), { code: ErrorCode.INVALID_ARGUMENT });
  }
  createLoginFlow({ oauth: fakeOauth(), cookie: { secret: SECRET, sameSite: 'lax' } });
});

test('a form_post provider with cookie.secure: false is refused at construction', () => {
  assert.throws(() => createLoginFlow({ oauth: fakeOauth('POST'), cookie: { secret: SECRET, secure: false } }), {
    code: ErrorCode.INVALID_ARGUMENT,
  });
  createLoginFlow({ oauth: fakeOauth('GET'), cookie: { secret: SECRET, secure: false } });
});

test('a cookie set without Secure is cleared without Secure', async () => {
  const flow = createLoginFlow({ oauth: fakeOauth(), cookie: { secret: SECRET, secure: false } });
  const start = await flow.start({ provider: 'idp' });
  assert.doesNotMatch(start.setCookies[0], /Secure/i);
  const cookie = start.setCookies[0].split(';')[0];
  const done = await flow.callback({
    provider: 'idp',
    method: 'GET',
    query: { state: 's', code: 'c' },
    cookieHeader: cookie,
  });
  assert.equal(done.type, 'result');
  assert.match(done.setCookies[0], /^oauth_flow=;.*Max-Age=0/i);
  assert.doesNotMatch(done.setCookies[0], /Secure/i);
  assert.match(done.setCookies[0], /SameSite=Lax/i);
});

test('a form_post cookie is cleared with SameSite=None; Secure', async () => {
  const flow = createLoginFlow({ oauth: fakeOauth('POST'), cookie: { secret: SECRET } });
  const start = await flow.start({ provider: 'idp' });
  const cookie = start.setCookies[0].split(';')[0];
  const done = await flow.callback({
    provider: 'idp',
    method: 'POST',
    cookieHeader: cookie,
    form: { headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'state=s&code=c' },
  });
  assert.equal(done.type, 'result');
  assert.match(done.setCookies[0], /Max-Age=0/);
  assert.match(done.setCookies[0], /SameSite=None/i);
  assert.match(done.setCookies[0], /Secure/i);
});
