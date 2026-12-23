// The Express login handlers must settle an async `onSuccess` / `onError`
// themselves: Express 4 drops the promise a handler returns, so a rejection
// left in it is an unhandled rejection that ends the process.
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { oauthLogin } from '../src/middleware/express.js';

const fakeOauth = () => ({
  authorize: async () => ({ url: 'https://provider.example/authorize', session: 'flow', warnings: [] }),
  callback: async () => ({ tokens: { access_token: 'AT' }, user: { sub: 'u1' }, warnings: [] }),
});

const SECRET = 'flow-cookie-secret-value-32-bytes!';

function response() {
  const res = { statusCode: 200, body: undefined, cookies: [] };
  res.getHeader = () => undefined;
  res.setHeader = (name, value) => name.toLowerCase() === 'set-cookie' && res.cookies.push(...[value].flat());
  res.status = code => ((res.statusCode = code), res);
  res.json = body => ((res.body = body), res);
  res.redirect = () => res;
  return res;
}

/**
 * Build the handlers and run `start`, so the callback request carries a
 * real flow session (cookie in web mode, body in api mode).
 */
async function setup(config) {
  const login = oauthLogin({ oauth: fakeOauth(), cookie: { secret: SECRET }, ...config });
  const started = response();
  await login.start({ params: { provider: 'google' }, headers: {}, body: {} }, started, () => {});
  const request =
    config.mode === 'api'
      ? () => ({
          params: { provider: 'google' },
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: { session: started.body.session, state: 's', code: 'c' },
        })
      : () => ({
          params: { provider: 'google' },
          method: 'GET',
          headers: { cookie: started.cookies[0].split(';')[0] },
          query: { state: 's', code: 'c' },
        });
  return { login, request };
}

/** Call a handler the way Express 4 does: its return value is ignored. */
async function dispatch(t, { login, request }) {
  const rejections = [];
  const onRejection = reason => rejections.push(reason);
  process.on('unhandledRejection', onRejection);
  t.after(() => process.off('unhandledRejection', onRejection));
  const res = response();
  const nextCalls = [];
  login.callback(request(), res, err => nextCalls.push(err));
  await new Promise(resolve => setTimeout(resolve, 20));
  return { res, nextCalls, rejections };
}

const failing = async () => {
  throw new Error('db down');
};

for (const mode of ['web', 'api']) {
  test(`express ${mode}: a rejecting async onSuccess reaches onError`, async t => {
    const seen = [];
    const app = await setup({ mode, onSuccess: failing, onError: ({ error }) => seen.push(error.message) });
    const { nextCalls, rejections } = await dispatch(t, app);
    assert.deepEqual(seen, ['db down']);
    assert.deepEqual(nextCalls, []);
    assert.deepEqual(rejections, []);
  });

  test(`express ${mode}: a rejecting async onError reaches next`, async t => {
    const app = await setup({
      mode,
      onSuccess: failing,
      onError: async () => {
        throw new Error('logger down');
      },
    });
    const { nextCalls, rejections } = await dispatch(t, app);
    assert.equal(nextCalls.length, 1);
    assert.equal(nextCalls[0].message, 'logger down');
    assert.deepEqual(rejections, []);
  });

  test(`express ${mode}: the handler settles after an async onSuccess finished`, async () => {
    let finished = false;
    const { login, request } = await setup({
      mode,
      onSuccess: async () => {
        await new Promise(resolve => setTimeout(resolve, 5));
        finished = true;
      },
    });
    await login.callback(request(), response(), () => {});
    assert.equal(finished, true);
  });
}

test('express web: a rejecting async onSuccess without onError reaches next', async t => {
  const { nextCalls, rejections } = await dispatch(t, await setup({ onSuccess: failing }));
  assert.equal(nextCalls.length, 1);
  assert.equal(nextCalls[0].message, 'db down');
  assert.deepEqual(rejections, []);
});

test('express api: a rejecting async onSuccess without onError answers JSON', async t => {
  const { res, nextCalls, rejections } = await dispatch(t, await setup({ mode: 'api', onSuccess: failing }));
  assert.equal(res.statusCode, 500);
  assert.equal(res.body.error, 'server_error');
  assert.deepEqual(nextCalls, []);
  assert.deepEqual(rejections, []);
});
