/**
 * Smoke tests for the runnable Express and Fastify example servers: drives a
 * full registration + authentication ceremony through each app's HTTP routes.
 */
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { app as expressApp } from '../examples/express-server.js';
import { app as fastifyApp } from '../examples/fastify-server.js';
import { makeNoneResponse, makeAssertionResponse } from './_helpers/webauthnFixture.js';

const RP_ID = 'localhost';
const ORIGIN = 'http://localhost:3000';

/**
 * Extract the `sid=...` cookie pair from a Set-Cookie header value.
 *
 * @param {string | string[] | null | undefined} header
 * @returns {string}
 */
function extractSessionCookie(header) {
  const first = Array.isArray(header) ? header[0] : header;
  assert.equal(typeof first, 'string', 'expected Set-Cookie header');
  const pair = first.split(';')[0];
  assert.match(pair, /^sid=.+/);
  return pair;
}

describe('passkey example servers — registration + authentication smoke', () => {
  test('express-server completes registration and login over HTTP', async () => {
    const server = await new Promise(resolve => {
      const s = expressApp.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const { port } = /** @type {import('node:net').AddressInfo} */ (server.address());
      const baseUrl = `http://127.0.0.1:${port}`;

      const regBeginRes = await fetch(`${baseUrl}/passkey/register/begin`, { method: 'POST' });
      assert.equal(regBeginRes.status, 200);
      const cookie = extractSessionCookie(regBeginRes.headers.get('set-cookie'));
      const regOptions = await regBeginRes.json();
      assert.equal(typeof regOptions.challenge, 'string');

      const reg = makeNoneResponse({
        rpId: RP_ID,
        challengeBase64Url: regOptions.challenge,
        origin: ORIGIN,
      });

      const regFinishRes = await fetch(`${baseUrl}/passkey/register/finish`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie },
        body: JSON.stringify(reg.response),
      });
      assert.equal(regFinishRes.status, 200);
      const regFinishBody = await regFinishRes.json();
      assert.equal(regFinishBody.ok, true);
      assert.equal(regFinishBody.credentialId, reg.response.id);

      const loginBeginRes = await fetch(`${baseUrl}/passkey/login/begin`, {
        method: 'POST',
        headers: { cookie },
      });
      assert.equal(loginBeginRes.status, 200);
      const loginOptions = await loginBeginRes.json();
      assert.equal(typeof loginOptions.challenge, 'string');
      assert.ok(loginOptions.allowCredentials.some(c => c.id === reg.response.id));

      const assertion = makeAssertionResponse({
        rpId: RP_ID,
        challengeBase64Url: loginOptions.challenge,
        origin: ORIGIN,
        privateKey: reg.privateKey,
        credentialId: reg.credentialId,
        counter: 1,
      });

      const loginFinishRes = await fetch(`${baseUrl}/passkey/login/finish`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie },
        body: JSON.stringify(assertion),
      });
      assert.equal(loginFinishRes.status, 200);
      const loginFinishBody = await loginFinishRes.json();
      assert.deepEqual(loginFinishBody, { ok: true, verified: true, userId: 'demo-user' });
    } finally {
      await new Promise((resolve, reject) => server.close(err => (err ? reject(err) : resolve())));
    }
  });

  test('fastify-server completes registration and login via app.inject', async () => {
    try {
      const regBeginRes = await fastifyApp.inject({
        method: 'POST',
        url: '/passkey/register/begin',
      });
      assert.equal(regBeginRes.statusCode, 200);
      const cookie = extractSessionCookie(regBeginRes.headers['set-cookie']);
      const regOptions = regBeginRes.json();
      assert.equal(typeof regOptions.challenge, 'string');

      const reg = makeNoneResponse({
        rpId: RP_ID,
        challengeBase64Url: regOptions.challenge,
        origin: ORIGIN,
      });

      const regFinishRes = await fastifyApp.inject({
        method: 'POST',
        url: '/passkey/register/finish',
        headers: { cookie },
        payload: reg.response,
      });
      assert.equal(regFinishRes.statusCode, 200);
      const regFinishBody = regFinishRes.json();
      assert.equal(regFinishBody.ok, true);
      assert.equal(regFinishBody.credentialId, reg.response.id);

      const loginBeginRes = await fastifyApp.inject({
        method: 'POST',
        url: '/passkey/login/begin',
        headers: { cookie },
      });
      assert.equal(loginBeginRes.statusCode, 200);
      const loginOptions = loginBeginRes.json();
      assert.equal(typeof loginOptions.challenge, 'string');
      assert.ok(loginOptions.allowCredentials.some(c => c.id === reg.response.id));

      const assertion = makeAssertionResponse({
        rpId: RP_ID,
        challengeBase64Url: loginOptions.challenge,
        origin: ORIGIN,
        privateKey: reg.privateKey,
        credentialId: reg.credentialId,
        counter: 1,
      });

      const loginFinishRes = await fastifyApp.inject({
        method: 'POST',
        url: '/passkey/login/finish',
        headers: { cookie },
        payload: assertion,
      });
      assert.equal(loginFinishRes.statusCode, 200);
      const loginFinishBody = loginFinishRes.json();
      assert.deepEqual(loginFinishBody, { ok: true, verified: true, userId: 'demo-user' });
    } finally {
      await fastifyApp.close();
    }
  });
});
