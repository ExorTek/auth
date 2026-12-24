/**
 * `oauth.revoke()` for the presets whose provider documents a revocation
 * endpoint: it must hit the documented URL with the documented client
 * authentication and body.
 */
import assert from 'node:assert/strict';
import { test, afterEach } from 'node:test';

import { createOAuth } from '../src/index.js';
import { twitter } from '../src/providers/twitter.js';
import { twitch } from '../src/providers/twitch.js';
import { linkedin } from '../src/providers/linkedin.js';

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** Revoke `token` through `factory` and return what reached the stubbed fetch. */
async function revokeVia(name, factory, token, hint) {
  /** @type {{ url: string, method: string, headers: Headers, body: URLSearchParams }[]} */
  const calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({
      url: String(url),
      method: init.method,
      headers: new Headers(init.headers),
      body: new URLSearchParams(String(init.body)),
    });
    return new Response('', { status: 200 });
  };
  const oauth = createOAuth({
    baseUrl: 'https://app.test',
    callback: '/auth/{provider}/callback',
    providers: [factory({ clientId: 'cid', clientSecret: 'csecret' })],
  });
  await oauth.revoke(name, token, hint);
  assert.equal(calls.length, 1);
  return calls[0];
}

test('twitter: revoke posts the token to api.x.com with HTTP Basic client auth', async () => {
  const call = await revokeVia('twitter', twitter, 'tok-1', 'refresh_token');
  assert.equal(call.url, 'https://api.x.com/2/oauth2/revoke');
  assert.equal(call.method, 'POST');
  assert.equal(call.headers.get('authorization'), `Basic ${Buffer.from('cid:csecret').toString('base64')}`);
  assert.equal(call.body.get('token'), 'tok-1');
  assert.equal(call.body.get('token_type_hint'), 'refresh_token');
  assert.equal(call.body.get('client_id'), 'cid');
  assert.equal(call.body.get('client_secret'), null);
});

test('twitch: revoke posts client_id and token to id.twitch.tv', async () => {
  const call = await revokeVia('twitch', twitch, 'tok-2');
  assert.equal(call.url, 'https://id.twitch.tv/oauth2/revoke');
  assert.equal(call.method, 'POST');
  assert.equal(call.headers.get('authorization'), null);
  assert.equal(call.body.get('client_id'), 'cid');
  assert.equal(call.body.get('token'), 'tok-2');
});

test('linkedin: no revocation endpoint is declared, so revoke refuses', async () => {
  globalThis.fetch = async () => {
    throw new Error('no request expected');
  };
  const oauth = createOAuth({
    baseUrl: 'https://app.test',
    callback: '/auth/{provider}/callback',
    providers: [linkedin({ clientId: 'cid', clientSecret: 'csecret' })],
  });
  await assert.rejects(oauth.revoke('linkedin', 'tok'), { message: /no revocation endpoint/ });
});
