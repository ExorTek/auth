// Every provider preset must refuse a login when the provider's answer does
// not carry what a login needs. The provider is an in-process `fetch` stub.
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { after, before, test } from 'node:test';

import { createOAuth, ErrorCode, OAuth2Error } from '../src/index.js';

const OKTA = 'https://okta.test/oauth2/default';
const TID = '11111111-2222-3333-4444-555555555555';
const CREDS = { clientId: 'rp', clientSecret: 'secret' };
const EXTRA = { okta: { issuer: OKTA }, microsoft: { tenant: TID }, azure: { tenant: TID } };

const NAMES = readdirSync(new URL('../src/providers/', import.meta.url))
  .filter(file => file.endsWith('.js') && !file.startsWith('_'))
  .map(file => file.slice(0, -3));

/** @type {Record<string, Function>} */
const factories = {};
before(async () => {
  for (const name of NAMES) {
    factories[name] = (await import(`../src/providers/${name}.js`))[name];
  }
});

/** @type {{ token: (body: URLSearchParams) => unknown, profile?: unknown }} */
let scenario;
const realFetch = globalThis.fetch;
const json = body =>
  new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
before(() => {
  globalThis.fetch = async (url, init = {}) => {
    const { pathname } = new URL(url);
    if (pathname.endsWith('/.well-known/openid-configuration')) {
      return json({
        issuer: OKTA,
        authorization_endpoint: `${OKTA}/authorize`,
        token_endpoint: `${OKTA}/token`,
        userinfo_endpoint: `${OKTA}/userinfo`,
        jwks_uri: `${OKTA}/keys`,
      });
    }
    if ((init.method ?? 'GET') === 'POST') {
      return json(await scenario.token(new URLSearchParams(init.body)));
    }
    if (/emails/.test(pathname)) {
      return json([]);
    }
    return json(scenario.profile ?? {});
  };
});
after(() => {
  globalThis.fetch = realFetch;
});

/** Start a flow for one preset and complete it against the current scenario. */
async function login(name, sc) {
  scenario = sc;
  const oauth = createOAuth({
    baseUrl: 'https://app.test',
    callback: '/auth/{provider}/callback',
    providers: [factories[name]({ ...CREDS, ...EXTRA[name] })],
  });
  const { url, session } = await oauth.authorize(name);
  const state = new URL(url).searchParams.get('state');
  return oauth.callback(name, { code: 'code', state }, { session });
}

const refusedWith = code => err => {
  assert.ok(err instanceof OAuth2Error, `expected OAuth2Error, got ${err}`);
  assert.equal(err.code, code, err.message);
  return true;
};

test('the preset list is not empty', () => {
  assert.ok(NAMES.length >= 18, NAMES.join(','));
});

const TOKEN_CASES = [
  ['200 with an error member', () => ({ error: 'bad_verification_code', error_description: 'expired' })],
  ['200 with an error member next to an access_token', () => ({ error: 'invalid_grant', access_token: 'AT' })],
  ['200 without an access_token', () => ({ token_type: 'bearer' })],
  ['200 with an empty access_token', () => ({ access_token: '', token_type: 'bearer' })],
  ['200 with a non-string access_token', () => ({ access_token: 12345, token_type: 'bearer' })],
  ['200 with an id_token but no access_token', () => ({ id_token: 'a.b.c', token_type: 'bearer' })],
  ['200 with a JSON array', () => []],
];

for (const name of NAMES) {
  for (const [label, token] of TOKEN_CASES) {
    test(`${name}: token response ${label} refuses the login`, async () => {
      await assert.rejects(login(name, { token }), refusedWith(ErrorCode.TOKEN_EXCHANGE_FAILED));
    });
  }
}

test('the token error code is quoted only when it is a plain RFC 6749 error code', async () => {
  await assert.rejects(login('github', { token: () => ({ error: 'bad_verification_code' }) }), err =>
    err.message.endsWith(': bad_verification_code'),
  );
  await assert.rejects(
    login('github', { token: () => ({ error: 'call "+1-555" now' }) }),
    err => !err.message.includes('555') && err.details.error === 'call "+1-555" now',
  );
});

test('a refused token response never copies a token into the error details', async () => {
  await assert.rejects(
    login('github', { token: () => ({ error: 'invalid_grant', access_token: 'AT', refresh_token: 'RT' }) }),
    err => !JSON.stringify(err.details).includes('AT') && !JSON.stringify(err.details).includes('RT'),
  );
});
