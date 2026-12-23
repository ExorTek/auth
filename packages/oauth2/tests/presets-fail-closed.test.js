// Every provider preset must refuse a login when the provider's answer does
// not carry what a login needs. The provider is an in-process `fetch` stub.
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { after, before, test } from 'node:test';

import { generate } from '@exortek/jwk/generate';
import { sign } from '@exortek/jwt';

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
let keys;
before(async () => {
  for (const name of NAMES) {
    factories[name] = (await import(`../src/providers/${name}.js`))[name];
  }
  keys = await generate('RSA', { modulusLength: 2048, kid: 'k1', alg: 'RS256', use: 'sig' });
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
    if (/keys|certs|jwks/.test(pathname)) {
      return json({ keys: [keys.publicJwk] });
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

let nonce;

/** Start a flow for one preset and complete it against the current scenario. */
async function login(name, sc) {
  scenario = sc;
  const oauth = createOAuth({
    baseUrl: 'https://app.test',
    callback: '/auth/{provider}/callback',
    providers: [factories[name]({ ...CREDS, ...EXTRA[name] })],
  });
  const { url, session } = await oauth.authorize(name);
  const params = new URL(url).searchParams;
  nonce = params.get('nonce');
  const state = params.get('state');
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

const isOidc = name => factories[name](CREDS_FOR(name)).def.kind === 'oidc';
const CREDS_FOR = name => ({ ...CREDS, ...EXTRA[name] });
const issuerOf = name => {
  if (name === 'okta') {
    return OKTA;
  }
  const def = factories[name](CREDS_FOR(name)).def;
  return typeof def.issuer === 'string' ? def.issuer : `${new URL(def.authorizationEndpoint).origin}/${TID}/v2.0`;
};
const idTokenResponse = (name, claims) => async () => ({
  access_token: 'AT',
  token_type: 'Bearer',
  id_token: await sign({ nonce, tid: TID, ...claims }, keys.privateJwk, {
    alg: 'RS256',
    kid: 'k1',
    issuer: issuerOf(name),
    audience: CREDS.clientId,
    expiresIn: 300,
  }),
});

// Where each plain OAuth 2.0 preset reads the user id from its profile.
const ID_FIELD = {
  twitter: v => ({ data: { id: v, name: 'n' } }),
  amazon: v => ({ user_id: v }),
  bitbucket: v => ({ uuid: v }),
};
const profileWith = (name, v) => (ID_FIELD[name] ? ID_FIELD[name](v) : { id: v });
const tokenOk = () => ({ access_token: 'AT', token_type: 'bearer' });

const BAD_IDS = [
  ['no id', undefined],
  ['id null', null],
  ['id {}', {}],
  ['id []', []],
  ['id false', false],
  ['id ""', ''],
  ['id 1.5', 1.5],
  ['id -1', -1],
];

for (const name of NAMES) {
  test(`${name}: a profile without a usable user id refuses the login`, async () => {
    if (isOidc(name)) {
      // The subject comes from the verified id_token; a UserInfo answer whose
      // sub is not that same string is not used (OIDC Core §5.3.2).
      await assert.rejects(
        login(name, { token: idTokenResponse(name, {}), profile: {} }),
        refusedWith(ErrorCode.ID_TOKEN_INVALID),
        'id_token without sub',
      );
      if (!factories[name](CREDS_FOR(name)).def.userinfoEndpoint && name !== 'okta') {
        return;
      }
      for (const sub of [123, null, '', {}]) {
        await assert.rejects(
          login(name, { token: idTokenResponse(name, { sub: 'sub-1' }), profile: { sub } }),
          refusedWith(ErrorCode.SUB_MISMATCH),
          `userinfo sub ${JSON.stringify(sub)}`,
        );
      }
      return;
    }
    for (const [label, id] of BAD_IDS) {
      await assert.rejects(
        login(name, { token: tokenOk, profile: profileWith(name, id) }),
        refusedWith(ErrorCode.INVALID_SUBJECT),
        label,
      );
    }
    await assert.rejects(
      login(name, { token: tokenOk, profile: { message: 'Bad credentials' } }),
      refusedWith(ErrorCode.INVALID_SUBJECT),
      'error body as profile',
    );
  });

  test(`${name}: a genuine user id still logs in`, async () => {
    if (isOidc(name)) {
      const { user } = await login(name, { token: idTokenResponse(name, { sub: 'sub-1' }), profile: { sub: 'sub-1' } });
      assert.equal(user.sub, 'sub-1');
      return;
    }
    const { user } = await login(name, { token: tokenOk, profile: profileWith(name, 'abc') });
    assert.equal(user.sub, 'abc');
  });
}

test('github: a numeric user id becomes its decimal string', async () => {
  const { user } = await login('github', { token: tokenOk, profile: { id: 123 } });
  assert.equal(user.sub, '123');
});

test('a custom provider whose mapUser yields no subject is refused', async () => {
  const { defineProvider } = await import('../src/index.js');
  const custom = defineProvider({
    id: 'custom',
    kind: 'oauth2',
    authorizationEndpoint: 'https://idp.test/authorize',
    tokenEndpoint: 'https://idp.test/token',
    userinfoEndpoint: 'https://idp.test/me',
    mapUser: raw => ({ sub: /** @type {any} */ (raw.id) }),
  });
  factories.custom = custom;
  await assert.rejects(login('custom', { token: tokenOk, profile: { id: 7 } }), refusedWith(ErrorCode.INVALID_SUBJECT));
  delete factories.custom;
});
