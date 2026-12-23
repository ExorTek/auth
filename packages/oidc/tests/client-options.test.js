/**
 * createClient forwards the oauth2 relying-party controls it is built on,
 * and refuses an option it does not know instead of dropping it.
 */
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';

import { createClient } from '../src/index.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

const CLIENT_ID = 'test-client';
let as;
let signer;
const seen = { auth: [] };
const holder = {};
before(async () => {
  signer = await makeSigner();
  as = await startStubAS({
    publicJwks: [signer.publicJwk],
    token: (body, req) => {
      seen.auth.push({ header: req?.headers?.authorization, secret: body.get('client_secret') });
      return { access_token: 'at', token_type: 'Bearer', id_token: holder.idToken };
    },
    userinfo: () => ({ sub: 'user-1' }),
  });
});
after(() => as.close());

const base = extra => ({
  issuer: as.issuer,
  clientId: CLIENT_ID,
  clientSecret: 'shh',
  redirectUri: 'https://app.test/cb',
  ...extra,
});

async function login(client, claims = {}) {
  const { url, session } = await client.authorize();
  const u = new URL(url);
  holder.idToken = await signer.mint(
    { iss: as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: u.searchParams.get('nonce'), ...claims },
    claims.exp ? {} : { expiresIn: '5m' },
  );
  return client.handleCallback({ code: 'c', state: u.searchParams.get('state') }, { session });
}

test('an unknown option is refused', () => {
  assert.throws(() => createClient(base({ requireAtHsh: true })), {
    name: 'OidcError',
    code: 'INVALID_ARGUMENT',
    message: /requireAtHsh/,
  });
});

test('requireAtHash refuses an id_token without at_hash', async () => {
  await assert.rejects(login(createClient(base({ requireAtHash: true }))));
  assert.equal((await login(createClient(base()))).claims.sub, 'user-1');
});

test('idTokenMaxAge refuses an old id_token', async () => {
  const now = Math.floor(Date.now() / 1000);
  const old = { iat: now - 3600, exp: now + 300 };
  await assert.rejects(login(createClient(base({ idTokenMaxAge: '5m' })), old));
  assert.equal((await login(createClient(base()), old)).claims.sub, 'user-1');
});

test("clientAuth: 'basic' sends the secret in the Authorization header", async () => {
  seen.auth.length = 0;
  await login(createClient(base({ clientAuth: 'basic' })));
  assert.match(String(seen.auth[0].header), /^Basic /);
  assert.equal(seen.auth[0].secret, null);
});

test('security is forwarded to the hub', async () => {
  assert.throws(() => createClient(base({ security: { unverifiedEmail: 'bogus' } })), /unverifiedEmail/);
});

test('refresh verifies a returned id_token and holds it to the given sub', async () => {
  const client = createClient(base());
  const mintFor = sub => signer.mint({ iss: as.issuer, sub, aud: CLIENT_ID }, { expiresIn: '5m' });
  holder.idToken = await mintFor('user-2');
  await assert.rejects(client.refresh('rt', { sub: 'user-1' }), { code: 'SUB_MISMATCH' });
  holder.idToken = await mintFor('user-1');
  assert.equal((await client.refresh('rt', { sub: 'user-1' })).access_token, 'at');
});
