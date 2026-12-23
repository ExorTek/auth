import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { ErrorCode, OidcError, createClient } from '../src/index.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

const CLIENT_ID = 'test-client';
const REDIRECT_URI = 'https://app.example.com/callback';

/** @type {Array<() => Promise<unknown>>} */
const cleanups = [];
afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()();
  }
});

/**
 * Stand up a stub OP and an oidc client pointed at it. The token endpoint
 * serves whatever id_token the test mints into `holder.idToken` before the
 * exchange (the sync stub handler can't await, but the id_token is known
 * once `authorize` has produced the nonce).
 */
async function rig({ userinfo, clientConfig } = {}) {
  const signer = await makeSigner();
  const holder = { idToken: '' };
  const as = await startStubAS({
    publicJwks: [signer.publicJwk],
    token: () => ({
      access_token: 'access-token-value',
      token_type: 'Bearer',
      refresh_token: 'refresh-token-value',
      id_token: holder.idToken,
    }),
    userinfo,
  });
  cleanups.push(as.close);
  const client = createClient({
    issuer: as.issuer,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    // The stub AS serves its JWKS over http on loopback.
    jwksOptions: { allowInsecure: true },
    ...clientConfig,
  });
  return { as, client, signer, holder };
}

describe('createClient config guards', () => {
  it('rejects a non-object config', () => {
    assert.throws(() => createClient(null), { code: ErrorCode.INVALID_ARGUMENT });
  });

  it('rejects a missing issuer', () => {
    assert.throws(
      () => createClient({ clientId: 'a', redirectUri: REDIRECT_URI }),
      err => {
        assert.ok(err instanceof OidcError);
        assert.equal(err.code, ErrorCode.INVALID_ARGUMENT);
        assert.equal(err.status, 400);
        return true;
      },
    );
  });

  it('rejects a non-array scope', () => {
    assert.throws(
      () => createClient({ issuer: 'https://x', clientId: 'a', redirectUri: REDIRECT_URI, scope: 'openid' }),
      { code: ErrorCode.INVALID_ARGUMENT },
    );
  });
});

describe('createClient.authorize', () => {
  it('builds an authorization URL carrying openid scope, state and nonce', async () => {
    const { client } = await rig();
    const { url, session } = await client.authorize();
    const p = new URL(url).searchParams;
    assert.ok(p.get('scope').split(' ').includes('openid'));
    assert.ok(p.get('state'));
    assert.ok(p.get('nonce'));
    assert.ok(p.get('code_challenge'));
    assert.equal(typeof session, 'string');
  });

  it('threads OIDC auth params (prompt, login_hint, max_age) onto the URL', async () => {
    const { client } = await rig();
    const { url } = await client.authorize({ prompt: 'login', loginHint: 'a@b.com', maxAge: 3600 });
    const p = new URL(url).searchParams;
    assert.equal(p.get('prompt'), 'login');
    assert.equal(p.get('login_hint'), 'a@b.com');
    assert.equal(p.get('max_age'), '3600');
  });
});

describe('createClient.handleCallback', () => {
  it('verifies the id_token and returns claims + userinfo', async () => {
    const { as, client, signer, holder } = await rig({
      userinfo: () => ({ sub: 'user-123', email: 'user@example.com', name: 'Test User' }),
    });

    const { url, session } = await client.authorize();
    const params = new URL(url).searchParams;

    // Mint the id_token bound to this flow's nonce before the exchange.
    holder.idToken = await signer.mint(
      { iss: as.issuer, sub: 'user-123', aud: CLIENT_ID, nonce: params.get('nonce') },
      { expiresIn: '5m' },
    );

    const result = await client.handleCallback({ code: 'auth-code', state: params.get('state') }, { session });

    assert.equal(result.claims.sub, 'user-123');
    assert.equal(result.claims.aud, CLIENT_ID);
    assert.equal(result.userinfo.email, 'user@example.com');
    // The UserInfo response itself, not id_token claims merged with it.
    assert.deepEqual(result.userinfo, { sub: 'user-123', email: 'user@example.com', name: 'Test User' });
    assert.equal(result.user.raw.aud, CLIENT_ID);
    assert.equal(typeof result.idToken, 'string');
    assert.equal(result.tokens.access_token, 'access-token-value');
  });

  it('rejects a callback whose id_token nonce does not match', async () => {
    const { as, client, signer, holder } = await rig();
    const { url, session } = await client.authorize();
    const params = new URL(url).searchParams;
    holder.idToken = await signer.mint(
      { iss: as.issuer, sub: 'user-123', aud: CLIENT_ID, nonce: 'wrong-nonce' },
      { expiresIn: '5m' },
    );
    await assert.rejects(client.handleCallback({ code: 'auth-code', state: params.get('state') }, { session }));
  });
});

describe('createClient.handleCallback — max_age / acr_values', () => {
  async function flow(clientConfig, claims, callbackOptions = {}) {
    const { as, client, signer, holder } = await rig({ userinfo: () => ({ sub: 'user-1' }), clientConfig });
    const { url, session } = await client.authorize();
    const params = new URL(url).searchParams;
    holder.idToken = await signer.mint(
      {
        iss: as.issuer,
        sub: 'user-1',
        aud: CLIENT_ID,
        nonce: params.get('nonce'),
        ...claims,
      },
      { expiresIn: '5m' },
    );
    return {
      params,
      run: () => client.handleCallback({ code: 'c', state: params.get('state') }, { session, ...callbackOptions }),
    };
  }
  const now = () => Math.floor(Date.now() / 1000);
  const notMet = { code: ErrorCode.AUTHENTICATION_REQUIREMENTS_NOT_MET };

  it('sends the configured max_age and rejects a stale auth_time', async () => {
    const { params, run } = await flow({ maxAge: 60 }, { auth_time: now() - 3600 });
    assert.equal(params.get('max_age'), '60');
    await assert.rejects(run(), notMet);
  });

  it('rejects a missing auth_time when max_age was requested', async () => {
    const { run } = await flow({}, {}, { maxAge: 60 });
    await assert.rejects(run(), notMet);
  });

  it('accepts a fresh auth_time', async () => {
    const { run } = await flow({ maxAge: 60 }, { auth_time: now() - 5 });
    assert.equal((await run()).claims.sub, 'user-1');
  });

  it('rejects an acr outside the requested acr_values', async () => {
    const { run } = await flow({ acrValues: 'urn:mfa urn:phr' }, { acr: 'urn:pwd' });
    await assert.rejects(run(), notMet);
    const ok = await flow({ acrValues: 'urn:mfa urn:phr' }, { acr: 'urn:phr' });
    assert.equal((await ok.run()).claims.acr, 'urn:phr');
  });
});

describe('createClient with a store', () => {
  function memoryStore() {
    const map = new Map();
    return { set: (k, v) => map.set(k, v), get: k => map.get(k), delete: k => map.delete(k) };
  }

  async function storeFlow(sessionBinding) {
    const { as, client, signer, holder } = await rig({
      userinfo: () => ({ sub: 'user-1' }),
      clientConfig: { store: memoryStore() },
    });
    const { url } = await client.authorize({ sessionBinding });
    const params = new URL(url).searchParams;
    holder.idToken = await signer.mint(
      { iss: as.issuer, sub: 'user-1', aud: CLIENT_ID, nonce: params.get('nonce') },
      { expiresIn: '5m' },
    );
    return {
      url,
      callback: options => client.handleCallback({ code: 'c', state: params.get('state') }, options),
    };
  }

  it('completes a stored flow with the matching sessionBinding and no session', async () => {
    const { url, callback } = await storeFlow('browser-1');
    assert.ok(!url.includes('browser-1'));
    assert.equal((await callback({ sessionBinding: 'browser-1' })).claims.sub, 'user-1');
  });

  it('rejects a stored flow with a missing or wrong sessionBinding', async () => {
    for (const options of [{}, { sessionBinding: 'browser-2' }]) {
      const { callback } = await storeFlow('browser-1');
      await assert.rejects(callback(options), { code: 'SESSION_MISMATCH' });
    }
  });
});
