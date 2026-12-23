import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { ErrorCode, createClient, createProvider } from '../src/index.js';
import { makeSigner, startStubAS } from '@exortek/shared/test-helpers/oidc-stub';

const ISSUER = 'https://auth.example.com';
const CLIENT_ID = 'test-client';
const POST_LOGOUT = 'https://app.example.com/after-logout';

/** @type {Array<() => Promise<unknown>>} */
const cleanups = [];
afterEach(async () => {
  while (cleanups.length) {
    await cleanups.pop()();
  }
});

async function makeProvider() {
  const signer = await makeSigner();
  const provider = createProvider({
    issuer: ISSUER,
    signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
    jwks: [signer.publicJwk],
    endpoints: { authorization: '/authorize', token: '/token' },
    grantTypes: ['authorization_code', 'refresh_token'],
    authMethods: ['client_secret_basic'],
    logout: { postLogoutRedirectUris: [POST_LOGOUT] },
  });
  return { provider, signer };
}

describe('client.endSessionUrl', () => {
  it('discovers end_session_endpoint and builds the logout URL', async () => {
    const signer = await makeSigner();
    const as = await startStubAS({ publicJwks: [signer.publicJwk] });
    cleanups.push(as.close);

    const client = createClient({ issuer: as.issuer, clientId: CLIENT_ID, redirectUri: POST_LOGOUT });
    const hint = await signer.mint({ iss: as.issuer, sub: 'u1', aud: CLIENT_ID });
    const url = await client.endSessionUrl({ idTokenHint: hint, postLogoutRedirectUri: POST_LOGOUT, state: 'xyz' });

    const parsed = new URL(url);
    assert.equal(parsed.origin + parsed.pathname, `${as.base}/end_session`);
    assert.equal(parsed.searchParams.get('id_token_hint'), hint);
    assert.equal(parsed.searchParams.get('post_logout_redirect_uri'), POST_LOGOUT);
    assert.equal(parsed.searchParams.get('state'), 'xyz');
    assert.equal(parsed.searchParams.get('client_id'), CLIENT_ID);
  });

  it('fetches discovery once for login and logout', async () => {
    const signer = await makeSigner();
    const as = await startStubAS({ publicJwks: [signer.publicJwk] });
    cleanups.push(as.close);
    const realFetch = globalThis.fetch;
    let requests = 0;
    globalThis.fetch = (url, init) => {
      requests += String(url).endsWith('/.well-known/openid-configuration') ? 1 : 0;
      return realFetch(url, init);
    };
    cleanups.push(async () => {
      globalThis.fetch = realFetch;
    });

    const client = createClient({ issuer: as.issuer, clientId: CLIENT_ID, redirectUri: POST_LOGOUT });
    await client.authorize();
    await client.endSessionUrl({ idTokenHint: 'hint-token' });
    assert.equal(requests, 1);
  });

  it('refuses a non-https end_session_endpoint', async () => {
    const issuer = 'https://insecure.example.com';
    const fetchImpl = async () =>
      new Response(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          end_session_endpoint: 'http://insecure.example.com/logout',
        }),
      );
    const client = createClient({ issuer, clientId: CLIENT_ID, redirectUri: POST_LOGOUT, fetch: fetchImpl });
    await assert.rejects(client.endSessionUrl({ idTokenHint: 'hint-token' }), { code: ErrorCode.DISCOVERY_FAILED });
  });

  it('reports a failed discovery as an OidcError', async () => {
    const fetchImpl = async () => new Response('nope', { status: 500 });
    const client = createClient({
      issuer: 'https://down.example.com',
      clientId: CLIENT_ID,
      redirectUri: POST_LOGOUT,
      fetch: fetchImpl,
    });
    await assert.rejects(client.endSessionUrl({ idTokenHint: 'hint-token' }), {
      name: 'OidcError',
      code: ErrorCode.DISCOVERY_FAILED,
    });
  });

  it('prefers an explicit endSessionEndpoint over discovery', async () => {
    const client = createClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: POST_LOGOUT,
      endSessionEndpoint: 'https://auth.example.com/logout',
    });
    const url = await client.endSessionUrl({ idTokenHint: 'hint-token' });
    assert.equal(new URL(url).origin + new URL(url).pathname, 'https://auth.example.com/logout');
  });

  it('builds a URL without an idTokenHint, naming the client', async () => {
    const client = createClient({
      issuer: ISSUER,
      clientId: CLIENT_ID,
      redirectUri: POST_LOGOUT,
      endSessionEndpoint: 'https://auth.example.com/logout',
    });
    for (const params of [undefined, {}, { postLogoutRedirectUri: POST_LOGOUT }]) {
      const url = new URL(await client.endSessionUrl(params));
      assert.equal(url.searchParams.has('id_token_hint'), false);
      assert.equal(url.searchParams.get('client_id'), CLIENT_ID);
    }
    await assert.rejects(client.endSessionUrl({ idTokenHint: '' }), { code: ErrorCode.INVALID_ARGUMENT });
    await assert.rejects(client.endSessionUrl(/** @type {any} */ ('x')), { code: ErrorCode.INVALID_ARGUMENT });
  });
});

describe('provider.endSessionHandler', () => {
  it('advertises end_session_endpoint once logout is configured', async () => {
    const { provider } = await makeProvider();
    const doc = JSON.parse(provider.discoveryHandler()().body);
    assert.equal(doc.end_session_endpoint, `${ISSUER}/end_session`);
  });

  it('redirects to a registered post_logout_redirect_uri with state, and clears the session', async () => {
    const signer = await makeSigner();
    const seen = [];
    const provider = createProvider({
      issuer: ISSUER,
      signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
      jwks: [signer.publicJwk],
      endpoints: { authorization: '/authorize', token: '/token' },
      grantTypes: ['authorization_code', 'refresh_token'],
      authMethods: ['client_secret_basic'],
      logout: { postLogoutRedirectUris: [POST_LOGOUT], onLogout: ctx => seen.push(ctx.sub) },
    });
    const hint = await signer.mint({ iss: ISSUER, sub: 'user-9', aud: CLIENT_ID });

    const res = await provider.endSessionHandler()({
      query: { id_token_hint: hint, post_logout_redirect_uri: POST_LOGOUT, state: 's1' },
    });
    assert.equal(res.status, 302);
    const loc = new URL(res.headers.location);
    assert.equal(loc.origin + loc.pathname, POST_LOGOUT);
    assert.equal(loc.searchParams.get('state'), 's1');
    assert.deepEqual(seen, ['user-9']);
  });

  it('rejects an unregistered post_logout_redirect_uri', async () => {
    const { provider } = await makeProvider();
    const res = await provider.endSessionHandler()({
      query: { post_logout_redirect_uri: 'https://evil.example/steal' },
    });
    assert.equal(res.status, 400);
  });

  it('returns a logged_out confirmation when no redirect is requested', async () => {
    const { provider } = await makeProvider();
    const res = await provider.endSessionHandler()({ query: {} });
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.body).logged_out, true);
  });
});

describe('provider.endSessionHandler — id_token_hint verification', () => {
  async function providerWith(logout) {
    const signer = await makeSigner();
    const seen = [];
    const provider = createProvider({
      issuer: ISSUER,
      signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
      jwks: [signer.publicJwk],
      endpoints: { authorization: '/authorize', token: '/token' },
      grantTypes: ['authorization_code', 'refresh_token'],
      authMethods: ['client_secret_basic'],
      logout: { onLogout: ctx => seen.push(ctx), ...logout },
    });
    return { provider, signer, seen };
  }

  it('a hint signed by anyone else does not fire onLogout', async () => {
    const { provider, seen } = await providerWith({});
    const attacker = await makeSigner({ kid: 'test-key-1' });
    const forged = await attacker.mint({ iss: ISSUER, sub: 'victim', aud: CLIENT_ID });
    const res = await provider.endSessionHandler()({ query: { id_token_hint: forged } });
    assert.equal(res.status, 200);
    assert.equal(seen.length, 0);
  });

  it('a request with no hint does not fire onLogout', async () => {
    const { provider, seen } = await providerWith({});
    await provider.endSessionHandler()({ query: {} });
    assert.equal(seen.length, 0);
  });

  it('allowUnauthenticated restores the hook for hint-less requests, flagged as unverified', async () => {
    const { provider, seen } = await providerWith({ allowUnauthenticated: true });
    await provider.endSessionHandler()({ query: {} });
    assert.equal(seen.length, 1);
    assert.equal(seen[0].hintVerified, false);
    assert.equal(seen[0].sub, undefined);
  });

  it('a verified hint reaches onLogout with hintVerified and the request', async () => {
    const { provider, signer, seen } = await providerWith({});
    const hint = await signer.mint({ iss: ISSUER, sub: 'user-1', aud: CLIENT_ID });
    await provider.endSessionHandler()({ query: { id_token_hint: hint } });
    assert.equal(seen[0].hintVerified, true);
    assert.equal(typeof seen[0].req.param, 'function');
  });

  it('a not-yet-valid hint is refused even though maxAge tolerates old expiry', async () => {
    const { provider, signer, seen } = await providerWith({});
    const now = Math.floor(Date.now() / 1000);
    const hint = await signer.mint({
      iss: ISSUER,
      sub: 'user-1',
      aud: CLIENT_ID,
      iat: now,
      nbf: now + 20 * 86400,
      exp: now + 21 * 86400,
    });
    await provider.endSessionHandler()({ query: { id_token_hint: hint } });
    assert.equal(seen.length, 0);
  });

  it('an expired but genuine hint still identifies the user', async () => {
    const { provider, signer, seen } = await providerWith({});
    const now = Math.floor(Date.now() / 1000);
    const hint = await signer.mint({ iss: ISSUER, sub: 'user-1', aud: CLIENT_ID, iat: now - 7200, exp: now - 3600 });
    await provider.endSessionHandler()({ query: { id_token_hint: hint } });
    assert.equal(seen[0].sub, 'user-1');
    assert.equal(seen[0].clientId, CLIENT_ID);
  });

  it('defaults idTokenHintMaxAge to one day: a 2-day-old hint no longer logs anyone out', async () => {
    const { provider, signer, seen } = await providerWith({});
    const now = Math.floor(Date.now() / 1000);
    const old = await signer.mint({
      iss: ISSUER,
      sub: 'user-1',
      aud: CLIENT_ID,
      iat: now - 3 * 86400,
      exp: now - 2 * 86400,
    });
    await provider.endSessionHandler()({ query: { id_token_hint: old } });
    assert.equal(seen.length, 0);
    const recent = await signer.mint({ iss: ISSUER, sub: 'user-1', aud: CLIENT_ID, iat: now - 7200, exp: now - 3600 });
    await provider.endSessionHandler()({ query: { id_token_hint: recent } });
    assert.equal(seen.length, 1);
  });

  it('idTokenHintMaxAge can still be raised explicitly', async () => {
    const { provider, signer, seen } = await providerWith({ idTokenHintMaxAge: '30d' });
    const now = Math.floor(Date.now() / 1000);
    const old = await signer.mint({
      iss: ISSUER,
      sub: 'user-1',
      aud: CLIENT_ID,
      iat: now - 3 * 86400,
      exp: now - 2 * 86400,
    });
    await provider.endSessionHandler()({ query: { id_token_hint: old } });
    assert.equal(seen.length, 1);
  });

  it('client_id must match the hint audience', async () => {
    const { provider, signer } = await providerWith({});
    const hint = await signer.mint({ iss: ISSUER, sub: 'user-1', aud: CLIENT_ID });
    const res = await provider.endSessionHandler()({ query: { id_token_hint: hint, client_id: 'other-client' } });
    assert.equal(res.status, 400);
  });

  it('per-client post_logout_redirect_uris follow the verified audience', async () => {
    const { provider, signer } = await providerWith({
      postLogoutRedirectUris: { [CLIENT_ID]: [POST_LOGOUT], other: ['https://other.example.com/out'] },
    });
    const hint = await signer.mint({ iss: ISSUER, sub: 'user-1', aud: CLIENT_ID });
    const ok = await provider.endSessionHandler()({
      query: { id_token_hint: hint, post_logout_redirect_uri: POST_LOGOUT },
    });
    assert.equal(ok.status, 302);
    const cross = await provider.endSessionHandler()({
      query: { id_token_hint: hint, post_logout_redirect_uri: 'https://other.example.com/out' },
    });
    assert.equal(cross.status, 400);
    const noHint = await provider.endSessionHandler()({ query: { post_logout_redirect_uri: POST_LOGOUT } });
    assert.equal(noHint.status, 400);
  });
});

describe('provider.endSessionHandler — only an id_token is a hint', () => {
  it('an access token, a JARM response or a sub-less JWT signed with the OP key is not a hint', async () => {
    const signer = await makeSigner();
    const seen = [];
    const provider = createProvider({
      issuer: ISSUER,
      signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
      jwks: [signer.publicJwk],
      endpoints: { authorization: '/authorize', token: '/token' },
      grantTypes: ['authorization_code', 'refresh_token'],
      authMethods: ['client_secret_basic'],
      logout: { onLogout: ctx => seen.push(ctx), postLogoutRedirectUris: { [CLIENT_ID]: [POST_LOGOUT] } },
    });
    const handler = provider.endSessionHandler();
    const hints = [
      await signer.mint(
        { iss: ISSUER, sub: 'alice', aud: 'https://api.example.com', client_id: CLIENT_ID },
        { typ: 'at+jwt' },
      ),
      await signer.mint({ iss: ISSUER, sub: 'alice', aud: CLIENT_ID, scope: 'openid' }),
      await signer.mint({ iss: ISSUER, aud: CLIENT_ID, code: 'abc', state: 'xyz' }),
      await signer.mint({ iss: ISSUER, sub: 'alice', aud: CLIENT_ID }, { typ: 'dpop+jwt' }),
    ];
    for (const hint of hints) {
      const res = await handler({ query: { id_token_hint: hint, post_logout_redirect_uri: POST_LOGOUT } });
      assert.equal(res.status, 400, 'no per-client redirect without a genuine hint');
    }
    assert.equal(seen.length, 0);
    const idToken = await signer.mint({ iss: ISSUER, sub: 'alice', aud: CLIENT_ID });
    assert.equal(
      (await handler({ query: { id_token_hint: idToken, post_logout_redirect_uri: POST_LOGOUT } })).status,
      302,
    );
    assert.equal(seen.length, 1);
  });
});

describe('provider.endSessionHandler — the onLogout hook', () => {
  async function setup(onLogout) {
    const signer = await makeSigner();
    const provider = createProvider({
      issuer: ISSUER,
      signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
      jwks: [signer.publicJwk],
      endpoints: { authorization: '/authorize', token: '/token' },
      grantTypes: ['authorization_code', 'refresh_token'],
      authMethods: ['client_secret_basic'],
      logout: { onLogout, postLogoutRedirectUris: [POST_LOGOUT] },
    });
    const hint = await signer.mint({ iss: ISSUER, sub: 'alice', aud: CLIENT_ID, sid: 'session-1' });
    return { handler: provider.endSessionHandler(), hint };
  }

  it('a failing hook answers 500 instead of redirecting to the post-logout page', async () => {
    const { handler, hint } = await setup(() => {
      throw new Error('session store down');
    });
    const res = await handler({ query: { id_token_hint: hint, post_logout_redirect_uri: POST_LOGOUT } });
    assert.equal(res.status, 500);
    assert.equal(JSON.parse(res.body).error, 'server_error');
    assert.doesNotMatch(res.body, /session store down/);
  });

  it('an unregistered post_logout_redirect_uri is refused before the hook runs', async () => {
    const seen = [];
    const { handler, hint } = await setup(ctx => seen.push(ctx));
    const res = await handler({ query: { id_token_hint: hint, post_logout_redirect_uri: 'https://evil.example/' } });
    assert.equal(res.status, 400);
    assert.equal(seen.length, 0);
  });

  it('the hook gets sid and may answer with its own response', async () => {
    const seen = [];
    const page = { status: 200, headers: { 'content-type': 'text/html' }, body: '<p>Sign out?</p>' };
    const { handler, hint } = await setup(ctx => {
      seen.push(ctx);
      return { response: page };
    });
    const res = await handler({ query: { id_token_hint: hint, post_logout_redirect_uri: POST_LOGOUT } });
    assert.equal(seen[0].sid, 'session-1');
    assert.deepEqual(res, page);
  });
});
