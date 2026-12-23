import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { ErrorCode, createProvider } from '../src/index.js';
import { makeSigner } from '@exortek/shared/test-helpers/oidc-stub';

const ISSUER = 'https://auth.example.com';

async function makeProvider(overrides = {}) {
  const signer = await makeSigner();
  const provider = createProvider({
    issuer: ISSUER,
    signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
    jwks: [signer.publicJwk],
    endpoints: { authorization: '/authorize', token: '/token' },
    grantTypes: ['authorization_code', 'refresh_token'],
    authMethods: ['client_secret_basic'],
    claims: { supported: ['sub', 'email', 'email_verified', 'name'] },
    userinfo: { resolve: () => null },
    ...overrides,
  });
  return { provider, signer };
}

describe('createProvider config guards', () => {
  it('rejects a non-object config', () => {
    assert.throws(() => createProvider(null), { code: ErrorCode.INVALID_ARGUMENT });
  });

  it('rejects missing signing', () => {
    assert.throws(() => createProvider({ issuer: ISSUER, endpoints: { authorization: '/a', token: '/t' } }), {
      code: ErrorCode.INVALID_ARGUMENT,
    });
  });

  it('rejects endpoints without authorization/token', async () => {
    const signer = await makeSigner();
    assert.throws(
      () => createProvider({ issuer: ISSUER, signing: { key: signer.privateJwk, alg: signer.alg }, endpoints: {} }),
      { code: ErrorCode.INVALID_ARGUMENT },
    );
  });
});

describe('discoveryHandler', () => {
  it('serves an OIDC discovery document with resolved absolute endpoints', async () => {
    const { provider } = await makeProvider();
    const res = provider.discoveryHandler()();
    assert.equal(res.status, 200);
    assert.match(res.headers['cache-control'], /max-age/);
    const doc = JSON.parse(res.body);
    assert.equal(doc.issuer, ISSUER);
    assert.equal(doc.authorization_endpoint, `${ISSUER}/authorize`);
    assert.equal(doc.token_endpoint, `${ISSUER}/token`);
    assert.equal(doc.userinfo_endpoint, `${ISSUER}/userinfo`);
    assert.equal(doc.jwks_uri, `${ISSUER}/.well-known/jwks.json`);
    assert.deepEqual(doc.response_types_supported, ['code']);
    assert.deepEqual(doc.subject_types_supported, ['public']);
    assert.deepEqual(doc.code_challenge_methods_supported, ['S256']);
    assert.ok(doc.id_token_signing_alg_values_supported.includes('ES256'));
    assert.ok(doc.claims_supported.includes('email'));
  });

  it('omits end_session/check_session until they are configured', async () => {
    const { provider } = await makeProvider();
    const doc = JSON.parse(provider.discoveryHandler()().body);
    assert.equal('end_session_endpoint' in doc, false);
    assert.equal('check_session_iframe' in doc, false);
  });
});

describe('jwksHandler', () => {
  it('publishes the configured public JWK set', async () => {
    const { provider, signer } = await makeProvider();
    const res = provider.jwksHandler()();
    assert.equal(res.status, 200);
    const body = JSON.parse(res.body);
    assert.equal(body.keys.length, 1);
    assert.equal(body.keys[0].kid, signer.kid);
    assert.equal(body.keys[0].kty, 'EC');
  });
});

describe('idTokenSigner', () => {
  it('signs a verifiable id_token', async () => {
    const { provider } = await makeProvider();
    const idToken = await provider.idTokenSigner.sign({
      subject: 'user-1',
      clientId: 'client-1',
      issuer: ISSUER,
      nonce: 'n-1',
    });
    assert.equal(typeof idToken, 'string');
    assert.equal(idToken.split('.').length, 3);
  });
});

describe('userinfoHandler', () => {
  const resolve = async token => {
    if (token !== 'good-token') {
      return null;
    }
    return {
      sub: 'user-1',
      scope: 'openid email profile',
      claims: { email: 'u@example.com', email_verified: true, name: 'U', phone_number: '+100' },
    };
  };

  it('returns sub + scope-releasable claims, filtered by the userinfo policy', async () => {
    const { provider } = await makeProvider({
      userinfo: { resolve },
      claims: { supported: ['sub', 'email', 'name'], userinfo: ['email', 'email_verified', 'name'] },
    });
    const res = await provider.userinfoHandler()({ headers: { authorization: 'Bearer good-token' } });
    assert.equal(res.status, 200);
    assert.equal(res.headers['cache-control'], 'no-store');
    const body = JSON.parse(res.body);
    assert.equal(body.sub, 'user-1');
    assert.equal(body.email, 'u@example.com');
    assert.equal(body.email_verified, true);
    assert.equal(body.name, 'U');
    // phone_number is not released — `phone` scope was not granted.
    assert.equal('phone_number' in body, false);
  });

  it('ignores granted scopes named after Object.prototype members', async () => {
    const { provider } = await makeProvider({
      userinfo: {
        resolve: () => ({
          sub: 'user-1',
          scope: 'openid toString constructor __proto__ hasOwnProperty valueOf profile',
          claims: { name: 'U', email: 'u@example.com' },
        }),
      },
    });
    const res = await provider.userinfoHandler()({ headers: { authorization: 'Bearer good-token' } });
    assert.equal(res.status, 200);
    assert.deepEqual(JSON.parse(res.body), { sub: 'user-1', name: 'U' });
  });

  it('401s with WWW-Authenticate when no token is present', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve } });
    const res = await provider.userinfoHandler()({ headers: {} });
    assert.equal(res.status, 401);
    assert.match(res.headers['www-authenticate'], /Bearer/);
  });

  it('ignores an access_token in the query string', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve } });
    const res = await provider.userinfoHandler()({ headers: {}, query: { access_token: 'good-token' } });
    assert.equal(res.status, 401);
  });

  it('401s invalid_token when the token does not resolve', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve } });
    const res = await provider.userinfoHandler()({ headers: { authorization: 'Bearer nope' } });
    assert.equal(res.status, 401);
    assert.match(res.headers['www-authenticate'], /invalid_token/);
  });

  it('throws INVALID_ARGUMENT if userinfo.resolve is missing', async () => {
    const { provider } = await makeProvider({ userinfo: undefined });
    assert.throws(() => provider.userinfoHandler(), { code: ErrorCode.INVALID_ARGUMENT });
  });
});

describe('discovery document honesty', () => {
  it('advertises only the response modes the authorization server accepts', async () => {
    const { provider } = await makeProvider();
    const doc = JSON.parse(provider.discoveryHandler()().body);
    assert.deepEqual(doc.response_modes_supported, ['query']);
  });

  it('extends the authorization server document when given { server }', async () => {
    const { createServer } = await import('@exortek/oauth2/server');
    const { generateKeyPairSync } = await import('node:crypto');
    const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const server = createServer({
      issuer: ISSUER,
      jwksUri: `${ISSUER}/.well-known/jwks.json`,
      clients: [
        {
          clientId: 'app',
          clientSecret: 's3cret-value-strong',
          tokenEndpointAuthMethod: 'client_secret_post',
          redirectUris: ['https://app.example.com/cb'],
          grantTypes: ['authorization_code'],
          scope: ['openid'],
        },
      ],
      grants: ['authorization_code'],
      tokens: { issue() {}, introspect() {} },
      authenticateUser: () => null,
      oidc: { idToken: { signingKey: kp.privateKey, alg: 'ES256' } },
      security: { requireSignedRequestObject: true },
    });
    const signer = await makeSigner();
    const provider = createProvider({
      issuer: ISSUER,
      server,
      signing: { key: signer.privateJwk, alg: signer.alg, kid: signer.kid },
      jwks: [signer.publicJwk],
      userinfo: { resolve: () => null },
    });
    const doc = provider.metadata();
    const base = server.metadataDocument();
    assert.equal(doc.authorization_endpoint, base.authorization_endpoint);
    assert.equal(doc.token_endpoint, base.token_endpoint);
    assert.deepEqual(doc.grant_types_supported, ['authorization_code']);
    assert.deepEqual(doc.token_endpoint_auth_methods_supported, ['client_secret_post']);
    assert.deepEqual(doc.response_modes_supported, base.response_modes_supported);
    assert.equal(doc.userinfo_endpoint, `${ISSUER}/userinfo`);
    assert.equal(doc.request_parameter_supported, true);
    assert.equal(doc.require_signed_request_object, true);
  });

  it('refuses a server whose issuer differs from the provider issuer', async () => {
    const signer = await makeSigner();
    assert.throws(
      () =>
        createProvider({
          issuer: ISSUER,
          server: { metadataDocument: () => ({ issuer: 'https://other.example.com' }) },
          signing: { key: signer.privateJwk, alg: signer.alg },
          endpoints: { authorization: '/a', token: '/t' },
          grantTypes: ['authorization_code', 'refresh_token'],
          authMethods: ['client_secret_basic'],
        }),
      { code: ErrorCode.INVALID_ARGUMENT },
    );
  });
});

describe('userinfo POST + CORS', () => {
  const resolve = t => (t === 'good' ? { sub: 'u1', scope: 'openid email', claims: { email: 'u@e.com' } } : null);

  it('answers POST like GET (OIDC Core 5.3.1)', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve } });
    const res = await provider.userinfoHandler()({ method: 'POST', headers: { authorization: 'Bearer good' } });
    assert.equal(res.status, 200);
    assert.equal(JSON.parse(res.body).sub, 'u1');
  });

  it('rejects other methods with 405', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve } });
    const res = await provider.userinfoHandler()({ method: 'DELETE', headers: { authorization: 'Bearer good' } });
    assert.equal(res.status, 405);
    assert.equal(res.headers.allow, 'GET, POST, OPTIONS');
  });

  it('sends no CORS headers unless userinfo.cors lists the origin', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve } });
    const res = await provider.userinfoHandler()({
      headers: { authorization: 'Bearer good', origin: 'https://spa.example.com' },
    });
    assert.equal(res.headers['access-control-allow-origin'], undefined);
  });

  it('echoes an allowed origin and answers the preflight', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve, cors: ['https://spa.example.com'] } });
    const h = provider.userinfoHandler();
    const ok = await h({ headers: { authorization: 'Bearer good', origin: 'https://spa.example.com' } });
    assert.equal(ok.headers['access-control-allow-origin'], 'https://spa.example.com');
    assert.match(ok.headers.vary, /Origin/);
    const bad = await h({ headers: { authorization: 'Bearer good', origin: 'https://evil.example.com' } });
    assert.equal(bad.headers['access-control-allow-origin'], undefined);
    const pre = await h({ method: 'OPTIONS', headers: { origin: 'https://spa.example.com' } });
    assert.equal(pre.status, 204);
    assert.match(pre.headers['access-control-allow-headers'], /authorization/i);
    const preBad = await h({ method: 'OPTIONS', headers: { origin: 'https://evil.example.com' } });
    assert.equal(preBad.headers['access-control-allow-origin'], undefined);
  });

  it('puts the CORS header on 401 too, so the SPA can read the error', async () => {
    const { provider } = await makeProvider({ userinfo: { resolve, cors: ['https://spa.example.com'] } });
    const res = await provider.userinfoHandler()({ headers: { origin: 'https://spa.example.com' } });
    assert.equal(res.status, 401);
    assert.equal(res.headers['access-control-allow-origin'], 'https://spa.example.com');
  });

  it('rejects a non-array cors option', async () => {
    await assert.rejects(makeProvider({ userinfo: { resolve, cors: '*' } }), { code: ErrorCode.INVALID_ARGUMENT });
  });
});

describe('provider over a server', () => {
  async function opServer({ alg = 'ES256', oidc = true, scopes } = {}) {
    const { createServer } = await import('@exortek/oauth2/server');
    const { generateKeyPairSync } = await import('node:crypto');
    const kp =
      alg === 'RS256'
        ? generateKeyPairSync('rsa', { modulusLength: 2048 })
        : generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const server = createServer({
      issuer: ISSUER,
      jwksUri: `${ISSUER}/.well-known/jwks.json`,
      clients: [
        {
          clientId: 'app',
          clientSecret: 's3cret-value-strong',
          tokenEndpointAuthMethod: 'client_secret_post',
          redirectUris: ['https://app.example.com/cb'],
          grantTypes: ['authorization_code'],
          scope: ['openid', 'read'],
        },
      ],
      grants: ['authorization_code'],
      tokens: { issue() {}, introspect() {} },
      authenticateUser: () => null,
      ...(scopes ? { scopes } : {}),
      ...(oidc ? { oidc: { idToken: { signingKey: kp.privateKey, alg } } } : {}),
    });
    return { server, kp };
  }

  it('refuses a server that is not an OpenID Provider', async () => {
    const { server } = await opServer({ oidc: false });
    const signer = await makeSigner();
    assert.throws(
      () =>
        createProvider({
          issuer: ISSUER,
          server,
          signing: { key: signer.privateJwk, alg: signer.alg },
          jwks: [signer.publicJwk],
        }),
      err => err.code === ErrorCode.INVALID_ARGUMENT && /id_token/.test(err.message),
    );
  });

  it('refuses signing with an algorithm the server does not sign id_tokens with', async () => {
    const { server } = await opServer({ alg: 'RS256' });
    const signer = await makeSigner();
    assert.throws(
      () =>
        createProvider({
          issuer: ISSUER,
          server,
          signing: { key: signer.privateJwk, alg: signer.alg },
          jwks: [signer.publicJwk],
        }),
      err => err.code === ErrorCode.INVALID_ARGUMENT && /RS256/.test(err.message),
    );
  });

  it('reuses the server signer when signing is left out, and inherits the server scopes', async () => {
    const { server } = await opServer({ scopes: ['openid', 'read'] });
    const signer = await makeSigner();
    const provider = createProvider({ issuer: ISSUER, server, jwks: [signer.publicJwk] });
    assert.equal(provider.idTokenSigner, server._config.idTokenSigner);
    assert.deepEqual(provider.metadata().id_token_signing_alg_values_supported, ['ES256']);
    assert.deepEqual(provider.metadata().scopes_supported, ['openid', 'read']);
    assert.throws(
      () => createProvider({ issuer: ISSUER, server }),
      err => err.code === ErrorCode.INVALID_ARGUMENT && /jwks/.test(err.message),
    );
  });
});

describe('published JWKS', () => {
  it('refuses private or symmetric keys in jwks', async () => {
    const signer = await makeSigner();
    for (const jwk of [
      signer.privateJwk,
      { ...signer.publicJwk, d: 'AAAA' },
      { kty: 'RSA', n: 'AQAB', e: 'AQAB', p: 'AA' },
      { kty: 'oct', k: 'c2VjcmV0' },
      { kty: 'oct' },
    ]) {
      await assert.rejects(
        () => makeProvider({ jwks: [jwk] }),
        err => err.code === ErrorCode.INVALID_ARGUMENT && /public keys only/.test(err.message),
      );
    }
    for (const jwks of ['nope', [null], { keys: 'x' }]) {
      await assert.rejects(() => makeProvider({ jwks }), { code: ErrorCode.INVALID_ARGUMENT });
    }
  });
});

describe('provider without a server', () => {
  it('requires the grant types and auth methods it advertises', async () => {
    const signer = await makeSigner();
    const base = {
      issuer: ISSUER,
      signing: { key: signer.privateJwk, alg: signer.alg },
      jwks: [signer.publicJwk],
      endpoints: { authorization: '/authorize', token: '/token' },
      grantTypes: ['authorization_code', 'refresh_token'],
      authMethods: ['client_secret_basic'],
    };
    for (const missing of ['grantTypes', 'authMethods']) {
      const config = { ...base, grantTypes: ['authorization_code'], authMethods: ['private_key_jwt'] };
      delete config[missing];
      assert.throws(
        () => createProvider(config),
        err => err.code === ErrorCode.INVALID_ARGUMENT && err.message.includes(missing),
      );
    }
    const doc = createProvider({
      ...base,
      grantTypes: ['authorization_code'],
      authMethods: ['private_key_jwt'],
    }).metadata();
    assert.deepEqual(doc.grant_types_supported, ['authorization_code']);
    assert.deepEqual(doc.token_endpoint_auth_methods_supported, ['private_key_jwt']);
  });
});
