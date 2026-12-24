/**
 * Authorization-server hardening: the scope ceiling, dynamic-registration
 * limits, PAR integrity, mTLS chain checks, refresh / device lifetimes and
 * token-exchange subject checks. Each test reproduces an escalation or
 * bypass that used to succeed.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { buildServer, getAuthorizationCode, dpopClient, get, post, body, ISSUER } from './helpers/server.js';

// SCOPE CEILING

const WIDE_CLIENT = {
  clientId: 'wide',
  clientSecret: 's3cret-value-strong',
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://wide.example.com/cb'],
  grantTypes: ['authorization_code', 'client_credentials', 'urn:ietf:params:oauth:grant-type:device_code'],
  // Registers a scope the server never advertises.
  scope: ['read', 'admin'],
};

test('scope ceiling: authorize refuses a client scope the server does not advertise', async () => {
  const { server } = buildServer({ clients: [WIDE_CLIENT], scopes: ['read', 'write'] });
  const { res, code } = await getAuthorizationCode(server, {
    clientId: 'wide',
    redirectUri: 'https://wide.example.com/cb',
    scope: 'read admin',
  });
  assert.equal(code, null);
  assert.equal(new URL(res.headers.location).searchParams.get('error'), 'invalid_scope');
});

test('scope ceiling: client_credentials refuses, and never defaults to, an unadvertised scope', async () => {
  const { server } = buildServer({ clients: [WIDE_CLIENT], scopes: ['read', 'write'] });
  const creds = { client_id: 'wide', client_secret: 's3cret-value-strong' };

  const asked = await server.token(post({ grant_type: 'client_credentials', scope: 'admin', ...creds }));
  assert.equal(asked.status, 400);
  assert.equal(body(asked).error, 'invalid_scope');

  const implicit = body(await server.token(post({ grant_type: 'client_credentials', ...creds })));
  assert.equal(implicit.scope, 'read');
});

test('scope ceiling: device authorization validates the requested scope', async () => {
  const { server } = buildServer({
    clients: [WIDE_CLIENT],
    scopes: ['read', 'write'],
    grants: ['urn:ietf:params:oauth:grant-type:device_code'],
  });
  const res = await server.deviceAuthorization(
    post({ client_id: 'wide', client_secret: 's3cret-value-strong', scope: 'admin' }),
  );
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_scope');
});

// PAR

const PKCE_PARAMS = {
  redirect_uri: 'https://app.example.com/cb',
  response_type: 'code',
  code_challenge: 'a'.repeat(43),
  code_challenge_method: 'S256',
};

test('PAR: a forged _fromPar parameter does not satisfy a PAR requirement', async () => {
  const { server } = buildServer({ security: { par: { required: true } } });
  const res = await server.authorize(get('/authorize', { client_id: 'app', _fromPar: '1', ...PKCE_PARAMS }));
  const location = new URL(res.headers.location);
  assert.equal(location.searchParams.get('code'), null);
  assert.equal(location.searchParams.get('error'), 'invalid_request');
});

test('PAR: request_uri must be redeemed with the client_id that pushed it', async () => {
  const other = {
    clientId: 'other',
    clientSecret: 'other-secret-value-strong',
    tokenEndpointAuthMethod: 'client_secret_post',
    redirectUris: ['https://app.example.com/cb'],
  };
  const { server } = buildServer({
    clients: [
      {
        clientId: 'app',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
      },
      other,
    ],
  });
  const pushed = body(
    await server.par(post({ client_id: 'app', client_secret: 's3cret-value-strong', ...PKCE_PARAMS })),
  );

  const missing = await server.authorize(get('/authorize', { request_uri: pushed.request_uri }));
  assert.equal(body(missing).error, 'invalid_request');

  const pushedAgain = body(
    await server.par(post({ client_id: 'app', client_secret: 's3cret-value-strong', ...PKCE_PARAMS })),
  );
  const mismatch = await server.authorize(
    get('/authorize', { client_id: 'other', request_uri: pushedAgain.request_uri }),
  );
  assert.equal(body(mismatch).error, 'invalid_request');
});

test('PAR: a pushed request object is verified at push time', async () => {
  const { server } = buildServer();
  const res = await server.par(post({ client_id: 'app', client_secret: 's3cret-value-strong', request: 'not.a.jwt' }));
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_request');
});

// mTLS (tls_client_auth)

const PKI_CLIENT = {
  clientId: 'pki',
  tokenEndpointAuthMethod: 'tls_client_auth',
  tlsClientAuthSubjectDn: 'CN=pki-client,O=Bank',
  redirectUris: ['https://x.example.com/cb'],
  grantTypes: ['client_credentials'],
  scope: ['read'],
};

function mtlsRequest(subject, authorized) {
  return {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'pki' }).toString(),
    clientCertificate: { raw: Buffer.from('der'), subject },
    clientCertificateAuthorized: authorized,
  };
}

test('tls_client_auth: an unverified certificate with a matching DN is refused', async () => {
  const { server } = buildServer({ clients: [PKI_CLIENT], grants: ['client_credentials'] });
  const res = await server.token(mtlsRequest({ CN: 'pki-client', O: 'Bank' }, false));
  assert.equal(res.status, 401);
  assert.equal(body(res).error, 'invalid_client');

  const ok = await server.token(mtlsRequest({ O: 'Bank', CN: 'pki-client' }, true));
  assert.equal(ok.status, 200);
});

test('tls_client_auth: DN values are compared structurally, not as joined strings', async () => {
  const { server } = buildServer({
    clients: [{ ...PKI_CLIENT, tlsClientAuthSubjectDn: 'CN=foo\\,O=Bank' }],
    grants: ['client_credentials'],
  });
  // Joined naively this subject renders as "CN=foo,O=Bank" too.
  const forged = await server.token(mtlsRequest({ CN: 'foo', O: 'Bank' }, true));
  assert.equal(forged.status, 401);

  const real = await server.token(mtlsRequest({ CN: 'foo,O=Bank' }, true));
  assert.equal(real.status, 200);
});

test('express adapter passes socket.authorized through', async () => {
  const { server } = buildServer({ clients: [PKI_CLIENT], grants: ['client_credentials'] });
  const { expressHandler } = await import('../src/server/middleware/express.js');
  const handle = expressHandler(server.token);
  const statuses = [];
  for (const authorized of [false, true]) {
    const socket = {
      authorized,
      getPeerCertificate: () => ({ raw: Buffer.from('der'), subject: { CN: 'pki-client', O: 'Bank' } }),
    };
    const req = {
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: { grant_type: 'client_credentials', client_id: 'pki' },
      query: {},
      socket,
    };
    const res = {
      status(code) {
        statuses.push(code);
        return this;
      },
      setHeader() {},
      send() {},
    };
    await handle(req, res);
  }
  assert.deepEqual(statuses, [401, 200]);
});

test('adapters read the peer certificate lazily and prefer getPeerX509Certificate()', async () => {
  const { createHash } = await import('node:crypto');
  const { encode: b64url } = await import('@exortek/shared/base64url');
  const der = Buffer.from('self-signed-mtls-der');
  const thumb = b64url(createHash('sha256').update(der).digest());
  const { server } = buildServer({
    clients: [
      {
        clientId: 'secret-client',
        clientSecret: 's3cret-value-strong',
        tokenEndpointAuthMethod: 'client_secret_post',
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials'],
        scope: ['read'],
      },
      {
        clientId: 'self-mtls',
        tokenEndpointAuthMethod: 'self_signed_tls_client_auth',
        certificateThumbprint: thumb,
        redirectUris: ['https://app.example.com/cb'],
        grantTypes: ['client_credentials'],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials'],
    scopes: ['read'],
  });
  const { expressHandler } = await import('../src/server/middleware/express.js');
  const handle = expressHandler(server.token);

  let x509Calls = 0;
  let legacyCalls = 0;
  const socket = {
    authorized: true,
    getPeerX509Certificate() {
      x509Calls += 1;
      return { raw: der };
    },
    getPeerCertificate() {
      legacyCalls += 1;
      return { raw: der, subject: { CN: 'self-mtls' } };
    },
  };
  const run = async formBody => {
    let status = 0;
    const req = {
      method: 'POST',
      url: '/token',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: formBody,
      query: {},
      socket,
    };
    const res = {
      status(code) {
        status = code;
        return this;
      },
      setHeader() {},
      send() {},
    };
    await handle(req, res);
    return status;
  };

  // Non-mTLS request must not touch either peer-certificate API on the socket.
  assert.equal(
    await run({
      grant_type: 'client_credentials',
      client_id: 'secret-client',
      client_secret: 's3cret-value-strong',
      scope: 'read',
    }),
    200,
  );
  assert.equal(x509Calls, 0);
  assert.equal(legacyCalls, 0);

  // Self-signed mTLS reads the DER via getPeerX509Certificate() once and skips getPeerCertificate().
  assert.equal(await run({ grant_type: 'client_credentials', client_id: 'self-mtls', scope: 'read' }), 200);
  assert.equal(x509Calls, 1);
  assert.equal(legacyCalls, 0);
});

// REFRESH ROTATION

async function issueRefresh(server) {
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'read write' });
  return body(
    await server.token(
      post({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: 'app',
        client_secret: 's3cret-value-strong',
        code_verifier: pkce.codeVerifier,
      }),
    ),
  );
}

function refresh(server, token, extra = {}) {
  return server.token(
    post({
      grant_type: 'refresh_token',
      refresh_token: token,
      client_id: 'app',
      client_secret: 's3cret-value-strong',
      ...extra,
    }),
  );
}

test('refresh: a rotated token keeps the family expiry', async () => {
  const { server } = buildServer({ security: { refreshTokenTtl: 80 } });
  const first = await issueRefresh(server);
  const rotated = body(await refresh(server, first.refresh_token));
  assert.ok(rotated.refresh_token);

  const record = await server._config.stores.refresh.get(rotated.refresh_token);
  assert.equal(typeof record.expiresAt, 'number');

  await new Promise(r => setTimeout(r, 100));
  assert.equal(body(await refresh(server, rotated.refresh_token)).error, 'invalid_grant');
});

test('refresh: two simultaneous redemptions cannot fork the family', async () => {
  const { server } = buildServer();
  const first = await issueRefresh(server);
  const results = (await Promise.all([refresh(server, first.refresh_token), refresh(server, first.refresh_token)])).map(
    body,
  );
  const winners = results.filter(r => r.refresh_token);
  assert.equal(winners.length, 1);
  assert.equal(results.find(r => !r.refresh_token).error, 'invalid_grant');
  // The race is treated as reuse: the winner's successor is burned too.
  assert.equal(body(await refresh(server, winners[0].refresh_token)).error, 'invalid_grant');
});

test('refresh: the memory store evicts expired tokens in the background', async t => {
  const { createRefreshStore } = await import('../src/server/stores.js');
  t.mock.timers.enable({ apis: ['setInterval', 'Date'] });
  const sweepers = [];
  const store = createRefreshStore({ sweepIntervalMs: 1000, sweepers });
  await store.save({ token: 'r1', familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 5 });
  t.mock.timers.tick(1000);
  sweepers.forEach(s => s.stop());
  assert.equal(await store.get('r1'), null);
  await store.revokeFamily('f1');
  assert.equal(await store.get('r1'), null);
});

test('refresh: a narrowed request does not narrow the successor refresh token', async () => {
  const { server } = buildServer();
  const first = await issueRefresh(server);
  const narrowed = body(await refresh(server, first.refresh_token, { scope: 'read' }));
  assert.equal(narrowed.scope, 'read');
  const next = body(await refresh(server, narrowed.refresh_token, { scope: 'write' }));
  assert.equal(next.scope, 'write');
});

// TOKEN EXCHANGE

const EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

function exchangeServer(extra = {}) {
  const svc = id => ({
    clientId: id,
    clientSecret: `${id}-secret-value-strong`,
    tokenEndpointAuthMethod: 'client_secret_post',
    redirectUris: ['https://x.example.com/cb'],
    grantTypes: ['client_credentials', EXCHANGE],
    scope: ['api'],
  });
  return buildServer({
    clients: [svc('alice'), svc('mallory')],
    grants: ['client_credentials', EXCHANGE],
    scopes: ['api'],
    tokenExchange: { audiences: ['https://downstream.example.com'] },
    resources: ['https://downstream.example.com'],
    ...extra,
  });
}

const creds = id => ({ client_id: id, client_secret: `${id}-secret-value-strong` });

async function ccToken(server, id, headers = {}) {
  return body(await server.token(post({ grant_type: 'client_credentials', scope: 'api', ...creds(id) }, headers)));
}

function exchange(server, id, subjectToken, extra = {}, headers = {}) {
  return server.token(
    post(
      {
        grant_type: EXCHANGE,
        subject_token: subjectToken,
        subject_token_type: ACCESS_TOKEN_TYPE,
        ...creds(id),
        ...extra,
      },
      headers,
    ),
  );
}

test('token exchange: a token issued to another client cannot be exchanged', async () => {
  const { server } = exchangeServer();
  const alice = await ccToken(server, 'alice');
  const res = await exchange(server, 'mallory', alice.access_token);
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_grant');

  assert.equal((await exchange(server, 'alice', alice.access_token)).status, 200);
});

test('token exchange: a DPoP-bound subject token needs the same key', async () => {
  const { server } = exchangeServer();
  const dpop = await dpopClient();
  const htu = `${ISSUER}/token`;
  const bound = await ccToken(server, 'alice', { dpop: await dpop.proof('POST', htu) });
  assert.equal(bound.token_type, 'DPoP');

  const stripped = await exchange(server, 'alice', bound.access_token);
  assert.equal(body(stripped).error, 'invalid_grant');

  const proven = await exchange(server, 'alice', bound.access_token, {}, { dpop: await dpop.proof('POST', htu) });
  assert.equal(proven.status, 200);
});

test('token exchange: the target audience must be allowlisted', async () => {
  const { server } = exchangeServer();
  const alice = await ccToken(server, 'alice');
  const res = await exchange(server, 'alice', alice.access_token, { audience: 'https://evil.example.com' });
  assert.equal(body(res).error, 'invalid_target');
  const ok = await exchange(server, 'alice', alice.access_token, { resource: 'https://downstream.example.com' });
  assert.equal(ok.status, 200);
});

test('token exchange: a prior actor chain nests under the new act', async () => {
  const { server } = exchangeServer();
  const alice = await ccToken(server, 'alice');
  const once = body(await exchange(server, 'alice', alice.access_token));
  const twice = body(await exchange(server, 'alice', once.access_token));
  const claims = JSON.parse(Buffer.from(twice.access_token.split('.')[1], 'base64url').toString());
  assert.deepEqual(claims.act, { sub: 'alice', act: { sub: 'alice' } });
});

// CERTIFICATE BINDING

test('refresh and device grants keep mTLS certificate binding', async () => {
  const der = Buffer.from('device-cert-der');
  const { createHash } = await import('node:crypto');
  const thumb = createHash('sha256').update(der).digest('base64url');
  const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
  const { server } = buildServer({
    clients: [
      {
        clientId: 'mtls',
        tokenEndpointAuthMethod: 'self_signed_tls_client_auth',
        certificateThumbprint: thumb,
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: [DEVICE, 'refresh_token'],
        scope: ['read'],
      },
    ],
    grants: [DEVICE, 'refresh_token'],
  });
  const call = (handler, params) =>
    handler({
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: 'mtls', ...params }).toString(),
      clientCertificate: { raw: der },
    });
  const cnfOf = tok => JSON.parse(Buffer.from(tok.split('.')[1], 'base64url').toString()).cnf;

  const da = body(await call(server.deviceAuthorization, { scope: 'read' }));
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
  const tok = body(await call(server.token, { grant_type: DEVICE, device_code: da.device_code }));
  assert.equal(cnfOf(tok.access_token)['x5t#S256'], thumb);

  const refreshed = body(await call(server.token, { grant_type: 'refresh_token', refresh_token: tok.refresh_token }));
  assert.equal(cnfOf(refreshed.access_token)['x5t#S256'], thumb);
});

// DEVICE CODE LIFETIME

function deviceServer(device) {
  const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
  const { server } = buildServer({
    clients: [
      {
        clientId: 'tv',
        tokenEndpointAuthMethod: 'none',
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: [DEVICE],
      },
    ],
    grants: [DEVICE],
    device,
  });
  const poll = deviceCode => server.token(post({ grant_type: DEVICE, device_code: deviceCode, client_id: 'tv' }));
  return { server, poll };
}

test('device: polling never extends the device code past its lifetime', async () => {
  // Wide margins: on a loaded CI runner a 40 ms wait inside an 80 ms
  // lifetime sometimes ran past the expiry.
  const { server, poll } = deviceServer({ ttl: 600, interval: 0 });
  const da = body(await server.deviceAuthorization(post({ client_id: 'tv' })));
  assert.equal(body(await poll(da.device_code)).error, 'authorization_pending');
  await new Promise(r => setTimeout(r, 100));
  assert.equal(body(await poll(da.device_code)).error, 'authorization_pending');
  await new Promise(r => setTimeout(r, 600));
  assert.equal(body(await poll(da.device_code)).error, 'expired_token');
  assert.equal(await server.device.getByUserCode(da.user_code, { key: 'test' }), undefined);
});

test('device: two concurrent polls of an approved code redeem it once', async () => {
  const { server, poll } = deviceServer({ interval: 0 });
  const da = body(await server.deviceAuthorization(post({ client_id: 'tv' })));
  await server.device.approve(da.user_code, { subject: 'user-1' }, { key: 'test' });
  const results = (await Promise.all([poll(da.device_code), poll(da.device_code)])).map(body);
  assert.equal(results.filter(r => r.access_token).length, 1);
  assert.equal(results.find(r => !r.access_token).error, 'invalid_grant');
});

// CLIENT JWKS

test('client jwks_uri: the resolver is cached across token requests', async () => {
  const { assertionClient } = await import('./helpers/server.js');
  const pk = await assertionClient('pk');
  const { server } = buildServer({
    clients: [
      {
        clientId: 'pk',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://keys.example.com/jwks.json',
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: ['client_credentials'],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials'],
  });
  const realFetch = globalThis.fetch;
  let fetches = 0;
  globalThis.fetch = async () => {
    fetches += 1;
    return new Response(JSON.stringify({ keys: [pk.jwk] }), { headers: { 'content-type': 'application/json' } });
  };
  try {
    for (const jti of ['a1', 'a2', 'a3']) {
      const res = await server.token(
        post({
          grant_type: 'client_credentials',
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: await pk.assertion(jti),
        }),
      );
      assert.equal(res.status, 200);
    }
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(fetches, 1);
});

test('client jwks_uri: private hosts are refused when registration is enabled', async () => {
  const { isPublicHost } = await import('../src/server/security/client-keys.js');
  for (const host of [
    'localhost',
    '127.0.0.1',
    '10.1.2.3',
    '172.20.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '[::1]',
    '[fd00::1]',
    '[::ffff:127.0.0.1]',
  ]) {
    assert.equal(isPublicHost(host), false, host);
  }
  for (const host of ['keys.example.com', '8.8.8.8', '[2606:4700::1111]']) {
    assert.equal(isPublicHost(host), true, host);
  }

  const { createClientRegistry } = await import('../src/server/index.js');
  const { server } = buildServer({
    clients: createClientRegistry([
      {
        clientId: 'ssrf',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://169.254.169.254/latest/meta-data',
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: ['client_credentials'],
      },
    ]),
    grants: ['client_credentials'],
    registration: { initialAccessToken: 'iat-value-strong-enough' },
  });
  const { assertionClient } = await import('./helpers/server.js');
  const attacker = await assertionClient('ssrf');
  const res = await server.token(
    post({
      grant_type: 'client_credentials',
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: await attacker.assertion('x1'),
    }),
  );
  assert.equal(res.status, 401);
  assert.equal(body(res).error, 'invalid_client');
});

// MULTI-NODE REPLAY + NONCES

test('stores.replay shares client-assertion replay checks across servers', async () => {
  const { createMemoryIncrStore } = await import('@exortek/shared/incr-store');
  const { assertionClient } = await import('./helpers/server.js');
  const pk = await assertionClient('pk');
  const replay = createMemoryIncrStore();
  const node = () =>
    buildServer({
      clients: [
        {
          clientId: 'pk',
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwks: { keys: [pk.jwk] },
          redirectUris: ['https://x.example.com/cb'],
          grantTypes: ['client_credentials'],
          scope: ['read'],
        },
      ],
      grants: ['client_credentials'],
      stores: { replay },
    }).server;
  const assertion = await pk.assertion('only-once');
  const req = () =>
    post({
      grant_type: 'client_credentials',
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion,
    });
  assert.equal((await node().token(req())).status, 200);
  const replayed = await node().token(req());
  assert.equal(replayed.status, 401);
  assert.match(body(replayed).error_description, /replay/);
});

test('DPoP nonces issued by one node are accepted by another with the same secret', async () => {
  const nonceSecret = 'n'.repeat(32);
  const a = buildServer({ security: { dpop: { nonce: true, nonceSecret } } }).server;
  const b = buildServer({ security: { dpop: { nonce: true, nonceSecret } } }).server;
  const nonce = a._config.dpopNonces.issue();
  assert.equal(b._config.dpopNonces.isValid(nonce), true);
  assert.equal(buildServer({ security: { dpop: { nonce: true } } }).server._config.dpopNonces.isValid(nonce), false);
  // Flip a MAC byte. Overwriting the last characters with a fixed value is a
  // no-op whenever the nonce already ends in it (about 1 window in 1024).
  const tampered = Buffer.from(nonce, 'base64url');
  tampered[tampered.length - 1] ^= 0x01;
  assert.equal(b._config.dpopNonces.isValid(tampered.toString('base64url')), false);
  assert.throws(() => buildServer({ security: { dpop: { nonce: true, nonceSecret: 'short' } } }), /32 bytes/);
});

// AUTHORIZATION CODE REUSE + INTROSPECTION

test('a replayed authorization code revokes the refresh family it produced', async () => {
  const { server } = buildServer();
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, { scope: 'read' });
  const redeem = () =>
    server.token(
      post({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: 'app',
        client_secret: 's3cret-value-strong',
        code_verifier: pkce.codeVerifier,
      }),
    );
  const first = body(await redeem());
  assert.ok(first.refresh_token);
  assert.equal(body(await redeem()).error, 'invalid_grant');
  assert.equal(body(await refresh(server, first.refresh_token)).error, 'invalid_grant');
});

test('introspection refuses a public client unless allowed', async () => {
  const pub = { clientId: 'spa', tokenEndpointAuthMethod: 'none', redirectUris: ['https://spa.example.com/cb'] };
  const refused = buildServer({ clients: [pub] }).server;
  const res = await refused.introspect(post({ token: 'x', client_id: 'spa' }));
  assert.equal(res.status, 401);
  const allowed = buildServer({ clients: [pub], introspection: { allowPublicClients: true } }).server;
  assert.equal((await allowed.introspect(post({ token: 'x', client_id: 'spa' }))).status, 200);
});

// ERROR BOUNDARIES

test('a malformed percent-escape in a Basic header is invalid_client, not a 500', async () => {
  const { server } = buildServer();
  const basic = Buffer.from('app:%zz').toString('base64');
  const res = await server.token(post({ grant_type: 'client_credentials' }, { authorization: `Basic ${basic}` }));
  assert.equal(res.status, 401);
  assert.equal(body(res).error, 'invalid_client');
});

test('an unreachable client jwks_uri is invalid_client, not a 500', async () => {
  const { assertionClient } = await import('./helpers/server.js');
  const pk = await assertionClient('pk');
  const { server } = buildServer({
    clients: [
      {
        clientId: 'pk',
        tokenEndpointAuthMethod: 'private_key_jwt',
        jwksUri: 'https://keys.example.com/jwks.json',
        redirectUris: ['https://x.example.com/cb'],
        grantTypes: ['client_credentials'],
        scope: ['read'],
      },
    ],
    grants: ['client_credentials'],
  });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    throw new TypeError('fetch failed');
  };
  try {
    const res = await server.token(
      post({
        grant_type: 'client_credentials',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: await pk.assertion('b1'),
      }),
    );
    assert.equal(res.status, 401);
    assert.equal(body(res).error, 'invalid_client');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('a client key resolver that throws is invalid_request for a request object', async () => {
  const { verifyRequestObject } = await import('../src/server/security/jar-jarm.js');
  const { sign: jwtSign } = await import('@exortek/jwt');
  const { generateKeyPairSync } = await import('node:crypto');
  const kp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwt = await jwtSign(
    { client_id: 'c1', iss: 'c1', aud: ISSUER, exp: Math.floor(Date.now() / 1000) + 60 },
    kp.privateKey,
    { alg: 'ES256', header: { typ: 'oauth-authz-req+jwt' } },
  );
  const config = {
    issuer: ISSUER,
    registry: { getClient: async () => ({ clientId: 'c1' }) },
    clientKeys: async () => {
      throw new Error('jwks endpoint down');
    },
  };
  await assert.rejects(verifyRequestObject(jwt, 'c1', config), err => err.code === 'invalid_request');
});

test('jwks_uri host gate: hex-form mapped addresses, trailing dots, NAT64 and 6to4 are refused', async () => {
  const { isPublicHost } = await import('../src/server/security/client-keys.js');
  for (const host of [
    // what WHATWG URL turns [::ffff:127.0.0.1] / [::ffff:169.254.169.254] into
    '[::ffff:7f00:1]',
    '[::ffff:a9fe:a9fe]',
    '[::ffff:a00:1]',
    'localhost.',
    'api.localhost.',
    'db.internal.',
    '127.0.0.1.',
    '[64:ff9b::7f00:1]',
    '[64:ff9b::a9fe:a9fe]',
    '[2002:7f00:1::]',
    '[2002:a9fe:a9fe::1]',
    '[::127.0.0.1]',
    '[::7f00:1]',
    '[0:0:0:0:0:0:0:1]',
    '[fe80::1%25eth0]',
    '[2001:db8::1]',
    '192.0.0.8',
    '198.18.0.1',
  ]) {
    assert.equal(isPublicHost(host), false, host);
  }
  for (const host of [
    '[::ffff:808:808]',
    '[64:ff9b::808:808]',
    '[2002:808:808::1]',
    'keys.example.com.',
    '8.8.8.8',
    '[2606:4700::1111]',
    '[::ffff:8.8.8.8]',
    '[64:ff9b::8.8.4.4]',
    '[2606:4700::1111%eth0]',
  ]) {
    assert.equal(isPublicHost(host), true, host);
  }
  assert.equal(isPublicHost('[::ffff:127.0.0.1]'), false);
  assert.equal(isPublicHost('[64:ff9b::10.0.0.1]'), false);
  assert.equal(isPublicHost('[fe80::1%eth0]'), false);

  for (const adversarial of [`${'%'.repeat(50_000)}\n`, `${'1'.repeat(50_000)}x`]) {
    const start = performance.now();
    assert.equal(isPublicHost(adversarial), false);
    assert.ok(performance.now() - start < 50, 'isPublicHost must finish in < 50 ms on adversarial input');
  }
});

test('security.resolveJwksHost: refuses names resolving to private, loopback or mixed addresses; default allows them', async () => {
  const { EventEmitter } = await import('node:events');
  const { Readable } = await import('node:stream');
  const { createClientKeyResolver, _setJwksLookupForTests, _setJwksRequestForTests } =
    await import('../src/server/security/client-keys.js');
  const { ServerError, ProtocolError } = await import('../src/server/errors.js');
  const { assertionClient } = await import('./helpers/server.js');
  const pk = await assertionClient('pk');

  const cases = [
    ['loopback IPv4', 'localtest.me', [{ address: '127.0.0.1', family: 4 }]],
    ['private 10.x', 'ten.example.com', [{ address: '10.0.0.1', family: 4 }]],
    ['loopback IPv6', 'v6loop.example.com', [{ address: '::1', family: 6 }]],
    ['IPv4-mapped loopback', 'mapped.example.com', [{ address: '::ffff:127.0.0.1', family: 6 }]],
    [
      'mixed public + private IPv4',
      'mixed4.example.com',
      [
        { address: '93.184.216.34', family: 4 },
        { address: '10.1.2.3', family: 4 },
      ],
    ],
    [
      'mixed public IPv4 + loopback IPv6',
      'mixed6.example.com',
      [
        { address: '93.184.216.34', family: 4 },
        { address: '::1', family: 6 },
      ],
    ],
  ];

  let requestCount = 0;
  _setJwksRequestForTests((_url, _opts, cb) => {
    requestCount += 1;
    const req = new EventEmitter();
    req.end = () => {
      const res = Readable.from([Buffer.from(JSON.stringify({ keys: [pk.jwk] }))], { objectMode: false });
      res.statusCode = 200;
      res.headers = { 'content-type': 'application/json' };
      cb(res);
    };
    return req;
  });

  try {
    for (const [label, host, records] of cases) {
      const lookupCalls = [];
      _setJwksLookupForTests(async (hostname, opts) => {
        lookupCalls.push({ hostname, opts });
        return records;
      });
      const jwksUri = `https://${host}/jwks.json`;

      // Direct resolver error matches private IP literal refusal (ServerError invalid_client).
      const resolveDirect = createClientKeyResolver({ resolveJwksHost: true });
      const keyFn = await resolveDirect({ clientId: 'pk', jwksUri });
      await assert.rejects(
        () => keyFn({ kid: pk.jwk.kid, alg: 'ES256' }),
        err => err instanceof ServerError && err.code === ProtocolError.INVALID_CLIENT,
        `${label}: resolver must reject with ServerError(INVALID_CLIENT)`,
      );
      assert.equal(requestCount, 0, `${label}: refused resolution must not connect`);
      assert.deepEqual(lookupCalls, [{ hostname: host, opts: { all: true, verbatim: true } }]);

      // Full server with security.resolveJwksHost: true refuses the token request.
      const { server } = buildServer({
        clients: [
          {
            clientId: 'pk',
            tokenEndpointAuthMethod: 'private_key_jwt',
            jwksUri,
            redirectUris: ['https://x.example.com/cb'],
            grantTypes: ['client_credentials'],
            scope: ['read'],
          },
        ],
        grants: ['client_credentials'],
        security: { resolveJwksHost: true },
      });
      const refused = await server.token(
        post({
          grant_type: 'client_credentials',
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: await pk.assertion(`refuse-${host}`),
        }),
      );
      assert.equal(refused.status, 401, label);
      assert.equal(body(refused).error, 'invalid_client', label);
      assert.equal(requestCount, 0, `${label}: server must not connect when refused`);

      // Without resolveJwksHost (default false), today's behaviour holds: public-looking name passes.
      const { server: defaultServer } = buildServer({
        clients: [
          {
            clientId: 'pk',
            tokenEndpointAuthMethod: 'private_key_jwt',
            jwksUri,
            redirectUris: ['https://x.example.com/cb'],
            grantTypes: ['client_credentials'],
            scope: ['read'],
          },
        ],
        grants: ['client_credentials'],
      });
      const realFetch = globalThis.fetch;
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ keys: [pk.jwk] }), { headers: { 'content-type': 'application/json' } });
      try {
        const ok = await defaultServer.token(
          post({
            grant_type: 'client_credentials',
            client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            client_assertion: await pk.assertion(`default-${host}`),
          }),
        );
        assert.equal(ok.status, 200, `${label}: default behaviour must still accept ${host}`);
      } finally {
        globalThis.fetch = realFetch;
      }
    }
  } finally {
    _setJwksLookupForTests(undefined);
    _setJwksRequestForTests(undefined);
  }
});

test('security.resolveJwksHost: public resolution passes and pins connect address with original TLS servername', async () => {
  const { EventEmitter } = await import('node:events');
  const { Readable } = await import('node:stream');
  const { _setJwksLookupForTests, _setJwksRequestForTests } = await import('../src/server/security/client-keys.js');
  const { assertionClient } = await import('./helpers/server.js');
  const pk = await assertionClient('pk');

  let dnsCalls = 0;
  let rebindToPrivate = false;
  _setJwksLookupForTests(async (hostname, opts) => {
    dnsCalls += 1;
    assert.equal(hostname, 'keys.example.com');
    assert.deepEqual(opts, { all: true, verbatim: true });
    if (rebindToPrivate) {
      return [{ address: '127.0.0.1', family: 4 }];
    }
    return [
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    ];
  });

  const captured = [];
  _setJwksRequestForTests((url, opts, cb) => {
    // Flip DNS to a private address before connect runs — pinned lookup must ignore it.
    rebindToPrivate = true;
    captured.push({ url, opts });
    const req = new EventEmitter();
    req.end = () => {
      const res = Readable.from([Buffer.from(JSON.stringify({ keys: [pk.jwk] }))], { objectMode: false });
      res.statusCode = 200;
      res.headers = { 'content-type': 'application/json' };
      cb(res);
    };
    return req;
  });

  try {
    const { server } = buildServer({
      clients: [
        {
          clientId: 'pk',
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwksUri: 'https://keys.example.com/jwks.json',
          redirectUris: ['https://x.example.com/cb'],
          grantTypes: ['client_credentials'],
          scope: ['read'],
        },
      ],
      grants: ['client_credentials'],
      security: { resolveJwksHost: true },
    });

    for (const jti of ['pin-1', 'pin-2']) {
      const res = await server.token(
        post({
          grant_type: 'client_credentials',
          client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
          client_assertion: await pk.assertion(jti),
        }),
      );
      assert.equal(res.status, 200);
    }

    // Resolver caches the fetched JWKS across requests.
    assert.equal(dnsCalls, 1);
    assert.equal(captured.length, 1);
    const { url, opts } = captured[0];
    assert.equal(url.href, 'https://keys.example.com/jwks.json');
    assert.equal(opts.servername, 'keys.example.com');
    assert.equal(opts.agent, false);

    // Custom lookup hands back the pinned checked address for both single and { all: true } calls
    // without triggering a second DNS resolution.
    let single;
    opts.lookup('keys.example.com', {}, (err, address, family) => {
      assert.equal(err, null);
      single = { address, family };
    });
    assert.deepEqual(single, { address: '93.184.216.34', family: 4 });

    let all;
    opts.lookup('keys.example.com', { all: true }, (err, addresses) => {
      assert.equal(err, null);
      all = addresses;
    });
    assert.deepEqual(all, [{ address: '93.184.216.34', family: 4 }]);
    assert.equal(dnsCalls, 1);
  } finally {
    _setJwksLookupForTests(undefined);
    _setJwksRequestForTests(undefined);
  }
});

test('security.resolveJwksHost: combines with allowJwksHost (hostname gate runs before DNS; private IP still refused)', async () => {
  const { _setJwksLookupForTests, _setJwksRequestForTests } = await import('../src/server/security/client-keys.js');
  const { assertionClient } = await import('./helpers/server.js');
  const pk = await assertionClient('pk');

  let dnsCalls = 0;
  let httpCalls = 0;
  _setJwksLookupForTests(async () => {
    dnsCalls += 1;
    return [{ address: '10.0.0.5', family: 4 }];
  });
  _setJwksRequestForTests(() => {
    httpCalls += 1;
    throw new Error('should not connect');
  });

  try {
    // Denied by allowJwksHost → never resolves DNS.
    const { server: deniedHost } = buildServer({
      clients: [
        {
          clientId: 'pk',
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwksUri: 'https://other.example.com/jwks.json',
          redirectUris: ['https://x.example.com/cb'],
          grantTypes: ['client_credentials'],
        },
      ],
      grants: ['client_credentials'],
      security: {
        allowJwksHost: host => host === 'partner.example.com',
        resolveJwksHost: true,
      },
    });
    const res1 = await deniedHost.token(
      post({
        grant_type: 'client_credentials',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: await pk.assertion('combo-1'),
      }),
    );
    assert.equal(res1.status, 401);
    assert.equal(dnsCalls, 0);
    assert.equal(httpCalls, 0);

    // Allowed by allowJwksHost, but DNS resolves to private 10.0.0.5 → refused.
    const { server: privateIp } = buildServer({
      clients: [
        {
          clientId: 'pk',
          tokenEndpointAuthMethod: 'private_key_jwt',
          jwksUri: 'https://partner.example.com/jwks.json',
          redirectUris: ['https://x.example.com/cb'],
          grantTypes: ['client_credentials'],
        },
      ],
      grants: ['client_credentials'],
      security: {
        allowJwksHost: host => host === 'partner.example.com',
        resolveJwksHost: true,
      },
    });
    const res2 = await privateIp.token(
      post({
        grant_type: 'client_credentials',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: await pk.assertion('combo-2'),
      }),
    );
    assert.equal(res2.status, 401);
    assert.equal(dnsCalls, 1);
    assert.equal(httpCalls, 0);
  } finally {
    _setJwksLookupForTests(undefined);
    _setJwksRequestForTests(undefined);
  }
});

test('issuerPath strips trailing slashes and handles long slash runs in linear time', async () => {
  const { issuerPath } = await import('../src/server/middleware/routes.js');
  assert.equal(issuerPath(''), '');
  assert.equal(issuerPath(null), '');
  assert.equal(issuerPath('https://as.example.com'), '');
  assert.equal(issuerPath('https://as.example.com/'), '');
  assert.equal(issuerPath('https://as.example.com/t1/'), '/t1');
  assert.equal(issuerPath('https://as.example.com/t1///'), '/t1');

  const slashes = '/'.repeat(50_000);
  const start = performance.now();
  assert.equal(issuerPath(`https://as.example.com${slashes}a`), `${slashes}a`);
  assert.ok(performance.now() - start < 50, 'issuerPath must finish in < 50 ms on adversarial input');
});

// SINGLE-USE ARTIFACTS

const APP = {
  clientId: 'app',
  clientSecret: 's3cret-value-strong',
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://app.example.com/cb'],
};
const MALLORY = {
  clientId: 'mallory',
  clientSecret: 'mallory-secret-value-strong',
  tokenEndpointAuthMethod: 'client_secret_post',
  redirectUris: ['https://mallory.example.com/cb'],
};

test('authorization code: another client presenting it does not burn it', async () => {
  const { server } = buildServer({ clients: [APP, MALLORY] });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server);
  const attempt = await server.token(
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      code_verifier: pkce.codeVerifier,
      client_id: 'mallory',
      client_secret: 'mallory-secret-value-strong',
    }),
  );
  assert.equal(attempt.status, 400);
  const real = await server.token(
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      code_verifier: pkce.codeVerifier,
      client_id: 'app',
      client_secret: 's3cret-value-strong',
    }),
  );
  assert.equal(real.status, 200);
});

test('authorization code: a wrong code_verifier from the right client still burns it', async () => {
  const { server } = buildServer({ clients: [APP] });
  const { code, pkce, redirectUri } = await getAuthorizationCode(server);
  const creds = { client_id: 'app', client_secret: 's3cret-value-strong' };
  const bad = await server.token(
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      code_verifier: 'x'.repeat(43),
      ...creds,
    }),
  );
  assert.equal(bad.status, 400);
  const retry = await server.token(
    post({
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      code_verifier: pkce.codeVerifier,
      ...creds,
    }),
  );
  assert.equal(retry.status, 400);
});

test('PAR: a mismatched client_id does not consume the request_uri', async () => {
  const { server } = buildServer({ clients: [APP, MALLORY] });
  const pushed = body(
    await server.par(post({ client_id: 'app', client_secret: 's3cret-value-strong', ...PKCE_PARAMS })),
  );
  const burn = await server.authorize(get('/authorize', { client_id: 'mallory', request_uri: pushed.request_uri }));
  assert.equal(body(burn).error, 'invalid_request');
  const real = await server.authorize(get('/authorize', { client_id: 'app', request_uri: pushed.request_uri }));
  assert.ok(new URL(real.headers.location).searchParams.get('code'));
});

// CLIENT ENUMERATION

test('authorize: an unknown client and a wrong redirect_uri are indistinguishable and carry no Basic challenge', async () => {
  const { server } = buildServer();
  const pkce = { code_challenge: 'a'.repeat(43), code_challenge_method: 'S256', response_type: 'code' };
  const unknown = await server.authorize(
    get('/authorize', { client_id: 'nope', redirect_uri: 'https://app.example.com/cb', ...pkce }),
  );
  const badUri = await server.authorize(
    get('/authorize', { client_id: 'app', redirect_uri: 'https://evil.example.com/cb', ...pkce }),
  );
  assert.equal(unknown.status, 400);
  assert.equal(unknown.headers['www-authenticate'], undefined);
  assert.equal(unknown.status, badUri.status);
  assert.deepEqual(body(unknown), body(badUri));
});

test('token / introspect / revoke: an unknown client and a wrong secret are indistinguishable', async () => {
  const known = [
    { clientId: 'post-app', clientSecret: 's3cret-value-strong', tokenEndpointAuthMethod: 'client_secret_post' },
    { clientId: 'basic-app', clientSecret: 's3cret-value-strong', tokenEndpointAuthMethod: 'client_secret_basic' },
  ].map(c => ({
    ...c,
    redirectUris: ['https://app.example.com/cb'],
    grantTypes: ['client_credentials'],
    scope: ['read'],
  }));
  const { server } = buildServer({ clients: known });
  const basic = (id, secret) => ({ authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}` });
  const params = { token: 'x', grant_type: 'client_credentials' };
  const wrong = 'wrong-secret-value';

  for (const endpoint of ['token', 'introspect', 'revoke']) {
    for (const [via, knownId] of [
      ['post', 'post-app'],
      ['basic', 'basic-app'],
    ]) {
      const call = id =>
        server[endpoint](
          via === 'post' ? post({ ...params, client_id: id, client_secret: wrong }) : post(params, basic(id, wrong)),
        );
      const unknown = await call('nope');
      const bad = await call(knownId);
      const label = `${endpoint}/${via}`;
      assert.equal(bad.status, 401, label);
      assert.equal(unknown.status, bad.status, `${label} status`);
      assert.deepEqual(unknown.headers, bad.headers, `${label} headers`);
      assert.deepEqual(body(unknown), body(bad), `${label} body`);
      assert.equal(body(unknown).error, 'invalid_client');
      assert.equal(body(unknown).error_description, 'invalid client credentials');
    }
  }
});

test('a custom client registry goes through the defineClient checks', async () => {
  const { resolveRegistry } = await import('../src/server/clients.js');
  const registry = resolveRegistry({
    getClient: async id => {
      if (id === 'bad-uri') {
        return { clientId: id, redirectUris: ['http://evil.example/cb#x'] };
      }
      if (id === 'no-secret') {
        return { clientId: id, redirectUris: ['https://a.example/cb'], tokenEndpointAuthMethod: 'client_secret_basic' };
      }
      if (id === 'liar') {
        return {
          clientId: id,
          redirectUris: ['https://a.example/cb'],
          tokenEndpointAuthMethod: 'none',
          isPublic: false,
        };
      }
      return undefined;
    },
  });
  await assert.rejects(registry.getClient('bad-uri'), err => err.code === 'invalid_client');
  await assert.rejects(registry.getClient('no-secret'), err => err.code === 'invalid_client');
  assert.equal(await registry.getClient('missing'), undefined);
  assert.equal((await registry.getClient('liar')).isPublic, true, 'isPublic is derived, not trusted');
});

test('in-memory stores refuse a new key at maxKeys instead of growing or evicting', async () => {
  const { createAuthCodeStore, createDeviceStore } = await import('../src/server/stores.js');
  const codes = createAuthCodeStore({ maxKeys: 2 });
  codes.save('a', { clientId: 'c' }, 60_000);
  codes.save('b', { clientId: 'c' }, 60_000);
  assert.throws(
    () => codes.save('c', { clientId: 'c' }),
    err => err.code === 'STORE_FULL',
  );
  assert.ok(codes.consume('a'), 'existing grants survive the flood');
  codes.save('c', { clientId: 'c' }, 60_000); // room again

  const devices = createDeviceStore({ maxKeys: 1 });
  const rec = n => ({ deviceCode: `d${n}`, userCode: `u${n}`, clientId: 'c', scope: [], status: 'pending' });
  devices.save(rec(1), 60_000);
  assert.throws(
    () => devices.save(rec(2), 60_000),
    err => err.code === 'STORE_FULL',
  );
  assert.equal(devices.getByDeviceCode('d2'), undefined, 'no half-registered grant');
});

test('a full store is answered 503 temporarily_unavailable, not a masked 500', async () => {
  const { errorResponse } = await import('../src/server/response.js');
  const { createAuthCodeStore } = await import('../src/server/stores.js');
  const store = createAuthCodeStore({ maxKeys: 1 });
  store.save('a', {}, 60_000);
  let full;
  try {
    store.save('b', {}, 60_000);
  } catch (err) {
    full = err;
  }
  const res = errorResponse(full);
  assert.equal(res.status, 503);
  assert.match(String(res.body), /temporarily_unavailable/);
});

test('the replay cache refuses a new id at its cap rather than forgetting a live one', async () => {
  const { createReplayCache } = await import('../src/server/security/replay-cache.js');
  const cache = createReplayCache(60_000, 2);
  assert.equal(cache.seen('a'), false);
  assert.equal(cache.seen('b'), false);
  assert.throws(
    () => cache.seen('c'),
    err => err.code === 'STORE_FULL',
  );
  assert.equal(cache.seen('a'), true, 'a is still remembered');
});

test('client assertion jti replay is scoped per client', async () => {
  const { assertionClient } = await import('./helpers/server.js');
  const a = await assertionClient('pk-a');
  const b = await assertionClient('pk-b');
  const mk = (clientId, pk) => ({
    clientId,
    tokenEndpointAuthMethod: 'private_key_jwt',
    jwks: { keys: [pk.jwk] },
    redirectUris: ['https://x.example.com/cb'],
    grantTypes: ['client_credentials'],
    scope: ['read'],
  });
  const { server } = buildServer({ clients: [mk('pk-a', a), mk('pk-b', b)], grants: ['client_credentials'] });
  const call = async pk =>
    server.token(
      post({
        grant_type: 'client_credentials',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: await pk.assertion('shared-jti'),
      }),
    );
  assert.equal((await call(a)).status, 200);
  // Same jti from a different client is not a replay.
  assert.equal((await call(b)).status, 200);
  // Same client, same jti is still a replay.
  assert.equal((await call(a)).status, 401);
});

test('createServer rejects unknown grant names', () => {
  for (const grants of [['client_credential'], ['client_credentials', 'password'], [42], ['']]) {
    assert.throws(
      () => buildServer({ grants }),
      err => err.code === 'INVALID_ARGUMENT' && /grant/i.test(err.message),
      JSON.stringify(grants),
    );
  }
  // Every known grant is still accepted.
  assert.doesNotThrow(() =>
    buildServer({
      grants: [
        'authorization_code',
        'refresh_token',
        'client_credentials',
        'urn:ietf:params:oauth:grant-type:device_code',
        'urn:ietf:params:oauth:grant-type:token-exchange',
      ],
    }),
  );
});
