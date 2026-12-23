/**
 * Dynamic Client Registration (RFC 7591). Opt-in, initial-access-token gated
 * by default; a registered client is immediately usable for a code flow.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync } from 'node:crypto';

import { createServer, jwtIssuer, createClientRegistry } from '../src/server/index.js';
import { getAuthorizationCode, post, body, ISSUER } from './helpers/server.js';
import { OAuth2Error, ErrorCode } from '../src/index.js';

const IAT = 'initial-access-token-strong-value';

function buildRegistrationServer(registration) {
  const asKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const server = createServer({
    issuer: ISSUER,
    clients: createClientRegistry([]), // empty, dynamic
    tokens: jwtIssuer({ signingKey: asKp.privateKey, verificationKey: asKp.publicKey, alg: 'ES256' }),
    authenticateUser: () => ({ subject: 'user-1', consent: true }),
    scopes: ['read', 'write'],
    registration,
  });
  return { server, asKp };
}

/** JSON POST body (RFC 7591 §3.1 uses application/json). */
function jsonPost(obj, headers = {}) {
  return { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(obj) };
}

test('registration is disabled unless configured', async () => {
  const asKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const server = createServer({
    issuer: ISSUER,
    clients: createClientRegistry([]),
    tokens: jwtIssuer({ signingKey: asKp.privateKey, alg: 'ES256' }),
    authenticateUser: () => ({ subject: 'u', consent: true }),
  });
  assert.equal(server._config.registrationEnabled, false);
  assert.equal(body(server.metadata()).registration_endpoint, undefined);
});

test('registration without an initial access token is refused (secure default)', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  const res = await server.register(jsonPost({ redirect_uris: ['https://c/cb'] }));
  assert.equal(res.status, 401);
  assert.equal(body(res).error, 'invalid_client');
});

test('registration mints a confidential client that can complete a code flow', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  assert.equal(server._config.registrationEnabled, true);
  assert.equal(body(server.metadata()).registration_endpoint, `${ISSUER}/register`);

  const reg = body(
    await server.register(
      jsonPost(
        {
          redirect_uris: ['https://c.example.com/cb'],
          token_endpoint_auth_method: 'client_secret_post',
          grant_types: ['authorization_code'],
          client_name: 'My App',
          scope: 'read',
        },
        { authorization: `Bearer ${IAT}` },
      ),
    ),
  );
  assert.ok(reg.client_id);
  assert.ok(reg.client_secret);
  assert.equal(reg.client_secret_expires_at, 0);
  assert.equal(reg.client_name, 'My App');

  // The freshly-registered client works end to end.
  const { code, pkce, redirectUri } = await getAuthorizationCode(server, {
    clientId: reg.client_id,
    redirectUri: 'https://c.example.com/cb',
    scope: 'read',
  });
  assert.ok(code);
  const tok = body(
    await server.token(
      post({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: reg.client_id,
        client_secret: reg.client_secret,
        code_verifier: pkce.codeVerifier,
      }),
    ),
  );
  assert.ok(tok.access_token);
  assert.equal(tok.scope, 'read');
});

test('a code-grant registration without redirect_uris is invalid_redirect_uri', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  const res = await server.register(
    jsonPost({ grant_types: ['authorization_code'] }, { authorization: `Bearer ${IAT}` }),
  );
  assert.equal(body(res).error, 'invalid_redirect_uri');
});

test('open registration is allowed only when explicitly opened', async () => {
  const { server } = buildRegistrationServer({ open: true });
  const reg = body(await server.register(jsonPost({ redirect_uris: ['https://o/cb'] })));
  assert.ok(reg.client_id);
});

test('a registrant cannot pick client_credentials or an unadvertised scope', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  const auth = { authorization: `Bearer ${IAT}` };

  const grant = await server.register(
    jsonPost({ grant_types: ['client_credentials'], token_endpoint_auth_method: 'client_secret_post' }, auth),
  );
  assert.equal(grant.status, 400);
  assert.equal(body(grant).error, 'invalid_client_metadata');

  const scope = await server.register(
    jsonPost({ redirect_uris: ['https://c.example.com/cb'], scope: 'admin superuser' }, auth),
  );
  assert.equal(scope.status, 400);
  assert.equal(body(scope).error, 'invalid_client_metadata');

  const method = await server.register(
    jsonPost({ redirect_uris: ['https://c.example.com/cb'], token_endpoint_auth_method: 'tls_client_auth' }, auth),
  );
  assert.equal(method.status, 400);
  assert.equal(body(method).error, 'invalid_client_metadata');
});

test('registration.allowedGrants opts a deployment into more grants', async () => {
  const { server } = buildRegistrationServer({
    initialAccessToken: IAT,
    allowedGrants: ['client_credentials'],
  });
  const reg = body(
    await server.register(
      jsonPost(
        {
          redirect_uris: ['https://c.example.com/cb'],
          grant_types: ['client_credentials'],
          token_endpoint_auth_method: 'client_secret_post',
          scope: 'read',
        },
        { authorization: `Bearer ${IAT}` },
      ),
    ),
  );
  assert.ok(reg.client_id);
  const tok = body(
    await server.token(
      post({ grant_type: 'client_credentials', client_id: reg.client_id, client_secret: reg.client_secret }),
    ),
  );
  assert.equal(tok.scope, 'read');
});

test('a registered redirect_uri must be https, loopback http, or a private-use scheme', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  const auth = { authorization: `Bearer ${IAT}` };
  for (const uri of ['javascript:alert(1)', 'http://evil.example/cb', 'https://c.example.com/cb#frag', 'myapp:/cb']) {
    const res = await server.register(jsonPost({ redirect_uris: [uri] }, auth));
    assert.equal(res.status, 400, uri);
    assert.equal(body(res).error, 'invalid_client_metadata', uri);
  }
  for (const uri of ['http://127.0.0.1:8080/cb', 'com.example.app:/oauth/cb']) {
    const res = await server.register(jsonPost({ redirect_uris: [uri] }, auth));
    assert.equal(res.status, 201, uri);
  }
});

test('registration refuses response types other than code', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  const auth = { authorization: `Bearer ${IAT}` };
  for (const response_types of [['token'], ['code', 'id_token']]) {
    const res = await server.register(jsonPost({ redirect_uris: ['https://c/cb'], response_types }, auth));
    assert.equal(res.status, 400);
    assert.equal(body(res).error, 'invalid_client_metadata');
  }
  const ok = await server.register(jsonPost({ redirect_uris: ['https://c/cb'], response_types: ['code'] }, auth));
  assert.equal(ok.status, 201);
});

// A database-backed registry persists asynchronously.

function customRegistryServer(register) {
  const asKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  return createServer({
    issuer: ISSUER,
    clients: { getClient: async () => undefined, register },
    tokens: jwtIssuer({ signingKey: asKp.privateKey, verificationKey: asKp.publicKey, alg: 'ES256' }),
    authenticateUser: () => ({ subject: 'user-1', consent: true }),
    registration: { open: true },
  });
}

const metadata = { redirect_uris: ['https://c.example.com/cb'] };

test('an async custom registry answers with the stored client', async () => {
  const server = customRegistryServer(async cfg => ({ ...cfg, clientId: 'stored-id' }));
  const res = await server.register(jsonPost(metadata));
  assert.equal(res.status, 201);
  assert.equal(body(res).client_id, 'stored-id');
});

test('an async custom registry rejecting with OAuth2Error is invalid_client_metadata', async () => {
  const server = customRegistryServer(async () => {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'duplicate client');
  });
  const res = await server.register(jsonPost(metadata));
  assert.equal(res.status, 400);
  assert.equal(body(res).error, 'invalid_client_metadata');
});

test('a custom registry that returns no client is a server_error', async () => {
  for (const returned of [undefined, {}]) {
    const server = customRegistryServer(async () => returned);
    const res = await server.register(jsonPost(metadata));
    assert.equal(res.status, 500);
    assert.equal(body(res).error, 'server_error');
  }
});

test('the initial access token header follows the shared Bearer grammar', async () => {
  const { server } = buildRegistrationServer({ initialAccessToken: IAT });
  const register = authorization =>
    server.register(jsonPost({ redirect_uris: ['https://c.example.com/cb'] }, { authorization }));
  assert.equal((await register(`Bearer  ${IAT}`)).status, 201);
  assert.equal((await register(`Bearer ${IAT} trailing`)).status, 401);
});

test('a class-based registry with private fields registers and serves the new client', async () => {
  class Registry {
    #rows = new Map();
    async getClient(id) {
      return this.#rows.get(id);
    }
    async register(cfg) {
      const stored = { ...cfg, clientId: `c-${this.#rows.size + 1}` };
      this.#rows.set(stored.clientId, stored);
      return stored;
    }
  }
  const asKp = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const server = createServer({
    issuer: ISSUER,
    clients: new Registry(),
    tokens: jwtIssuer({ signingKey: asKp.privateKey, verificationKey: asKp.publicKey, alg: 'ES256' }),
    authenticateUser: () => ({ subject: 'user-1', consent: true }),
    registration: { open: true },
  });
  const res = await server.register(jsonPost(metadata));
  assert.equal(res.status, 201);
  const { code } = await getAuthorizationCode(server, {
    clientId: body(res).client_id,
    redirectUri: metadata.redirect_uris[0],
  });
  assert.ok(code);
});
