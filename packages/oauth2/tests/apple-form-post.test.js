// Sign in with Apple: `response_mode=form_post` delivers the callback as a
// cross-site POST, the client secret is an ES256 JWT minted from a .p8 key,
// and the user's name arrives once, in a `user` form field.
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify as cryptoVerify } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { after, before, mock, test } from 'node:test';

import express from 'express';
import Fastify from 'fastify';
import { sign as jwtSign } from '@exortek/jwt';

import { createOAuth, defineProvider, ErrorCode } from '../src/index.js';
import { apple } from '../src/providers/apple.js';
import { mountOAuthLogin } from '../src/middleware/express.js';
import { oauthLoginPlugin } from '../src/middleware/fastify.js';

const SECRET = 'x'.repeat(40);
const FORM = 'application/x-www-form-urlencoded';
const APPLE = 'https://appleid.apple.com';

const appKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const P8 = appKey.privateKey.export({ type: 'pkcs8', format: 'pem' });
const idpKey = generateKeyPairSync('rsa', { modulusLength: 2048 });

let idp;
let IDP;
/** token-endpoint request bodies, newest last */
const tokenRequests = [];

before(async () => {
  idp = createServer(async (req, res) => {
    const json = body => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (req.url === '/keys') {
      const jwk = idpKey.publicKey.export({ format: 'jwk' });
      return json({ keys: [{ ...jwk, kid: 'idp-1', alg: 'RS256', use: 'sig' }] });
    }
    let raw = '';
    for await (const chunk of req) {
      raw += chunk;
    }
    const body = Object.fromEntries(new URLSearchParams(raw));
    tokenRequests.push(body);
    if (req.url === '/revoke') {
      return json({});
    }
    // the test passes the flow's nonce as the authorization code
    const idToken = await jwtSign({ nonce: body.code, email: 'a@x.com', email_verified: 'true' }, idpKey.privateKey, {
      alg: 'RS256',
      kid: 'idp-1',
      issuer: APPLE,
      audience: body.client_id,
      subject: 'apple-sub',
      expiresIn: 300,
    });
    return json({ access_token: 'AT', token_type: 'Bearer', id_token: idToken });
  });
  await new Promise(resolve => idp.listen(0, '127.0.0.1', resolve));
  IDP = `http://127.0.0.1:${idp.address().port}`;
});

after(() => idp.close());

/** The real preset, pointed at the local stand-in. */
function localApple(options = { teamId: 'TEAM123456', keyId: 'KEY1234567', privateKey: P8 }) {
  const provider = apple({ clientId: 'com.example.web', ...options });
  provider.def = {
    ...provider.def,
    authorizationEndpoint: `${IDP}/authorize`,
    tokenEndpoint: `${IDP}/token`,
    jwksUri: `${IDP}/keys`,
    revocationEndpoint: `${IDP}/revoke`,
    jwksOptions: { allowInsecure: true },
  };
  return provider;
}

function makeOauth() {
  const mem = new Map();
  const plain = defineProvider({
    id: 'plain',
    kind: 'oauth2',
    authorizationEndpoint: `${IDP}/authorize`,
    tokenEndpoint: `${IDP}/token`,
    mapUser: () => ({ sub: 'plain-sub' }),
  })({ clientId: 'rp', clientSecret: 's' });
  return createOAuth({
    baseUrl: 'https://app.example.com',
    callback: '/auth/{provider}/callback',
    providers: [localApple(), plain],
    store: { set: (k, v) => mem.set(k, v), get: k => mem.get(k), delete: k => mem.delete(k) },
  });
}

async function listenExpress(options, setup) {
  const app = express();
  setup?.(app);
  mountOAuthLogin(app, {
    oauth: makeOauth(),
    onSuccess: ({ res, user }) => res.json({ sub: user.sub, name: user.name ?? null }),
    onError: ({ res, error }) => res.status(400).json({ error: error.code }),
    ...options,
  });
  const server = await new Promise(resolve => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  return { base: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}

async function listenFastify(options, setup) {
  const app = Fastify();
  await setup?.(app);
  await app.register(oauthLoginPlugin, {
    oauth: makeOauth(),
    onSuccess: ({ reply, user }) => reply.send({ sub: user.sub, name: user.name ?? null }),
    onError: ({ reply, error }) => reply.code(400).send({ error: error.code }),
    ...options,
  });
  const base = await app.listen({ port: 0, host: '127.0.0.1' });
  return { base, close: () => app.close() };
}

async function start(base, provider = 'apple') {
  const res = await fetch(`${base}/auth/${provider}`, { redirect: 'manual' });
  const url = new URL(res.headers.get('location'));
  const setCookie = res.headers.get('set-cookie');
  return {
    state: url.searchParams.get('state'),
    nonce: url.searchParams.get('nonce'),
    setCookie,
    cookie: (setCookie ?? '').split(';')[0],
  };
}

function post(base, fields, { cookie, contentType = FORM, provider = 'apple' } = {}) {
  return fetch(`${base}/auth/${provider}/callback`, {
    method: 'POST',
    headers: { 'content-type': contentType, ...(cookie ? { cookie } : {}) },
    body: contentType.startsWith(FORM) ? new URLSearchParams(fields).toString() : JSON.stringify(fields),
  });
}

const USER = JSON.stringify({ name: { firstName: 'Ada', lastName: 'Lovelace' }, email: 'spoof@evil.test' });

for (const [name, listen] of [
  ['express', listenExpress],
  ['fastify', listenFastify],
]) {
  for (const [transport, options] of [
    ['cookie', { cookie: { secret: SECRET } }],
    ['store', {}],
  ]) {
    test(`${name} (${transport}): the Apple POST callback completes, with the name only when Apple sends it`, async () => {
      const { base, close } = await listen(options);
      try {
        const first = await start(base);
        assert.match(first.setCookie, /SameSite=None/);
        assert.match(first.setCookie, /Secure/);
        assert.match(first.setCookie, /HttpOnly/);
        assert.match(first.setCookie, /Max-Age=600/);
        const res = await post(
          base,
          { code: first.nonce, state: first.state, user: USER },
          { cookie: first.cookie, contentType: `${FORM}; charset=utf-8` },
        );
        assert.equal(res.status, 200);
        assert.deepEqual(await res.json(), { sub: 'apple-sub', name: 'Ada Lovelace' });

        const later = await start(base);
        const again = await post(base, { code: later.nonce, state: later.state }, { cookie: later.cookie });
        assert.deepEqual(await again.json(), { sub: 'apple-sub', name: null });
      } finally {
        close();
      }
    });

    test(`${name} (${transport}): a POST callback without the browser's cookie is refused`, async () => {
      const { base, close } = await listen(options);
      try {
        const flow = await start(base);
        const res = await post(base, { code: flow.nonce, state: flow.state });
        assert.equal(res.status, 400);
      } finally {
        close();
      }
    });
  }

  test(`${name}: a POST callback with a forged state is refused`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET } });
    try {
      const flow = await start(base);
      const res = await post(base, { code: flow.nonce, state: 'forged' }, { cookie: flow.cookie });
      assert.equal(res.status, 400);
      assert.equal((await res.json()).error, ErrorCode.STATE_MISMATCH);
    } finally {
      close();
    }
  });

  test(`${name}: only an urlencoded body of bounded size is read`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET } });
    try {
      const flow = await start(base);
      const before = tokenRequests.length;
      const fields = { code: flow.nonce, state: flow.state };
      for (const contentType of ['application/json', 'text/plain', 'multipart/form-data; boundary=x']) {
        const res = await post(base, fields, { cookie: flow.cookie, contentType });
        assert.ok(res.status >= 400 && res.status < 500, `${contentType} got ${res.status}`);
      }
      const big = await post(base, { ...fields, pad: 'a'.repeat(64 * 1024) }, { cookie: flow.cookie });
      assert.ok(big.status === 400 || big.status === 413, `oversized got ${big.status}`);
      assert.equal(tokenRequests.length, before, 'no code exchange was attempted');
    } finally {
      close();
    }
  });

  test(`${name}: a chunked body over the cap is refused`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET } });
    try {
      const status = await new Promise((resolve, reject) => {
        const req = httpRequest(
          `${base}/auth/apple/callback`,
          { method: 'POST', headers: { 'content-type': FORM } },
          res => {
            res.resume();
            resolve(res.statusCode);
          },
        );
        req.on('error', reject);
        for (let i = 0; i < 8; i++) {
          req.write('a'.repeat(8 * 1024));
        }
        req.end();
      });
      assert.ok(status === 400 || status === 413, `got ${status}`);
    } finally {
      close();
    }
  });

  test(`${name}: each provider answers only on its own verb, and others keep a Lax cookie`, async () => {
    const { base, close } = await listen({ cookie: { secret: SECRET } });
    try {
      const plain = await start(base, 'plain');
      assert.match(plain.setCookie, /SameSite=Lax/);
      const posted = await post(base, { code: 'c', state: plain.state }, { cookie: plain.cookie, provider: 'plain' });
      assert.equal(posted.status, 400);

      const flow = await start(base);
      const got = await fetch(`${base}/auth/apple/callback?code=${flow.nonce}&state=${flow.state}`, {
        headers: { cookie: flow.cookie },
      });
      assert.equal(got.status, 400);
    } finally {
      close();
    }
  });

  test(`${name}: cookie.secure: false with a form_post provider is refused at construction`, async () => {
    await assert.rejects(
      async () => (await listen({ cookie: { secret: SECRET, secure: false } })).close(),
      /form_post/,
    );
  });
}

for (const [label, parser] of [
  ['express.urlencoded', express.urlencoded({ extended: true })],
  ['express.json', express.json()],
]) {
  test(`express: the POST callback still works behind an app-wide ${label}`, async () => {
    const { base, close } = await listenExpress({ cookie: { secret: SECRET } }, app => app.use(parser));
    try {
      const flow = await start(base);
      const res = await post(base, { code: flow.nonce, state: flow.state }, { cookie: flow.cookie });
      assert.equal(res.status, 200);
    } finally {
      close();
    }
  });
}

test('express: no POST route is added when no provider uses form_post', () => {
  const registered = [];
  const app = { get: path => registered.push(['GET', path]), post: path => registered.push(['POST', path]) };
  const oauth = createOAuth({
    baseUrl: 'https://app.example.com',
    callback: '/auth/{provider}/callback',
    providers: [
      defineProvider({
        id: 'plain',
        kind: 'oauth2',
        authorizationEndpoint: `${IDP}/authorize`,
        tokenEndpoint: `${IDP}/token`,
        mapUser: () => ({ sub: '1' }),
      })({ clientId: 'rp' }),
    ],
  });
  assert.equal(oauth.callbackMethod('plain'), 'GET');
  mountOAuthLogin(app, { oauth, cookie: { secret: SECRET }, onSuccess: () => {} });
  assert.deepEqual(
    registered.map(r => r[0]),
    ['GET', 'GET'],
  );
});

// CLIENT SECRET

/** Verify with node:crypto only, so the check does not lean on our own JOSE code. */
function readClientSecret(jwt) {
  const [header, payload, signature] = jwt.split('.');
  const ok = cryptoVerify(
    'sha256',
    Buffer.from(`${header}.${payload}`),
    { key: createPublicKey(P8), dsaEncoding: 'ieee-p1363' },
    Buffer.from(signature, 'base64url'),
  );
  assert.ok(ok, 'ES256 signature verifies');
  const parse = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  return { header: parse(header), claims: parse(payload) };
}

test('apple mints an ES256 client secret, caches it and refreshes before expiry', async () => {
  mock.timers.enable({ apis: ['Date'], now: Date.now() });
  try {
    const oauth = createOAuth({
      baseUrl: 'https://app.example.com',
      callback: '/auth/{provider}/callback',
      providers: [localApple()],
    });
    const secret = async () => {
      await oauth.revoke('apple', 'token');
      return tokenRequests.at(-1).client_secret;
    };

    const first = await secret();
    const { header, claims } = readClientSecret(first);
    assert.equal(header.alg, 'ES256');
    assert.equal(header.kid, 'KEY1234567');
    assert.equal(claims.iss, 'TEAM123456');
    assert.equal(claims.sub, 'com.example.web');
    assert.equal(claims.aud, APPLE);
    assert.equal(claims.iat, Math.floor(Date.now() / 1000));
    assert.ok(claims.exp > claims.iat && claims.exp - claims.iat <= 15_777_000, 'within Apple’s six months');

    mock.timers.tick(60_000);
    assert.equal(await secret(), first, 'cached');

    // one minute before it expires a new one is minted
    mock.timers.tick((claims.exp - 60) * 1000 - Date.now());
    const next = await secret();
    assert.notEqual(next, first);
    assert.ok(readClientSecret(next).claims.exp > claims.exp);
  } finally {
    mock.timers.reset();
  }
});

test('revoke on the real preset posts the minted secret to Apple’s revocation endpoint', async () => {
  const sent = [];
  const fetchMock = mock.method(globalThis, 'fetch', async (url, init) => {
    sent.push({ url: String(url), init });
    return new Response(null, { status: 200 });
  });
  try {
    const oauth = createOAuth({
      baseUrl: 'https://app.example.com',
      callback: '/auth/{provider}/callback',
      providers: [apple({ clientId: 'com.example.web', teamId: 'T', keyId: 'K', privateKey: P8 })],
    });
    await oauth.revoke('apple', 'the-refresh-token', 'refresh_token');

    assert.equal(sent.length, 1);
    assert.equal(sent[0].url, `${APPLE}/auth/revoke`);
    assert.equal(sent[0].init.method, 'POST');
    assert.equal(sent[0].init.headers['content-type'], FORM);
    assert.equal(sent[0].init.headers.authorization, undefined, 'credentials ride in the body');
    const body = Object.fromEntries(new URLSearchParams(sent[0].init.body));
    assert.equal(body.client_id, 'com.example.web');
    assert.equal(body.token, 'the-refresh-token');
    assert.equal(body.token_type_hint, 'refresh_token');
    assert.equal(readClientSecret(body.client_secret).claims.sub, 'com.example.web');
  } finally {
    fetchMock.mock.restore();
  }
});

test('apple accepts a KeyObject and still accepts a static clientSecret', async () => {
  for (const options of [{ teamId: 'T', keyId: 'K', privateKey: appKey.privateKey }, { clientSecret: 'static-jwt' }]) {
    const oauth = createOAuth({
      baseUrl: 'https://app.example.com',
      callback: '/auth/{provider}/callback',
      providers: [localApple(options)],
    });
    await oauth.revoke('apple', 'token');
    const sent = tokenRequests.at(-1).client_secret;
    if (options.clientSecret) {
      assert.equal(sent, 'static-jwt');
    } else {
      assert.equal(readClientSecret(sent).header.kid, 'K');
    }
  }
});

test('apple refuses an incomplete, ambiguous or unusable signing configuration', () => {
  const full = { teamId: 'T', keyId: 'K', privateKey: P8 };
  const bad = [
    { ...full, teamId: undefined },
    { ...full, keyId: '' },
    { ...full, privateKey: undefined },
    { ...full, clientSecret: 'also-static' },
    { ...full, privateKey: 'not a pem' },
    { ...full, privateKey: appKey.publicKey },
    { ...full, privateKey: idpKey.privateKey },
    { ...full, privateKey: generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey },
  ];
  for (const options of bad) {
    assert.throws(() => apple({ clientId: 'c', ...options }), { code: ErrorCode.INVALID_ARGUMENT });
  }
});

// FIRST-LOGIN `user` FIELD

test('the user field is read defensively and never overrides the id_token', async () => {
  const oauth = createOAuth({
    baseUrl: 'https://app.example.com',
    callback: '/auth/{provider}/callback',
    providers: [localApple()],
  });
  const login = async user => {
    const { url, session } = await oauth.authorize('apple');
    const params = new URL(url).searchParams;
    const query = { code: params.get('nonce'), state: params.get('state'), user };
    return (await oauth.callback('apple', query, { session })).user;
  };

  const full = await login(USER);
  assert.equal(full.name, 'Ada Lovelace');
  assert.equal(full.email, 'a@x.com');
  assert.equal((await login(JSON.stringify({ name: { lastName: 'Lovelace' } }))).name, 'Lovelace');

  const ignored = [
    undefined,
    '',
    '{not json',
    'null',
    '[]',
    '"Ada"',
    JSON.stringify({ name: null }),
    JSON.stringify({ name: { firstName: { nested: true }, lastName: 7 } }),
    JSON.stringify({ name: { firstName: 'a'.repeat(5000) } }),
    [USER, USER],
  ];
  for (const value of ignored) {
    assert.equal((await login(value)).name, undefined, `ignored: ${String(value).slice(0, 40)}`);
  }
});

test('apple retries the client secret after a signing failure instead of caching the rejection', async () => {
  const key = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  const realType = key.type;
  // `type` is read once when the preset validates the key, then once per signing attempt;
  // the first signing attempt fails, the next one works.
  let reads = 0;
  Object.defineProperty(key, 'type', {
    get() {
      reads += 1;
      if (reads === 2) {
        throw new Error('key source unavailable');
      }
      return realType;
    },
  });
  const provider = apple({ clientId: 'com.example.web', teamId: 'T', keyId: 'K', privateKey: key });
  await assert.rejects(() => provider.clientSecretProvider(), /key source unavailable/);
  const secret = await provider.clientSecretProvider();
  assert.equal(JSON.parse(Buffer.from(secret.split('.')[0], 'base64url')).kid, 'K');
});
