# @exortek/oauth2

> OAuth 2.1 for Node.js 22+ — authorization-code + **PKCE (S256)**, `state` / `nonce` CSRF protection, and provider presets. Server-only, zero non-`@exortek/*` runtime dependencies, built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/oauth2.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/oauth2)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/oauth2.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/oauth2)](https://packagephobia.com/result?p=@exortek/oauth2)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/oauth2.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

OAuth's footguns all live in the parts people skip: no PKCE, a `state`
that is generated but never checked, a `redirect_uri` matched by prefix,
a token accepted from the wrong issuer. `@exortek/oauth2` makes the
security-critical bits of the authorization-code flow the default,
non-negotiable path — the [design philosophy](https://github.com/ExorTek/auth/blob/master/ARCHITECTURE.md)
of this stack: you should never hand-assemble a login flow out of
`crypto.randomBytes` and string concatenation.

> **OAuth 2.1** (`draft-ietf-oauth-v2-1`) folds the mandatory-PKCE /
> no-implicit-grant / exact-redirect BCPs (RFC 9700) into the base spec.
> This package tracks that draft; it is not yet a published RFC.

📖 **Docs:** [**auth.memet.dev/oauth2**](https://auth.memet.dev/oauth2)

## Why

- **`passport` + a strategy per provider** — battle-tested but callback-era,
  couples you to Express middleware, and leaves PKCE / `state` / issuer
  checks to whichever strategy you picked (quality varies).
- **`openid-client` / `arctic`** — solid, lower-level building blocks; you
  still wire the session binding, the `state` round-trip, and the provider
  quirks yourself.

`@exortek/oauth2` ships the primitive **and** the high-level flow every
login reinvents, with the OAuth 2.0 Security BCP (RFC 9700) baked in:

1. **PKCE is mandatory, `S256` only.** `plain` is not implemented — there
   is no configuration that turns the protection off.
2. **`state` and `nonce` are generated *and* verified.** The round-trip
   is part of the API, not a checklist item.
3. **Exact `redirect_uri` and `iss` matching.** Open-redirect and mix-up
   attacks are rejected structurally, not by convention.
4. **Provider presets** for the common identity providers — each one
   pre-wires the endpoints, scopes, and userinfo mapping.
5. **No runtime dependencies outside `@exortek/*`.** Built on `node:crypto`
   and the `@exortek/*` JOSE stack.

## Install

```bash
npm install @exortek/oauth2
```

Requires **Node.js 22.10 or newer**. Server-side only.

## Security primitives

The root entry exposes the flow's building blocks. Both the authorization
server and the provider presets are built on exactly these.

```js
import { createPkcePair, verifyChallenge, randomState, randomNonce } from '@exortek/oauth2';

// Client side of the flow — before redirecting to /authorize:
const { codeVerifier, codeChallenge, codeChallengeMethod } = createPkcePair();
const state = randomState(); // 256-bit, base64url — bind to the session

// Authorization-server side — at the token endpoint:
verifyChallenge(codeVerifier, codeChallenge); // constant-time S256 check
```

`challengeFromVerifier(codeVerifier)` computes the `S256` challenge on its own,
and `CODE_CHALLENGE_METHOD` is `'S256'`, the only method. `WarningCode` lists
the codes of the non-fatal `warnings` that `authorize` and `callback` return
(`PKCE_UNSUPPORTED`, `SCOPE_NARROWED`, `EMAIL_UNVERIFIED`, `EMAIL_UNAVAILABLE`,
`TOKEN_TYPE_MISSING`). `sealFlowSession(value, { secret, seal })` protects a
flow session for a cookie that a login adapter outside this package carries
(HMAC-signed, or encrypted with `seal: 'jwe'`; the secret is at least 32
bytes), and `openFlowSession(raw, { secret, seal })` resolves the value, or
`undefined` when it was tampered with or sealed under another secret.

`discover(issuer)` returns an issuer's discovery document, cached for 24 hours; `doc.raw` holds every field the
issuer published, and each call gets its own copy. The issuer must be https (http only on a loopback host, whose
document may then name loopback http endpoints). Never pass an issuer taken from user input without `allowHost`:
`discover(issuer, { allowHost: (hostname) => allowed.has(hostname) })` refuses a host before any request and checks
the host of every endpoint in the document.

## Log in with a provider

`createOAuth` is the high-level relying-party flow — the `passport`
replacement. You bring the provider presets and a callback route; it owns
the PKCE / `state` / `nonce` round-trip and hands you the resolved user.

```js
import { createOAuth } from '@exortek/oauth2';
import { google } from '@exortek/oauth2/providers/google';
import { github } from '@exortek/oauth2/providers/github';

const oauth = createOAuth({
  baseUrl: 'https://app.example.com',
  callback: '/auth/{provider}/callback',
  providers: [
    google({ clientId: process.env.GOOGLE_ID, clientSecret: process.env.GOOGLE_SECRET }),
    github({ clientId: process.env.GITHUB_ID, clientSecret: process.env.GITHUB_SECRET }),
  ],
});

// 1. Start — redirect the user, stash the opaque session (cookie / store).
const { url, session } = await oauth.authorize('google');

// 2. Finish — on the callback route, hand back the session + query params.
const { user } = await oauth.callback('google', req.query, { session });
```

### Framework middleware

`mountOAuthLogin` wires the login + callback routes for you — every
platform from one backend, `mode: 'web'` (browser redirect + signed/sealed
cookie or store) or `mode: 'api'` (client-held session for mobile / SPA).

Without `cookie.secret`, web mode keeps the flow in the `createOAuth` store and
binds it to the browser with a random HttpOnly cookie (`__Host-oauth_bind`), so
a callback URL handed to someone else cannot complete the login. Calling
`oauth.callback(name, query)` yourself on a store-backed flow requires the same
`sessionBinding` (or `security: { allowUnboundStore: true }`). Web mode with
neither `cookie.secret` nor a store throws when the middleware is built.

The store is any object with `set(key, value, ttlMs)`, `get(key)` and
`delete(key)` (each may return a promise), keyed by `state`. It must drop an
entry after `ttlMs` itself, because every anonymous request to the login route
writes one: Redis `SET key value PX ttlMs` does, a `Map` does not and is
refused. The store is written only in store mode; in cookie and `api` mode the
session travels with the browser or the client (`authorize(name, { persist:
false })` does the same when you call the hub yourself).

`oauthLogin` returns the `{ start, callback }` handlers — drop them on your
own routes (the same factory idiom as `apiKeyMiddleware`):

```js
import { oauthLogin } from '@exortek/oauth2/express';

const login = oauthLogin({
  oauth,
  cookie: { secret: process.env.SESSION_SECRET }, // signs the flow session; `seal: 'jwe'` also encrypts it
  onSuccess: ({ req, res, user }) => res.redirect('/'),
});

app.get('/auth/:provider', login.start);
app.get('/auth/:provider/callback', login.callback); // must match createOAuth's `callback` template
```

A failed `api` login answers `{ error, error_description }` with the error's
status on both frameworks, and so does a failed `web` login on Fastify. A
server-side failure answers `server_error` with a fixed description; use
`onError` to log the original error (Fastify also writes it to `request.log`).
In `web` mode Express passes the original error to `next(err)` and leaves the
response to your error handler. `onError` replaces either default.

Prefer one call? `mountOAuthLogin(app, { oauth, cookie: { secret }, onSuccess })`
registers both routes for you. Web mode needs `onSuccess` on both frameworks
(Express also takes `attach: 'oauth'` to hand the result on as `req.oauth`).
Without it, `api` mode answers `{ user, warnings, provider }`, never the tokens
or `user.raw`. Every login response carries `Cache-Control: no-store` and
`Referrer-Policy: no-referrer`. Fastify is the same flow as a plugin:

```js
import { oauthLoginPlugin } from '@exortek/oauth2/fastify';

await app.register(oauthLoginPlugin, { oauth, mode: 'api', secret: process.env.SESSION_SECRET });
```

An `api` callback is a `POST` with an `application/json` body
`{ session, code, state, … }`; any other content type is refused with
`INVALID_ARGUMENT`, so a cross-site HTML form cannot post one. On Express, mount
`express.json()` in front of it. `api` mode has no browser binding: do not set
a login cookie from its `onSuccess` without a CSRF check of your own.

Runnable Express + Fastify programs (plus a browser-clickable local demo that
needs no real provider) live in [`examples/`](./examples).

### Sign in with Apple

```js
import { readFileSync } from 'node:fs';
import { apple } from '@exortek/oauth2/providers/apple';

apple({
  clientId: 'com.example.web', // your Services ID
  teamId: process.env.APPLE_TEAM_ID,
  keyId: process.env.APPLE_KEY_ID,
  privateKey: readFileSync('./AuthKey.p8', 'utf8'), // PEM string or KeyObject
});
```

- **Client secret.** Apple wants an ES256 JWT signed with your `.p8` key. The
  preset mints it, caches it and renews it before it expires (one-hour life).
  A `clientSecret` string you generate yourself still works instead.
- **Account deletion.** `oauth.revoke('apple', refreshToken, 'refresh_token')`
  revokes the user's tokens at Apple with the minted secret.
- **POST callback.** Apple answers with `response_mode=form_post`.
  `mountOAuthLogin` and `oauthLoginPlugin` add the POST route on the same
  callback path. They read the urlencoded body themselves (16 KiB at most: a
  larger one is refused without reading the rest, and the connection is
  closed) and refuse other content types. API mode also takes its callback by
  POST, so a web and an API mount on one app need different paths; mounting
  both on the same callback path throws `INVALID_ARGUMENT`. On your own routes, also register
  `app.post(callbackPath, login.callback)`; Fastify then needs an urlencoded
  parser such as `@fastify/formbody`. Calling `oauth.callback()` yourself, pass
  the form body as the query.
- **Cookie.** A cross-site POST carries only `SameSite=None; Secure` cookies, so
  the flow (or binding) cookie of a `form_post` provider is set that way, and
  `cookie.secure: false` is refused when the middleware is built. Other providers keep `SameSite=Lax`. The
  flow stays bound against CSRF: the POST must carry the `state` this browser's
  cookie holds, and the code is redeemed with that flow's PKCE verifier and
  checked against its nonce.
- **Name.** Apple sends it once, on the first authorization. It appears as
  `user.name` on that callback only, so store it then. Apple does not sign it:
  treat it as user input. The email always comes from the verified id_token.
- **Your own cookies and CSRF checks.** Your app's `Lax` / `Strict` cookies are
  not sent on Apple's POST, and an app-wide CSRF-token check has to exempt the
  callback path.

Apple requires an `https` callback on a registered domain; `localhost` does not work.

## Run an authorization server

`createServer` is the OAuth 2.1 authorization server — one framework-agnostic
core, mounted through the `./server/express` or `./server/fastify` adapter.

```js
import express from 'express';
import { createServer, jwtIssuer } from '@exortek/oauth2/server';
import { mountOAuth2Server } from '@exortek/oauth2/server/express';

const app = express();
app.use(express.urlencoded({ extended: false })); // token, revoke, introspect, PAR and device take form bodies
app.use(express.json()); // only for dynamic registration (JSON body)

const server = createServer({
  issuer: 'https://as.example.com',
  clients: [{ clientId: 'app', clientSecret: process.env.APP_SECRET, redirectUris: ['https://app.example.com/cb'] }],
  tokens: jwtIssuer({ signingKey, alg: 'ES256' }), // RFC 9068 at+jwt; pasetoIssuer is pluggable
  authenticateUser: req => resolveLoggedInUser(req), // your login + consent UI → { subject, consent: true }
});

mountOAuth2Server(app, server); // GET+POST /authorize, /token /revoke /introspect /par + metadata (/device_authorization with the device grant)
```

On Fastify, `await app.register(oauth2ServerPlugin, { server })` from
`@exortek/oauth2/server/fastify`. Fastify parses no form bodies on its own;
when the app has no `application/x-www-form-urlencoded` parser (such as
`@fastify/formbody`), the plugin adds one for its own POST routes only.

The hook decides each authorization request. The consent screen is yours: the
server tells the hook what is being asked for, and issues a code only when the
result says the user consented:

```js
authenticateUser: async (req, { clientId, redirectUri, scope, resource, authorizationDetails, skipConsent }) => {
  const user = await sessionUser(req);
  if (!user) return { response: toLoginPage(req) };
  if (!skipConsent && !(await hasConsented(user, { clientId, scope, resource, authorizationDetails }))) {
    return { response: toConsentPage(req) };
  }
  return { subject: user.id, consent: true };
},
```

The hook's second argument carries the OIDC request parameters as sent:
`idTokenHint` in particular is **not verified** by the server, so treat it as a
hint about which user to expect, never as proof of who is signed in. The
result may grant less than was asked for: `scope` and `authorizationDetails`
in the result must be a subset of the request and are what the tokens carry.

A result with a `subject` but without `consent: true` is `access_denied`
(`consent_required` when an `openid` request carries `prompt=none`; a `{ response }`
result is `interaction_required` there, since no page may be shown), unless
`skipConsent` is `true`. That is so only for a client defined with
`skipConsent: true`, and never when the request carries `prompt=consent`. It
defaults to `false`, and a dynamically registered client never gets it, whatever
it or `registration.defaults` say.

### Resource indicators (RFC 8707)

List the APIs a token may be issued for. A client may narrow that list, never add
to it:

```js
createServer({
  /* … */
  resources: ['https://api.example.com', 'https://billing.example.com'],
  clients: [{ clientId: 'app', /* … */ resources: ['https://api.example.com'] }],
});
```

- Values are compared as exact strings. An unlisted one is `invalid_target`.
- Without `resources` on the server, every request carrying `resource` is
  `invalid_target`. Requests without it are unaffected.
- `resource` may repeat. The values bound at `/authorize` (or
  `/device_authorization`) are the ceiling: a token or refresh request may ask
  for a subset, not for anything else.
- A resource removed from a list is no longer issued, also for existing grants.
- With `pasetoIssuer`, several resources are one space-separated `aud` string.

**Upgrading from 2.x.** Consent and the resources allowlist are two of many
changes in 3.0.0, and tokens issued before the upgrade stop working. Read the
[upgrade notes](https://auth.memet.dev/oauth2/upgrading) before you upgrade.

Want route-level control? `oauth2Handlers(server)` returns the per-endpoint
handlers to mount yourself (with your own paths / middleware) — the same factory
idiom as `oauthLogin`; `mountOAuth2Server` is sugar over it. On Express,
`expressHandler(server.token)` wraps a single server method as a `(req, res)`
handler, and `endpointPaths(server)` returns the path of each configured
endpoint URL (`{ authorization: '/authorize', token: '/token', … }`).

Endpoints: authorize / token / revoke / introspect / PAR / device, RFC 8414
metadata, plus the modern hardening — DPoP (RFC 9449, incl. the nonce
challenge), PKCE, PAR (RFC 9126), resource indicators (RFC 8707), RAR
(RFC 9396), JAR/JARM (RFC 9101), `private_key_jwt` / `client_secret_jwt`
(RFC 7523), mTLS (RFC 8705), token exchange (RFC 8693), and `security.fapi`, which
requires PAR and DPoP as a starting point for FAPI 2.0 (client authentication and
algorithm limits are configured per client). Resource servers get `verifyDpopForResource` for the `ath` /
`cnf.jkt` check.

A few of those are deliberately strict:

- **Scope ceiling.** Every grant caps the scope at the client's registered
  `scope` ∩ the server's `scopes`.
- **Token exchange** only accepts a subject token issued to the exchanging
  client, naming it in `aud`, or permitting it via `may_act`; a DPoP- or
  certificate-bound subject token needs the same key; and the target must be
  listed in `tokenExchange: { audiences: [...] }`. A `resource` target must also
  be in `resources`.
- **`tls_client_auth`** requires a chain the TLS layer verified. The express /
  fastify adapters pass `socket.authorized` through; on a bare `node:http`
  listener set `clientCertificateAuthorized: socket.authorized` on the request
  descriptor yourself.
- **Certificate-bound tokens.** mTLS clients get `cnf.x5t#S256` access tokens
  (unless DPoP binds them), and metadata then includes
  `tls_client_certificate_bound_access_tokens: true` (RFC 8705 §3.3).
- **Signed requests.** `security: { requireSignedRequestObject: true }` (every
  client) or `requireSignedRequestObject: true` on one client refuses
  authorization requests that are not a signed request object (RFC 9101
  §10.5), at `/authorize` and `/par`. A client cannot relax the server-wide
  setting.
- **Request object type.** A request object must carry
  `typ: 'oauth-authz-req+jwt'` (RFC 9101 §10.8), and client authentication
  refuses it as an assertion. `security: { allowUntypedRequestObject: true }`
  also accepts a missing `typ` or `JWT`, for older client libraries.
- **Request object claims.** `sub` must not be the `client_id`. `jti` is
  required on every request object, and is single-use per client, shared
  with client assertion `jti`s.
- **Redirect URIs** must be `https`, loopback `http`, or a reverse-domain
  private-use scheme (`com.example.app:/cb`), with no fragment.

### Seeing why a request failed

The response tells the client little on purpose. `onError` tells you the rest:

```js
createServer({
  /* … */
  onError: (err, { endpoint }) => logger.warn({ endpoint, reason: err.detail ?? err.message, err }),
});
```

It runs once for every failed request, both protocol errors (`ServerError`) and
unexpected ones (answered as `server_error` by the adapters). `err.detail`, when
present, holds the precise reason. Messages can contain text from your database
or Redis driver, so treat the log as sensitive. The hook cannot change the
response: its return value and anything it throws are ignored. Expected
answers such as `authorization_pending` during device-flow polling also reach it.

### Operational limits

The server bounds what one caller can make it hold or do. Most limits are on by
default; tune them to your traffic.

- **`security.rateLimit: (req, endpoint) => boolean | { allowed, retryAfter? }`**
  gates every endpoint but metadata. Return `false` (or `{ allowed: false,
  retryAfter }`) to answer `429`. Off by default: put your rate limiter here,
  keyed on `req.ip` or the client. Any other return value throws
  `INVALID_ARGUMENT`.
- **`device.attemptLimit: { max = 5, window = '15m' }`** counts failed
  `user_code` lookups per caller. While it is on, `server.device.getByUserCode`,
  `approve` and `deny` require `{ key }` (the caller's IP or session) and throw
  `INVALID_ARGUMENT` without one. `attemptLimit: false` turns it off.
- **`introspection: { allowPublicClients, allowCrossClient }`** — introspection
  is for authenticated clients, each reading its own tokens by default
  (per-client `introspection: 'own'`). Resource servers opt in per client with
  `introspection: 'audience'` (access tokens whose `aud` names `clientId`) or
  `'any'` (any access token); refresh tokens of other clients stay refused.
  `allowCrossClient` is **deprecated** in favour of the per-client option; when
  enabled it still lets any authenticated client read every client's tokens,
  refresh tokens included. `/revoke` accepts public clients, which must be able
  to revoke their own tokens; the metadata lists `none` for it then.
- **`security.replay: { maxPerClient = 10000, maxEntries = 100000 }`** caps the
  in-memory DPoP proof and client-assertion ids, per client and in all.
- **Memory stores** hold at most `maxKeys` records (100 000 by default),
  refresh tokens included; `createClientRegistry([], { maxDynamicClients })`
  holds at most 10 000 registered clients. A full store or registry answers
  `503 temporarily_unavailable`.
- **`stores.revocation`** is the access-token and token-family deny-list. It
  must be shared once codes or refresh tokens are (see Storage).

### Storage (read this before you run two instances)

`createServer` defaults every store to memory: authorization codes, PAR
request URIs, refresh families, device codes, and the jti replay checks (DPoP
proofs, client assertions, request objects). That is fine for one process and
wrong for two — a code issued on instance A cannot be redeemed on instance B,
and a DPoP proof replayed against a different instance is not seen as a replay.

Pass Redis-backed stores for any deployment with more than one process:

```js
import {
  createServer,
  createRedisAuthCodeStore,
  createRedisRefreshStore,
  createRedisParStore,
  createRedisDeviceStore,
  createRedisReplayStore,
  createRedisRevocationStore,
  createRedisAttemptStore,
} from '@exortek/oauth2/server';

const server = createServer({
  /* … */
  stores: {
    authCode: createRedisAuthCodeStore(redis),
    refresh: createRedisRefreshStore(redis),
    par: createRedisParStore(redis),
    device: createRedisDeviceStore(redis),
    revocation: createRedisRevocationStore(redis),
    attempts: createRedisAttemptStore(redis),
    replay: createRedisReplayStore(redis), // or any store with incr(key, ttlMs)
  },
  // With DPoP nonces on, every instance must share the nonce secret (≥ 32 bytes).
  security: { dpop: { nonce: true, nonceSecret: process.env.DPOP_NONCE_SECRET } },
});
```

`revocation` is required once `authCode` or `refresh` is shared (`createServer` throws
`INVALID_ARGUMENT` otherwise): a per-process deny-list refuses a revoked access token or
token family only on the node that handled the revocation. `attempts` makes the user_code
attempt limit and the per-client PAR cap count across nodes.

Refresh rotation and device-code redemption are compare-and-set in the
built-in stores: of two simultaneous redemptions exactly one wins (a lost
refresh race is treated as reuse and revokes the family). A custom refresh
store's `rotate` should resolve `false` when the token was already rotated.

`redis` is your own client — `ioredis` or `node-redis`, both supported and
both covered by the integration suite. They are peer dependencies, so install
whichever you already use. Any object matching the store interface works too,
if you would rather not use Redis.

#### Shutting down

The in-memory stores sweep expired records on a timer. `await server.close()`
stops the timers the server started, for example on shutdown or when a server is
rebuilt on a config reload. The timers never keep the process alive on their own.
Stores you passed in are left alone: close them and your Redis client yourself.
`close()` is safe to call twice; do not serve requests with a closed server.

### OpenID Connect (opt-in)

Pass an `oidc` config and the server becomes an OpenID Provider: it issues a
signed `id_token` (with `nonce`, `auth_time`, `at_hash`) whenever a request is
granted the `openid` scope, and serves `/.well-known/openid-configuration`.
Leave it off and the server stays a plain OAuth 2.1 AS — no `id_token`, no OIDC
discovery document. The `id_token` is always a JWS, independent of whether
access tokens are JWT or PASETO.

```js
const server = createServer({
  issuer: 'https://as.example.com',
  clients,
  tokens: jwtIssuer({ signingKey, alg: 'ES256' }),
  authenticateUser: req => resolveLoggedInUser(req), // may return { subject, consent, authTime }
  oidc: { idToken: { signingKey, alg: 'ES256' } }, // → OpenID Provider
  jwksUri: 'https://as.example.com/.well-known/jwks.json', // required with oidc: where you publish the id_token keys
});
```

An OpenID Provider must advertise `jwks_uri`, so `createServer` refuses `oidc.idToken` without `jwksUri`. The server
does not serve that document itself: publish the public JWK of `signingKey` there, for example with
`createProvider({ jwks })` from `@exortek/oidc/provider`, which mounts `/.well-known/jwks.json`.

### Dynamic client registration (RFC 7591, opt-in)

Add a `registration` config to expose `/register`. It is **initial-access-token
gated by default** (open registration must be explicit) — an open endpoint lets
anyone mint clients. A registered client is validated + frozen through
`defineClient` and immediately usable.

```js
const server = createServer({
  /* … */
  clients: createClientRegistry([]), // a registry that can persist new clients
  registration: { initialAccessToken: process.env.REGISTRATION_TOKEN },
  security: {
    // A registered client supplies its own `jwks_uri`, and the server fetches
    // it to verify `private_key_jwt` assertions and JAR request objects.
    // Constrain where those fetches may go.
    allowJwksHost: hostname => hostname.endsWith('.partner.example.com'),
  },
});
// POST /register  Authorization: Bearer <token>  { "redirect_uris": ["https://c/cb"], … }
// → 201 { client_id, client_secret, … }
```

A registrant may only ask for `authorization_code` + `refresh_token` unless you
widen `registration.allowedGrants`, only for scopes in the server's `scopes`
list, and only for the non-mTLS auth methods (`registration.allowedAuthMethods`).
A registrant that names no `scope` gets `registration.defaults.scope`, or no
scope at all. `registration.open` needs a `scopes` list. `jwks_uri` must be
https and pass the host gate when the client registers; with registration
enabled and no `allowJwksHost`, loopback, private, link-local and single-label
hosts are refused. By default the gate reads the URL, not DNS: set
`security.resolveJwksHost: true` to resolve and check every DNS address before
fetching and pin the HTTPS connection to a checked address (keeping TLS
hostname verification on the original hostname). For open registration, still
set `allowJwksHost` to an explicit allowlist of hosts you trust.

`createClientRegistry` keeps registered clients in memory, at most
`maxDynamicClients` (default 10 000; `createClientRegistry([], { maxDynamicClients })`);
past that, `/register` answers 503 `temporarily_unavailable`. A registrant's
`client_name` is stored as sent: escape it wherever you render it, such as on a
consent page.

## Modules

| Subpath                          | Status | Purpose                                                                      |
| -------------------------------- | ------ | ---------------------------------------------------------------------------- |
| `@exortek/oauth2`                | ✅     | `createOAuth` RP flow, `defineProvider` / `mapStandardClaims`, `discover`, PKCE (RFC 7636), `state` / `nonce`, `sealFlowSession` / `openFlowSession`, `OAuth2Error` / `ErrorCode` / `WarningCode` |
| `@exortek/oauth2/express`        | ✅     | `oauthLogin` / `mountOAuthLogin` — Express login + callback (web + api modes) |
| `@exortek/oauth2/fastify`        | ✅     | `oauthLogin` / `oauthLoginPlugin` — Fastify login + callback plugin           |
| `@exortek/oauth2/providers/*`    | ✅     | Pre-wired presets (google, github, microsoft, apple, okta, …)                 |
| `@exortek/oauth2/server`         | ✅     | `createServer`, `jwtIssuer` / `pasetoIssuer`, `defineClient` / `createClientRegistry`, `AUTH_METHODS`, `createIdTokenSigner`, `verifyDpopForResource`, the Redis stores, `ServerError` / `ProtocolError` |
| `@exortek/oauth2/server/express` | ✅     | `mountOAuth2Server` / `oauth2Handlers` / `expressHandler` / `endpointPaths` — mount the AS on Express |
| `@exortek/oauth2/server/fastify` | ✅     | `oauth2ServerPlugin` / `oauth2Handlers` — mount the AS on Fastify             |

## Error handling

Every failure throws `OAuth2Error` with a stable `ErrorCode`. Branch on
`code`, never on the message. The Redis stores reject with `STORE_ERROR`
when a Redis command fails; the driver error is on `err.cause`.

```js
import { OAuth2Error, ErrorCode } from '@exortek/oauth2';

try {
  createPkcePair();
} catch (err) {
  if (!(err instanceof OAuth2Error)) throw err;
  if (err.code === ErrorCode.INVALID_ARGUMENT) {
    /* … */
  }
}
```

## Why not

Deliberate omissions — these will **not** be added:

- **Implicit grant / password grant.** Removed by OAuth 2.1; not a config
  option here.
- **`plain` PKCE.** `S256` only.
- **A browser bundle.** This is server-side code; the `redirect_uri`
  target is your own callback route, not shipped client JS.
- **Callback-style API.** Promise-only; Node 22+.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](https://github.com/ExorTek/auth/blob/master/packages/oauth2/CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
