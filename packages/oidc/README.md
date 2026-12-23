# @exortek/oidc

> OpenID Connect Core 1.0 for Node.js 22+ — the identity layer on top of **[`@exortek/oauth2`](../oauth2)**. Relying party + OpenID Provider, discovery, UserInfo, RP-Initiated Logout, Session Management. Server-only, built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/oidc.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/oidc)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/oidc.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/oidc)](https://packagephobia.com/result?p=@exortek/oidc)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://www.npmjs.com/package/@exortek/oidc?activeTab=code)
[![license](https://img.shields.io/npm/l/@exortek/oidc.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

`@exortek/oauth2` already speaks OAuth 2.1 and can issue an `id_token`.
`@exortek/oidc` makes **OpenID Connect** the first-class shape on both
sides of the exchange: a discovery-first relying-party client that enforces
the `openid` scope and validates the `id_token` end to end, and an OpenID
Provider add-on that serves discovery, UserInfo, logout and session
management beside your `@exortek/oauth2/server` authorization server.

📖 **Docs:** [**auth.memet.dev/oidc**](https://auth.memet.dev/oidc)

## Why

- **`@exortek/oauth2`** gives you the OAuth 2.1 machinery — PKCE, `state`,
  `nonce`, DPoP, PAR, the authorization server. OIDC is the identity
  contract layered on it: *who the user is*, proven by a signed `id_token`
  and a UserInfo endpoint.
- Bolting OIDC onto a generic OAuth client by hand is where the subtle bugs
  live — a skipped `nonce` check, an unvalidated `aud`, trusting UserInfo
  `sub` over the `id_token` `sub`, a `post_logout_redirect_uri` open
  redirect. This package refuses to let the caller skip them, and reuses
  oauth2's verified flow rather than reimplementing it.

## Modules

| Import | Purpose |
|--------|---------|
| `@exortek/oidc` | Barrel — `createClient`, `createProvider`, `ErrorCode`, `OidcError`. |
| `@exortek/oidc/client` | Relying-party (SSO) client. |
| `@exortek/oidc/client/express` · `/client/fastify` | Browser-login route adapters. |
| `@exortek/oidc/provider` | OpenID Provider add-ons (discovery / UserInfo / JWKS / logout / session). |
| `@exortek/oidc/provider/express` · `/provider/fastify` | Mount the provider endpoints. |

## Install

```bash
npm install @exortek/oidc
```

Requires **Node.js 22.10 or newer**. Server-side only.

## Relying party (SSO)

```js
import { createClient } from '@exortek/oidc/client';

const client = createClient({
  issuer: 'https://accounts.google.com',
  clientId: '...',
  clientSecret: '...',
  redirectUri: 'https://myapp.com/callback',
  scope: ['openid', 'email', 'profile'],
});

// 1. Start — redirect the user to `url`, keep `session` (cookie / store).
const { url, session } = await client.authorize({ prompt: 'login' });

// 2. Callback — id_token signature / iss / aud / nonce are verified inside.
const { idToken, claims, userinfo } = await client.handleCallback(req.query, { session });

// 3. Logout (RP-Initiated Logout 1.0)
const logoutUrl = await client.endSessionUrl({
  idTokenHint: idToken,
  postLogoutRedirectUri: 'https://myapp.com/',
  state: 'xyz',
});
```

To keep the flow session server-side instead, pass `store` (`set` / `get` / `delete`) to `createClient`, and give
the same `sessionBinding` (a value tied to the user's browser, such as a pre-login session id) to both calls:

```js
const { url } = await client.authorize({ sessionBinding: req.sessionID });
const result = await client.handleCallback(req.query, { sessionBinding: req.sessionID });
```

With Express, the browser flow is two routes:

```js
import { mountOidcLogin } from '@exortek/oidc/client/express';

mountOidcLogin(app, {
  client,
  // Required: seals the flow cookie (state, PKCE verifier, nonce). At least 32 bytes.
  cookie: { secret: process.env.OIDC_FLOW_SECRET },
  onSuccess: ({ req, res, claims }) => {
    req.session.user = claims.sub;
    res.redirect('/');
  },
});
```

`cookie.secret` is required (at least 32 bytes); the adapter refuses to start without it. Add `seal: 'jwe'` to
encrypt the flow cookie as well as sign it.

Pass `onError` to handle a failed login yourself: `({ req, res, error })` with
Express, `({ request, reply, error })` with `oidcLoginPlugin`.

## OpenID Provider

`createProvider` supplies the OIDC endpoints to mount **beside** your
`@exortek/oauth2/server` `createServer` (which already issues the
`id_token` off the `openid` scope). Pass it that server:

```js
import { createServer } from '@exortek/oauth2/server';
import { mountOAuth2Server } from '@exortek/oauth2/server/express';
import { createProvider } from '@exortek/oidc/provider';
import { mountOidcProvider } from '@exortek/oidc/provider/express';

const issuer = 'https://auth.myapp.com';

const server = createServer({
  issuer,
  clients,
  tokens,
  authenticateUser, // see @exortek/oauth2
  jwksUri: `${issuer}/.well-known/jwks.json`, // served by the provider
  oidc: { idToken: { signingKey: signingPrivateJwk, alg: 'ES256', kid: 'key-1' } },
});

const provider = createProvider({
  issuer,
  server, // endpoints, grant types and auth methods come from it
  // no `signing`: the server's id_token signer is reused
  jwks: [publicJwk], // its public key (kid 'key-1'), published at jwks_uri
  claims: {
    supported: ['sub', 'email', 'email_verified', 'name', 'picture'],
    userinfo: ['email', 'name', 'picture'],
  },
  userinfo: {
    // turn an access token into { sub, scope, claims, cnf }; return the
    // token's `cnf` so a DPoP-bound token is accepted only with a DPoP proof
    resolve: accessToken => introspect(accessToken),
  },
  logout: { postLogoutRedirectUris: ['https://myapp.com/'] },
  session: { cookieName: 'op_browser_state' },
});

mountOAuth2Server(app, server);
mountOidcProvider(app, provider);
// → /.well-known/openid-configuration (one document, the provider's, in
//   either mount order), /.well-known/jwks.json, /userinfo, /end_session,
//   /check_session
```

`/userinfo` accepts the `Bearer` and `DPoP` schemes. A DPoP-bound access
token (`cnf.jkt` from the resolver, or in the token when it is a JWT) is
answered only with the `DPoP` scheme and a valid proof for the UserInfo URL;
presented as `Bearer` it gets a 401 (RFC 9449 §7.2). The resolver receives
`{ scheme, req }` as its second argument.

`/userinfo` and `/end_session` answer `GET` and `POST`; a form-encoded `POST`
to `/end_session` needs `express.urlencoded()` or `@fastify/formbody`.

Handlers are framework-agnostic (`{ method, url, headers, query, body } →
{ status, headers, body }`) — mount them by hand, or use the express /
fastify adapters.

One key signs every id_token. Either configure it on the server
(`oidc: { idToken: { signingKey, alg, kid } }`) and pass that server as
`createProvider({ server, jwks })` without `signing`, as above: the provider
reuses the server's signer. Or build the provider first, without `server`
(then give it `endpoints`, `grantTypes` and `authMethods`), hand
`oidc: { idToken: provider.idTokenSigner }` to `createServer`, and mount the
server with `openidConfiguration: false` so only the provider serves
`/.well-known/openid-configuration`. With `server`, a `signing` given to the
provider must use the server's algorithm, and a server that issues no id_token
is refused.

## Error handling

`@exortek/oidc` throws `OidcError` with a stable `ErrorCode` for its own
failures (`INVALID_ARGUMENT`, `DISCOVERY_FAILED`,
`AUTHENTICATION_REQUIREMENTS_NOT_MET`). Branch on `code`, never on the
message. Callback validation (`state`, `nonce`, the `id_token` signature,
`iss`, `aud`) is done by `@exortek/oauth2` and throws its `OAuth2Error`.

```js
import { OidcError, ErrorCode } from '@exortek/oidc';

try {
  await client.handleCallback(req.query, { session, maxAge: 300 });
} catch (err) {
  if (err instanceof OidcError && err.code === ErrorCode.AUTHENTICATION_REQUIREMENTS_NOT_MET) {
    // auth_time older than max_age, or an acr outside acr_values: ask again with prompt=login
  }
  throw err;
}
```

## Why not just `@exortek/oauth2`?

Use `@exortek/oauth2` on its own when you need access-token authorization
and nothing more. Reach for `@exortek/oidc` the moment you need
*authentication* — a verified end-user identity — with the OIDC Core
guarantees (nonce, `aud`, `sub` binding, logout, session) enforced rather
than reassembled per app.

## Specifications

- OpenID Connect Core 1.0 · Discovery 1.0 · RP-Initiated Logout 1.0 ·
  Session Management 1.0
- Builds on OAuth 2.1 (`@exortek/oauth2`), RFC 7519 (JWT), RFC 7517 (JWK).

## Links

- **Docs:** [auth.memet.dev/oidc](https://auth.memet.dev/oidc)
- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](https://github.com/ExorTek/auth/blob/master/packages/oidc/CHANGELOG.md)

## License

MIT © [ExorTek](https://github.com/ExorTek)
