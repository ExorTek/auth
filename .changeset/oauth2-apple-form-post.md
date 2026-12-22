---
'@exortek/oauth2': minor
---

Sign in with Apple now works through the Express and Fastify login middleware.

- Apple delivers its callback as a cross-site POST (`response_mode=form_post`). `mountOAuthLogin` and `oauthLoginPlugin` register that POST route and read the urlencoded body themselves (16 KiB cap, other content types refused). If you mount the handlers on your own routes, register `post` next to `get` for the callback path.
- The flow / binding cookie of a `form_post` provider is `SameSite=None; Secure`, and `cookie.secure: false` is refused for it. Other providers keep `SameSite=Lax`.
- `apple({ clientId, teamId, keyId, privateKey })` mints, caches and renews the ES256 client secret. A static `clientSecret` still works.
- The name Apple sends on first authorization appears as `user.name` on that callback.
- The Apple preset declares its revocation endpoint, so `oauth.revoke('apple', …)` works (account deletion).
- `createOAuth` gains `callbackMethod(name)`.

Not yet tried against the real Apple service: the form_post callback, client secret and revocation are covered by tests against a local stand-in only. Please report any difference you see with a live Apple account.
