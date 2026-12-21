---
'@exortek/oauth2': minor
---

Access tokens are now revocable and secrets are no longer stored in clear text.

- **Revocation.** `/revoke` on an access token used to answer 200 and change nothing, and a code replay or refresh-token reuse only burned the refresh family: access tokens already issued stayed `active` at `/introspect` for their lifetime. There is now an optional `stores.revocation` deny-list (`revoke(key, ttlMs)` / `isRevoked(key)`; in-memory default, `createRedisRevocationStore` for a cluster). Access tokens carry the family id as a `fid` claim; `/revoke` deny-lists an access token's `jti`, and replay, reuse and family revocation deny-list the `fid`. `/introspect` and token exchange treat a revoked token as inactive. A resource server that validates JWTs locally still sees revocation only through introspection or expiry.
- **Atomic code redemption.** New optional `authCode.redeem(code)` (built into the memory and Redis stores) claims a code and keeps its record, so a replay that races the first redemption, or follows one that failed on the PKCE verifier, still finds and revokes the family. The family id is minted at the authorize step.
- **Digests at rest.** Authorization codes, refresh tokens and device codes are stored under `base64url(sha256(secret))`, for built-in, Redis and custom stores alike. **Upgrade note:** records written by an earlier version are no longer found, so refresh tokens and pending codes issued before the upgrade stop working and users sign in again.
- **Login round-trips.** `authenticateUser` may return `{ response }` (for example a redirect to a login page) without deciding. A pushed `request_uri` or a request object's `jti` is now spent by the final allow or deny instead of on first sight, so the return trip to the same `/authorize` URL no longer fails. Stores without `peek` still consume the `request_uri` up front.
