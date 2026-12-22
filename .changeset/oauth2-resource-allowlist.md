---
'@exortek/oauth2': major
---

**BREAKING: the authorization server only issues tokens for allowlisted resources (RFC 8707).** Until now `createServer` accepted any absolute URI as `resource`, so a client chose the audience of its own tokens.

**Action required if your clients send `resource`:** list the URIs in the new `createServer({ resources: [...] })` option. Without it, every request carrying `resource` now fails with `invalid_target`. Requests without `resource` work as before.

- A client record may declare `resources` to narrow the server list. It cannot add to it.
- Token and refresh requests may ask for a subset of the resources bound to the grant. Anything outside it is `invalid_target`, including a `resource` on a grant that bound none.
- A code or refresh token already bound to a resource that is not on the lists can no longer be redeemed.
- A token exchange `resource` must be in `resources` as well as in `tokenExchange.audiences`.
- A repeated `resource` parameter is now read in full instead of the last value winning, and the token `aud` is then an array.
