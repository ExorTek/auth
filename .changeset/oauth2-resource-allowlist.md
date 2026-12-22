---
'@exortek/oauth2': major
---

**Two BREAKING changes to the authorization server. Read both before upgrading.**

**1. Consent is enforced.** For a client without `skipConsent: true` (the default, and every `/register` client), the `authenticateUser` result must carry `consent: true`. A result with a `subject` but no consent now answers `access_denied`, or `consent_required` when an `openid` request carries `prompt=none`. `prompt=consent` requires it from every client. The device flow is unchanged.

**Action required:** return `consent: true` from your hook once the user has approved, or set `skipConsent: true` on trusted first-party clients.

**2. The server only issues tokens for allowlisted resources (RFC 8707).** Until now `createServer` accepted any absolute URI as `resource`, so a client chose the audience of its own tokens.

**Action required if your clients send `resource`:** list the URIs in the new `createServer({ resources: [...] })` option. Without it, every request carrying `resource` now fails with `invalid_target`. Requests without `resource` work as before.

- A client record may declare `resources` to narrow the server list. It cannot add to it.
- Token and refresh requests may ask for a subset of the resources bound to the grant. Anything outside it is `invalid_target`, including a `resource` on a grant that bound none.
- **Existing grants are re-checked.** An authorization code or refresh token already bound to a resource that is not on the lists stops working, even when the request sends no `resource`. List those URIs too, or those users must authorize again.
- A token exchange `resource` must be in `resources` as well as in `tokenExchange.audiences`.
- A repeated `resource` parameter is now read in full instead of the last value winning, and the token `aud` is then an array.
