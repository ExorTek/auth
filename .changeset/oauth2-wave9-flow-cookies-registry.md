---
'@exortek/oauth2': minor
---

Security: harden the RP flow cookie, custom registries, in-memory stores, Redis redemption and email linking.

- The login middleware's flow cookie defaults to `__Host-oauth_flow` when `cookie.secure` is on and `cookie.path` is `/` (plain `oauth_flow` otherwise), so a sibling subdomain cannot plant one. It is now expired when a callback fails, not only when it succeeds. `sealFlowSession` / `openFlowSession` are exported for adapters that carry their own cookie. **Behaviour change:** a deployment that reads the cookie by its old name must pass `cookie.name: 'oauth_flow'`.
- Records returned by a custom client registry go through `defineClient`: invalid redirect URIs or missing secrets are `invalid_client`, and `isPublic` is derived from `tokenEndpointAuthMethod`.
- The default auth-code, PAR and device stores and the replay cache are capped (`maxKeys`, default 100000). A full store refuses the new key and the endpoint answers `503 temporarily_unavailable`; live grants are never evicted. Rate limiting is still the host's job.
- The Redis stores use `GETDEL` or a Lua `EVAL` for single-use redemption and throw at construction if the client has neither. Device `lastPolledAt` moves to its own key so a poll cannot overwrite an approval, and a denied or redeemed grant cannot be revived.
- **Behaviour change:** `security.unverifiedEmail` is `'omit'` by default. An email the provider does not report as verified is moved from `user.email` to `user.unverifiedEmail` (the `EMAIL_UNVERIFIED` warning stays). Use `'warn'` for the previous behaviour or `'reject'` to fail the login.
- **Behaviour change:** Entra/Azure/Microsoft logins fail unless the id_token issuer matches its `tid`; `user.tenantId` is exposed, `allowedTenants` pins tenants, and `emailVerified` is only true when `xms_edov` is set.
