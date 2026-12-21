---
'@exortek/oidc': minor
---

Security: seal the relying-party flow cookie.

`oidcLogin` / `mountOidcLogin` / `oidcLoginPlugin` stored the flow session (`state`, PKCE verifier, `nonce`, `createdAt`) as plain base64url JSON, so the browser could rewrite it. They now require `cookie.secret` (at least 32 bytes) and HMAC-sign the cookie (`cookie.seal: 'jwe'` also encrypts it), default the name to `__Host-oidc_flow` when `cookie.secure` is on and `cookie.path` is `/`, and expire the cookie on every callback outcome, including failure. **Behaviour change:** calls without `cookie.secret` throw; pass one, and `cookie.name: 'oidc_flow'` to keep the old name.
