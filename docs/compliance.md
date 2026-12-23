# Compliance mapping

Where `@exortek/*` packages sit against the standards commonly cited by
enterprise procurement, security architecture, and audit teams.

**This is an informal mapping, not an attestation.** A library cannot meet an
assurance level or a standard on its own: transport, reauthentication timing,
account lifecycle and the rest of the application decide that. The rows say
which requirement a package helps with and what you still have to do.
Editions mapped: OWASP ASVS 4.0.3, NIST SP 800-63B revision 3 (superseded by
SP 800-63-4 on 2025-08-01) and PCI DSS 4.0. The ASVS and SP 800-63B section
numbers were checked against the published texts on 2026-12-23; the PCI DSS
numbers were not. Re-check against the edition your auditor uses.

Each requirement is marked:

- ✅ **On by default** — the package does this without any option or extra
  call, whenever you use the API in question.
- 🟡 **Available, you enable it** — the package provides the primitive or
  option; you have to call it, pass the option, or wire it into your flow.
- ❌ **Out of scope** — the requirement is above this layer (UI, policy,
  infrastructure) or not something the packages provide.

## OWASP ASVS 4.0.3 — Application Security Verification Standard

Focused on the authentication (V2) and session (V3) chapters and on
cryptography (V6). V4 (access control) is above this layer.

### V2 — Authentication

| §       | Requirement (summary)                                                     | Status | How                                                                                                   |
|---------|---------------------------------------------------------------------------|:------:|-------------------------------------------------------------------------------------------------------|
| V2.1.1  | User-set passwords are at least 12 characters                             |   🟡   | `policy(password)` / `assertPolicy(password)` at registration and change; default `minLength: 12`      |
| V2.1.2  | Passwords of 64+ characters permitted, over 128 characters denied         |   🟡   | 64+ accepted by default; the hash cap is 1024 bytes, so deny longer ones with `policy(password, { maxLength: 128 })` (UTF-8 bytes) |
| V2.1.6  | Password change requires the current and the new password                 |   🟡   | Your flow: `password.verify(current, storedHash)` before accepting the new one                        |
| V2.1.7  | Passwords checked against a breached-password set                         |   🟡   | `createHibpClient()` from `@exortek/password/hibp` (k-anonymity), called at registration, login, change |
| V2.1.8  | Password strength meter provided                                          |   🟡   | `password.strength()` — 0-4 score + entropy; your UI shows it                                          |
| V2.1.9  | No password composition rules                                             |   ✅   | `policy` adds class rules only when you pass `requireClasses`                                         |
| V2.1.10 | No periodic rotation or password-history requirement                      |   ✅   | Nothing enforces rotation; `createHistory` is opt-in                                                  |
| V2.1.11 | Paste, browser helpers and password managers permitted                    |   ❌   | UI concern; the packages accept any input up to 1024 bytes                                             |
| V2.2.1  | Anti-automation; no more than 100 failed attempts per hour per account    |   🟡   | `rateLimit.presets.login({ store })` from `@exortek/security` (5 per 15 min) keyed by account          |
| V2.3.1  | System-generated initial passwords / activation codes are random          |   🟡   | `password.generate` / `password.passphrase` (CSPRNG)                                                  |
| V2.4.1  | Passwords salted and hashed with an approved one-way KDF                   |   ✅   | argon2id / scrypt / bcrypt / PBKDF2 only                                                              |
| V2.4.2  | Unique salt per credential (at least 32 bits) stored with the hash         |   ✅   | Fresh `crypto.randomBytes` salt on every hash                                                         |
| V2.4.4  | bcrypt work factor as large as practical, at least 10                     |   ✅   | Default cost 12; below 10 is refused                                                                  |
| V2.4.5  | Extra KDF iteration with a secret salt stored apart from the hashes (pepper) | 🟡  | `createPepper({ secret })` with rotation                                                              |
| V2.6.1  | Lookup secrets (backup codes) usable only once                            |   🟡   | `consumeBackupCode(code, { store, key, secret })` — atomic delete through your store                   |
| V2.6.2  | Lookup secrets random enough, or salted and hashed                        |   🟡   | `backupCodes()` (CSPRNG) + `hashBackupCodes` / `enroll({ backupCodeSecret })` (keyed HMAC)             |
| V2.8.1  | Time-based OTPs have a defined lifetime                                   |   ✅   | 30-second step; `window` (default 1) bounds the accepted drift                                        |
| V2.8.2  | OTP verification keys are highly protected                                |   🟡   | Encrypt the TOTP secret at rest (e.g. `@exortek/jwe` `dir`) or keep it in a KMS / HSM                  |
| V2.8.3  | Approved algorithms for OTP generation and verification                   |   ✅   | HMAC (RFC 4226 / 6238), CSPRNG secrets; RFC test vectors pinned                                        |
| V2.8.4  | A time-based OTP can be used only once within its validity period         |   🟡   | `verifyTotp(code, secret, { replay: { key, store } })` or `afterCounter`; without them a code verifies twice |
| V2.8.5  | A reused time-based OTP is logged and rejected                            |   🟡   | Same `replay` option rejects it; logging is yours                                                     |
| V2.9.2  | Cryptographic verifier challenge nonce at least 64 bits and unique        |   ✅   | `@exortek/passkey` challenges carry 128 random bits, single use                                       |
| V2.9.3  | Approved algorithms for cryptographic verifiers                           |   ✅   | WebAuthn signature verification via `node:crypto`; attestation formats checked                        |

### V3 — Session Management

| §      | Requirement (summary)                                    | Status | How                                                                       |
|--------|----------------------------------------------------------|:------:|---------------------------------------------------------------------------|
| V3.2.1 | New session token on authentication                     |   🟡   | Call `sessions.issue` (or `sessions.upgrade` / `rotate`) after login       |
| V3.2.2 | Session tokens have at least 64 bits of entropy          |   ✅   | 128-bit `crypto.randomBytes` session ids                                  |
| V3.2.3 | Session tokens stored in the browser in secured cookies  |   ✅   | Cookie only, Secure + HttpOnly                                            |
| V3.3.1 | Logout and expiry invalidate the session                 |   🟡   | `sessions.revoke(req)` in your logout handler; `ttl` / `idleTtl` expire it  |
| V3.4.1 | Cookie `Secure` attribute                                |   ✅   | Default                                                                   |
| V3.4.2 | Cookie `HttpOnly` attribute                              |   ✅   | Default                                                                   |
| V3.4.3 | Cookie `SameSite` attribute                              |   ✅   | `SameSite=Lax` by default                                                 |
| V3.4.4 | Cookie `__Host-` prefix                                  |   ✅   | Default cookie name `__Host-sid`; prefix rules enforced at start-up       |
| V3.7.1 | Re-authentication before sensitive actions               |   🟡   | `sessions.markFresh` + `sessions.requireFreshAuth` (sudo mode)            |

### V6 — Stored Cryptography

| §      | Requirement (summary)                                             | Status | How                                                                                       |
|--------|-------------------------------------------------------------------|:------:|-------------------------------------------------------------------------------------------|
| V6.2.2 | Proven or approved algorithms and libraries, no custom crypto     |   ✅   | Everything delegates to `node:crypto` (OpenSSL)                                           |
| V6.2.4 | Algorithms, key lengths and modes can be reconfigured             |   ✅   | Per-call options; `password.needsRehash` migrates hashes on login                         |
| V6.2.5 | No insecure modes, paddings or weak hashes                        |   🟡   | No ECB, `RSA1_5` refused, no SHA-1 JOSE algorithms; TOTP defaults to HMAC-SHA1 for authenticator compatibility — pass `algorithm: 'SHA256'` where your authenticators support it |
| V6.2.6 | Nonces and IVs never reused with the same key                     |   ✅   | Fresh random IV per `seal` / JWE encryption                                               |
| V6.2.7 | Encrypted data is authenticated                                   |   ✅   | AEAD by default (AES-256-GCM / ChaCha20-Poly1305); `aes-256-cbc` is encrypt-then-MAC; raw CBC only via `unsafeNoAuth` |
| V6.2.8 | Constant-time cryptographic comparisons                           |   ✅   | `crypto.timingSafeEqual` for MAC, hash and code comparisons                              |
| V6.4.1 | Secrets managed in a key vault                                    |   🟡   | The packages take secrets as `Buffer` / `string`; load them from your KMS                 |
| V6.4.2 | Key material isolated in a security module                        |   ❌   | Keys are used in process; an HSM integration is yours                                     |

Key rotation is supported (`unseal(token, [new, old])`, `createPepper` with
several secrets, `@exortek/jwks` key sets) but is not an ASVS 4.0.3 V6
requirement of its own.

## NIST SP 800-63B (revision 3) — Digital Identity Guidelines

| §            | Requirement (summary)                                              | Status | How                                                                         |
|--------------|--------------------------------------------------------------------|:------:|-----------------------------------------------------------------------------|
| 5.1.1.2      | Memorized secrets at least 8 characters                            |   🟡   | `policy(password)` (default `minLength: 12`) at registration and change     |
| 5.1.1.2      | Compare against a list of compromised values                       |   🟡   | `createHibpClient()` from `@exortek/password/hibp`                          |
| 5.1.1.2      | Stored salted and hashed with a one-way KDF                        |   ✅   | argon2id / scrypt / bcrypt / PBKDF2; fresh salt every hash                  |
| 5.1.1.2      | Additional iteration with a secret salt (pepper)                   |   🟡   | `createPepper`                                                              |
| 5.2.2        | Limit consecutive failed attempts on one account (100 or fewer)    |   🟡   | `rateLimit.presets.login` from `@exortek/security`, keyed by account       |
| 5.1.4.2      | A time-based OTP is accepted only once during its validity period  |   🟡   | `verifyTotp(…, { replay: { key, store } })`; without it a code verifies twice |
| 4.2.3 / 7.2  | Reauthentication (AAL2: every 12 hours, after 30 minutes idle)     |   🟡   | Set `ttl` / `idleTtl` on the session manager; `requireFreshAuth` for sensitive actions |
| 7.1          | Session secret of at least 64 bits; cookies sent over HTTPS only   |   ✅   | 128-bit session ids; `Secure` cookies by default                            |

## NIST SP 800-131A / FIPS 140-3 — Approved algorithms

Runtime restriction to FIPS-approved primitives is available via
`crypto` and `password` presets:

| Algorithm             | Approved (FIPS 140-3) | Available in `@exortek/*` | FIPS-only preset                    |
|-----------------------|:---------------------:|:-------------------------:|-------------------------------------|
| **Password hashing**  |                       |                           |                                     |
| PBKDF2-HMAC-SHA-256   |           ✅           |             ✅             | `presets.fips.pbkdf2`               |
| PBKDF2-HMAC-SHA-512   |           ✅           |             ✅             | `hash: 'sha512'` (the preset is SHA-256) |
| Argon2id              |           ❌           |             ✅             | Rejected in FIPS mode               |
| scrypt                |           ❌           |             ✅             | Rejected in FIPS mode               |
| bcrypt                |           ❌           |             ✅             | Rejected in FIPS mode               |
| **Symmetric cipher**  |                       |                           |                                     |
| AES-256-GCM           |           ✅           |             ✅             | Default in `crypto.cipher.seal`     |
| **Hash**              |                       |                           |                                     |
| SHA-256 / 384 / 512   |           ✅           |             ✅             | Default in every `crypto.hash` call |
| SHA-1                 |       🟡 legacy       |             ✅             | Available; OTP interop only         |
| **MAC**               |                       |                           |                                     |
| HMAC-SHA-256+         |           ✅           |             ✅             | Default HMAC output                 |
| **Signature**         |                       |                           |                                     |
| ECDSA (P-256/384/521) |           ✅           |             ✅             | Available in `crypto.sign`          |
| Ed25519               |           ✅           |             ✅             | Available                           |
| RSA-PSS               |           ✅           |             ✅             | Available                           |
| **KDF**               |                       |                           |                                     |
| HKDF-HMAC-SHA-256+    |           ✅           |             ✅             | Default in `crypto.hash.hkdf`       |
| Concat KDF (SP 800-56A) |         ✅           |             ✅             | `@exortek/jwe` ECDH-ES derivation   |
| **Key transport / agreement** |               |                           |                                     |
| RSA-OAEP (SP 800-56B) |           ✅           |             ✅             | `@exortek/jwe` — JWE key management  |
| ECDH (SP 800-56A, P-256/384/521) |    ✅         |             ✅             | `@exortek/jwe` — ECDH-ES (NIST curves; X25519 is non-FIPS) |
| AES Key Wrap (SP 800-38F) |       ✅           |             ✅             | `@exortek/jwe` — A128KW / A256KW     |

When Node is started with the `--enable-fips` flag on a FIPS-enabled
OpenSSL build, `@exortek/crypto` inherits the OpenSSL restrictions
automatically. Non-FIPS algorithms will throw at the OpenSSL layer.

## PCI-DSS 4.0

Selected requirements relevant to auth libraries. **The section numbers in
this table have not been checked against the PCI DSS text.**

| §      | Requirement                                      | Status | How                                                                           |
|--------|--------------------------------------------------|:------:|-------------------------------------------------------------------------------|
| 8.3.1  | Strong cryptography for stored passwords         |   ✅   | argon2id / scrypt / bcrypt / pbkdf2                                           |
| 8.3.6  | Passwords ≥ 12 chars mixed complexity            |   🟡   | `assertPolicy(password, { minLength: 12, requireClasses: ['lower', 'upper', 'digit'] })` |
| 8.3.7  | Password history (last ≥ 4)                      |   🟡   | `createHistory({ keepLast: 4 })`                                              |
| 8.3.9  | MFA on non-console access                        |   🟡   | Build it with `@exortek/otp` (TOTP) or `@exortek/passkey` (WebAuthn / FIDO2) |
| 8.3.10 | MFA replay protection                            |   🟡   | `verifyTotp(…, { replay: { key, store } })`                                   |
| 8.5.1  | System secrets encrypted at rest / not in source |   🟡   | Caller loads from KMS / env; library never persists secrets                   |
| 6.2.4  | Common attacks prevented — injection, XSS, CSRF  |   🟡   | `@exortek/security` covers CSRF, security headers and safe redirects; injection and XSS prevention are your application's |

## SOC 2 CC6 — Logical and Physical Access

Above our layer for the most part. What we contribute:

- CC6.1 — logical access secured via strong authentication (`@exortek/otp` + `@exortek/password`)
- CC6.6 — auth failures + rate-limit hits emitted via observability hooks (roadmap)
- CC6.7 — key management via rotation-aware primitives (seal, sign-value, pepper)

## HIPAA / HITECH

Above our layer. The library holds up its end (approved crypto, no
insecure defaults) — the covered-entity audit surface is your app +
infrastructure.

## GDPR / Data Protection

Above our layer. Password hashes are considered personal data under
some interpretations; our KDFs are one-way and salted, which satisfies
the "pseudonymisation" bar in most authorities' interpretations. We
never transmit plaintext passwords over the network.

## OAuth 2 token endpoints (`@exortek/opaque`)

| §                | Requirement                                                        | Status | How                                                                                              |
|------------------|--------------------------------------------------------------------|:------:|--------------------------------------------------------------------------------------------------|
| RFC 7662 §2.2    | Token introspection endpoint — JSON `{ active, ... }` response     |   ✅    | `introspectionHandler` — always 200, `active: false` for anything invalid (no oracle)            |
| RFC 7662 §2.1    | Introspection endpoint MUST authenticate the caller                |   🟡   | Docs require it; the handler ships un-gated so the app can pick mTLS / basic / HMAC              |
| RFC 7009 §2.2    | Token revocation endpoint responds regardless of token validity    |   ✅    | `revocationHandler` — always 204, empty body, so the endpoint cannot probe validity              |
| RFC 7009 §2.1    | Revocation endpoint MUST authenticate the client                   |   🟡   | Same as introspection — gated by the app                                                         |
| RFC 6749 §1.4    | Opaque access tokens (bearer, unstructured)                        |   ✅    | `generate` / `create` / `verify` / `revoke`, only the hash lives in the store                    |

## OAuth 2.1 authorization + login (`@exortek/oauth2`)

| §                | Requirement                                                        | Status | How                                                                                              |
|------------------|--------------------------------------------------------------------|:------:|--------------------------------------------------------------------------------------------------|
| OAuth 2.1 / RFC 9700 | PKCE required on the code grant, `S256` only                   |   ✅    | PKCE is mandatory and non-configurable; `plain` is not implemented                              |
| RFC 9700 §4      | Exact `redirect_uri` matching (no prefix / wildcard)               |   ✅    | Registered URIs are exact-matched; a mismatch is never redirected (open-redirect lever)          |
| RFC 9207         | `iss` returned on the authorization response; verified on callback |   ✅    | AS always returns `iss`; the RP verifies it (string or multi-tenant validator) against mix-up    |
| RFC 7636         | PKCE code challenge / verifier                                     |   ✅    | `createPkcePair` / `verifyChallenge`, constant-time `S256`                                        |
| RFC 9449         | DPoP sender-constrained tokens (`cnf.jkt`) + nonce challenge       |   ✅    | Proof validation, `cnf.jkt` binding, `use_dpop_nonce`, and `verifyDpopForResource` for the RS    |
| RFC 9126         | Pushed Authorization Requests (PAR)                                |   ✅    | `/par` endpoint; per-client / server-wide `require`                                              |
| RFC 9068         | JWT profile access tokens (`at+jwt`)                               |   ✅    | `jwtIssuer` (default); introspection refuses any non-`at+jwt` typ                                 |
| RFC 7523 / 8705  | `private_key_jwt` / `client_secret_jwt` / mTLS client auth         |   ✅    | Assertion `exp` required + lifetime-bounded, single-use `jti`; certificate-bound `cnf`            |
| RFC 7009 / 7662  | Revocation + introspection, no cross-client oracle                 |   ✅    | Revoke is idempotent; introspection denies cross-client by default (`allowCrossClient` opt-in)   |
| FAPI 2.0         | Security profile: PAR, PKCE, sender-constrained tokens, `iss`, confidential clients with `private_key_jwt` or mTLS, PS256 / ES256 / EdDSA |   🟡   | `security: { fapi: true }` requires PAR, DPoP and a `jti` on request objects only. It does not refuse public or `client_secret_*` clients, does not restrict algorithms, and does not accept mTLS binding in place of DPoP: configure those per client |

## OpenID Connect (`@exortek/oidc`)

| §                | Requirement                                                        | Status | How                                                                                              |
|------------------|--------------------------------------------------------------------|:------:|--------------------------------------------------------------------------------------------------|
| OIDC Core §3.1.3.7 | RP `id_token` validation (`iss`/`aud`/`nonce`/`exp`, `azp`, `at_hash`) |   ✅    | `createClient` reuses oauth2's verified flow; `openid` scope is non-optional                     |
| OIDC Core §2     | OP `id_token` issuance — signed JWS with `nonce` / `auth_time` / `at_hash` |   ✅    | `provider.idTokenSigner` (oauth2 `createIdTokenSigner`), asymmetric alg only, never `none`/HS*   |
| OIDC Core §5.3 / §5.4 | UserInfo endpoint — `sub` always, claims released per granted scope |   ✅    | `userinfoHandler` — Bearer resolve, scope→claims map + `claims.userinfo` policy, 401 on bad token |
| OIDC Discovery 1.0 | `/.well-known/openid-configuration` metadata                     |   ✅    | `discoveryHandler` — superset of RFC 8414, advertises only endpoints the OP actually serves       |
| RP-Initiated Logout 1.0 | `end_session_endpoint`, validated `post_logout_redirect_uri`   |   ✅    | `endSessionHandler` exact-matches registered URIs before redirect (open-redirect lever); `endSessionUrl` on the RP |
| Session Management 1.0 | `session_state` + `check_session_iframe`                       |   ✅    | `sessionState()` (§4.2 hash) + `checkSessionHandler` serving the OP iframe                        |

## Summary — building blocks, not certification

- **NIST SP 800-63B** — building blocks for memorized-secret and OTP
  verifiers and session handling; rate limiting, breach checks and OTP
  replay defence must be enabled (see table above)
- **OWASP ASVS 4.0.3 V2 / V3 / V6** — password storage, session cookies and
  cryptography on by default; policy, breach checks, single-use OTP and
  backup codes, re-authentication available to wire up
- **PCI-DSS 4.0 §8.3** — building blocks for password strength, history
  and MFA
- **FIPS-compatible mode** — via presets and Node `--enable-fips`
- **RFC 7662 / RFC 7009 OAuth 2 introspection + revocation** —
  `@exortek/opaque`, framework-agnostic handlers (see table above)
- **OAuth 2.1 / RFC 9700 + the modern extension stack** —
  `@exortek/oauth2` (mandatory PKCE, `iss`, DPoP incl. nonce, PAR,
  RAR, JAR/JARM, resource indicators, token exchange, device grant;
  `security.fapi` as a FAPI 2.0 starting point; RP flow + authorization
  server; see table above)
- **OpenID Connect Core 1.0 + Discovery / RP-Initiated Logout /
  Session Management** — `@exortek/oidc` (discovery-first RP with full
  `id_token` validation; OpenID Provider add-ons: discovery, UserInfo,
  JWKS, logout, session; see table above)
- **WebAuthn L3 / FIDO2 cryptographic authenticators** — `@exortek/passkey`
  (server verification, all seven attestation formats)
- **RFC 7516 JSON Web Encryption (JWE)** — `@exortek/jwe`
  (RSA-OAEP / ECDH-ES / AES-KW / dir over AES-GCM / AES-CBC-HMAC,
  FIPS-approved key transport on NIST curves, mandatory `alg` + `enc`
  allowlist, `RSA1_5` refused)
- **Observability hooks** for SOC 2 / SIEM ingestion — roadmap

## Reading

- NIST SP 800-63B rev. 3 (mapped here): https://pages.nist.gov/800-63-3/sp800-63b.html
- NIST SP 800-63-4 (current edition): https://pages.nist.gov/800-63-4/
- OWASP ASVS 4.0.3 source: https://github.com/OWASP/ASVS/tree/v4.0.3/4.0/en
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- FIPS 140-3: https://csrc.nist.gov/publications/detail/fips/140/3/final
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
