# Compliance mapping

Where `@exortek/*` packages sit against the standards commonly cited by
enterprise procurement, security architecture, and audit teams.

**This is an informal mapping, not an attestation.** A library cannot meet an
assurance level or a standard on its own: transport, reauthentication timing,
account lifecycle and the rest of the application decide that. The rows say
which requirement a package helps with and what you still have to do.
Editions mapped: OWASP ASVS 5.0.0, NIST SP 800-63B-4 (final, August 2025) and
PCI DSS 4.0.1. The ASVS and SP 800-63B section numbers were checked against
the published texts on 2026-12-27 (sources under [Reading](#reading)); the
PCI DSS numbers were not. Re-check against the edition your auditor uses.

Each requirement is marked:

- ✅ **On by default** — the package does this without any option or extra
  call, whenever you use the API in question.
- 🟡 **Available, you enable it** — the package provides the primitive or
  option; you have to call it, pass the option, or wire it into your flow.
  A 🟡 row also marks a default that falls short of the requirement; the
  row says what to change.
- ❌ **Out of scope** — the requirement is above this layer (UI, policy,
  infrastructure) or not something the packages provide.

## OWASP ASVS 5.0.0 — Application Security Verification Standard

Focused on authentication (V6), session management (V7), cookies (V3.3),
self-contained tokens (V9), cryptography (V11) and secrets (V13.3). V8
(authorization) is above this layer. V10 (OAuth and OIDC) is not mapped
row by row here; the RFC-based [OAuth 2.1](#oauth-21-authorization--login-exortekoauth2)
and [OpenID Connect](#openid-connect-exortekoidc) tables below cover those
packages.

### V6 — Authentication

| §      | Requirement (summary)                                                     | Status | How                                                                                                   |
|--------|---------------------------------------------------------------------------|:------:|-------------------------------------------------------------------------------------------------------|
| V6.2.1 | User-set passwords at least 8 characters; 15 strongly recommended        |   🟡   | `policy(password)` / `assertPolicy(password)` at registration and change; default `minLength: 12`, pass `minLength: 15` to meet the recommendation |
| V6.2.3 | Password change requires the current and the new password                 |   🟡   | Your flow: `password.verify(current, storedHash)` before accepting the new one                        |
| V6.2.4 | Passwords checked against at least the top 3000 common passwords          |   🟡   | `policy(password)` rejects the bundled 10,000-entry common list (`rejectCommon`, on by default) when you call it at registration and change |
| V6.2.5 | No composition rules                                                      |   ✅   | `policy` adds class rules only when you pass `requireClasses`                                         |
| V6.2.7 | Paste, browser helpers and password managers permitted                    |   ❌   | UI concern; the packages accept any input up to 1024 bytes                                             |
| V6.2.8 | Password verified exactly as received, no truncation or case change       |   🟡   | No truncation: input over 1024 bytes is refused, not cut, and bcrypt uses `prehash-v2`. Passwords are NFKC-normalised by default; pass `normalize: false` to `hash` and `verify` (and `createPepper`, `createHistory`) to verify them as received |
| V6.2.9 | Passwords of 64+ characters permitted                                     |   ✅   | Accepted up to 1024 UTF-8 bytes (`maxLength` default 1024)                                            |
| V6.2.10 | No periodic rotation requirement                                         |   ✅   | Nothing enforces rotation; `createHistory` is opt-in                                                  |
| V6.2.11 | Documented list of context-specific words used to refuse passwords       |   🟡   | `policy(password, { userInfo: [email, username], denyList: ['<company>', '<product>'] })`             |
| V6.2.12 | Passwords checked against a breached-password set                        |   🟡   | `createHibpClient()` from `@exortek/password/hibp` (k-anonymity), called at registration and change   |
| V6.3.1 | Controls against credential stuffing and brute force                      |   🟡   | `rateLimit.presets.login({ store })` from `@exortek/security` (5 per 15 min) keyed by account          |
| V6.4.1 | System-generated initial passwords / activation codes are random and expire |  🟡   | `password.generate` / `password.passphrase` (CSPRNG); expiry and single use are your flow             |
| V6.5.1 | Lookup secrets and TOTPs usable only once                                 |   🟡   | `consumeBackupCode(code, { store, key, secret })` (atomic delete through your store); `verifyTotp(code, secret, { replay: { key, store } })` or `afterCounter`, without which a code verifies twice |
| V6.5.2 | Lookup secrets under 112 bits hashed with a password hashing algorithm and a 32-bit salt | 🟡 | Met with `backupPresets.strong` (24 characters, about 117.8 bits), whose codes may be stored as the keyed HMAC of `hashBackupCodes` / `enroll({ backupCodeSecret })`. The default preset (10 characters, about 49 bits) with HMAC storage still does not meet it |
| V6.5.3 | Lookup secrets and TOTP seeds come from a CSPRNG                          |   ✅   | `backupCodes()` and `generateSecret()` draw from `crypto.randomBytes`                                  |
| V6.5.5 | TOTP lifetime at most 30 seconds; out-of-band codes at most 10 minutes    |   🟡   | 30-second step, but the default `window: 1` also accepts the previous and next step; pass `window: 0`. `@exortek/magic-link` requires `expiresIn`: set it to 10 minutes or less |
| V6.7.2 | Cryptographic verifier challenge nonce at least 64 bits and unique        |   ✅   | `@exortek/passkey` challenges carry 128 random bits, single use                                       |

### V7 — Session Management

| §      | Requirement (summary)                                    | Status | How                                                                       |
|--------|----------------------------------------------------------|:------:|---------------------------------------------------------------------------|
| V7.2.3 | Reference session tokens from a CSPRNG with at least 128 bits |  ✅   | 128-bit `crypto.randomBytes` session ids                                  |
| V7.2.4 | New session token on authentication and re-authentication | 🟡   | Call `sessions.issue` (or `sessions.upgrade` / `rotate`) after login       |
| V7.3.1 | Inactivity timeout                                       |   ✅   | `idleTtl` is a required option of `createSessionManager`; you choose the value |
| V7.3.2 | Absolute maximum session lifetime                        |   ✅   | `ttl` is a required option of `createSessionManager`; you choose the value |
| V7.4.1 | Logout and expiry invalidate the session at the backend  |   🟡   | `sessions.revoke(req)` in your logout handler; `ttl` / `idleTtl` expire it  |
| V7.5.1 | Re-authentication before changing sensitive account attributes | 🟡 | `sessions.markFresh` + `sessions.requireFreshAuth` (sudo mode)            |

### V3.3 — Cookie Setup

| §      | Requirement (summary)                                    | Status | How                                                                       |
|--------|----------------------------------------------------------|:------:|---------------------------------------------------------------------------|
| V3.3.1 | Cookie `Secure` attribute, with a `__Host-` or `__Secure-` prefix |  ✅  | Default                                                                   |
| V3.3.2 | Cookie `SameSite` set according to the cookie's purpose  |   ✅   | `SameSite=Lax` by default                                                 |
| V3.3.3 | Cookie `__Host-` prefix unless shared with other hosts   |   ✅   | Default cookie name `__Host-sid`; prefix rules enforced at start-up       |
| V3.3.4 | Session cookies `HttpOnly`, token sent only in `Set-Cookie` | ✅  | Cookie only, `HttpOnly` by default                                        |

### V9 — Self-contained Tokens (`@exortek/jwt`)

| §      | Requirement (summary)                                    | Status | How                                                                       |
|--------|----------------------------------------------------------|:------:|---------------------------------------------------------------------------|
| V9.1.1 | Signature or MAC validated before the token's contents are accepted | ✅ | `verify` checks the signature before any claim; `decode` reads a token without verifying it, for inspection only |
| V9.1.2 | Only allowlisted algorithms, never `none`                 |   ✅   | `verify` refuses to run without an `alg` allowlist (`MISSING_ALG_ALLOWLIST`); `none` is refused everywhere; the key type is checked against the algorithm (RS256 / HS256 confusion) |
| V9.1.3 | Key material from trusted, pre-configured sources; `jku`, `x5u`, `jwk` headers allowlisted | ✅ | The key comes only from the caller (key, JWK set or resolver); `jku`, `x5u` and `jwk` headers are never fetched or used |
| V9.2.1 | `nbf` and `exp` verified                                  |   ✅   | Both checked when present; a token without `exp` is refused unless you pass `requireExp: false` |
| V9.2.3 | Token audience checked against the service's allowlist   |   🟡   | Pass `audience` to `verify`; without it `aud` is not checked              |

`typ` can be pinned per call (`verify(token, key, { typ: 'at+jwt' })`) to
keep access tokens and ID tokens apart (V9.2.2).

### V11 — Cryptography

| §       | Requirement (summary)                                             | Status | How                                                                                       |
|---------|-------------------------------------------------------------------|:------:|-------------------------------------------------------------------------------------------|
| V11.2.1 | Industry-validated implementations for cryptographic operations   |   ✅   | Everything delegates to `node:crypto` (OpenSSL)                                           |
| V11.2.2 | Crypto agility: algorithms, key lengths and modes can be swapped  |   ✅   | Per-call options; `password.needsRehash` migrates hashes on login                         |
| V11.2.4 | All cryptographic operations constant-time (L3)                   |   🟡   | `crypto.timingSafeEqual` for MAC, hash and code comparisons; the rest relies on OpenSSL   |
| V11.3.1 | No insecure block modes or weak padding                           |   ✅   | No ECB; `RSA1_5` (PKCS#1 v1.5) refused in JWE                                             |
| V11.3.2 | Only approved ciphers and modes, such as AES-GCM                  |   ✅   | AES-256-GCM by default in `crypto.cipher.seal`; JWE offers `A*GCM`                       |
| V11.3.3 | Encrypted data protected against modification                     |   ✅   | AEAD by default (AES-256-GCM / ChaCha20-Poly1305); raw CBC only via `unsafeNoAuth`        |
| V11.3.4 | Nonces and IVs not reused with the same key                       |   ✅   | Fresh random IV per `seal` / JWE encryption                                               |
| V11.3.5 | Encryption plus MAC in encrypt-then-MAC mode                      |   ✅   | `aes-256-cbc` in `crypto.cipher` and JWE `A*CBC-HS*` are encrypt-then-MAC                 |
| V11.4.1 | Only approved hash functions                                      |   🟡   | SHA-2 by default; TOTP defaults to HMAC-SHA-1 (Legacy in ASVS Appendix C) for authenticator compatibility: pass `algorithm: 'SHA256'` where your authenticators support it |
| V11.4.2 | Passwords stored with an approved password hashing function and current parameters | ✅ | Defaults meet ASVS Appendix C: argon2id t=2, m=19 MiB, p=1; scrypt N=2^17, r=8, p=1; bcrypt cost 12; PBKDF2-HMAC-SHA-256 600,000 iterations (SHA-512: 210,000) |
| V11.5.1 | Non-guessable random values from a CSPRNG with at least 128 bits  |   ✅   | Session ids, passkey challenges and generated `jti` values are 128 random bits from `crypto.randomBytes` |

### V13.3 — Secret Management

| §       | Requirement (summary)                                             | Status | How                                                                                       |
|---------|-------------------------------------------------------------------|:------:|-------------------------------------------------------------------------------------------|
| V13.3.1 | Secrets managed in a secrets management solution                  |   🟡   | The packages take secrets as `Buffer` / `string`; load them from your KMS. Encrypt TOTP seeds at rest (e.g. `@exortek/jwe` `dir`) |
| V13.3.3 | Cryptographic operations in an isolated security module (L3)      |   ❌   | Keys are used in process; an HSM integration is yours                                     |

Key rotation is supported (`unseal(token, [new, old])`, `createPepper` with
several secrets, `@exortek/jwks` key sets). A pepper (`createPepper`) is not
an ASVS 5.0 requirement; SP 800-63B-4 still recommends it (below).

## NIST SP 800-63B-4 — Digital Identity Guidelines

| §             | Requirement (summary)                                              | Status | How                                                                         |
|---------------|--------------------------------------------------------------------|:------:|-----------------------------------------------------------------------------|
| 3.1.1.2       | Passwords at least 15 characters when single-factor, 8 when used only with MFA | 🟡 | `policy(password)` at registration and change; the default `minLength: 12` is below 15, so pass `minLength: 15` for single-factor passwords |
| 3.1.1.2       | Compare against a blocklist of common, expected or compromised values (SHALL) | 🟡 | `policy(password)` (`rejectCommon`, on by default) and `createHibpClient()` from `@exortek/password/hibp` |
| 3.1.1.2       | Verify the entire password, no truncation                          |   ✅   | Input over 1024 bytes is refused, not cut; bcrypt uses `prehash-v2`          |
| 3.1.1.2       | Unicode normalised with NFC (SHOULD)                               |   🟡   | Normalisation is configurable and NFKC is the default; pass `normalize: 'NFC'` to `hash` and `verify` to meet this, or `normalize: false` to verify as received |
| 3.1.1.2       | Salted (at least 32 bits) and hashed with a password hashing scheme |  ✅   | argon2id / scrypt / bcrypt / PBKDF2; fresh random salt on every hash        |
| 3.1.1.2       | Additional keyed iteration with a secret stored apart (SHOULD)     |   🟡   | `createPepper`                                                              |
| 3.1.2.2       | Look-up secrets under 112 bits stored salted and hashed with a password hashing scheme | 🟡 | Met with `backupPresets.strong` (about 117.8 bits, so HMAC storage with `hashBackupCodes` is enough). Default backup codes are about 49 bits and stored as a keyed HMAC, not a salted password hash |
| 3.1.4.2 / 3.1.5.2 | OTP accepted only once while valid; OTP secret strongly protected | 🟡 | `verifyTotp(…, { replay: { key, store } })`, without which a code verifies twice; encrypt the TOTP secret at rest or keep it in a KMS |
| 3.1.6.2 / 3.1.7.2 | Challenge nonce at least 64 bits                               |   ✅   | `@exortek/passkey` challenges carry 128 random bits                         |
| 3.2.2         | Limit consecutive failed attempts on one account (100 or fewer)    |   🟡   | `rateLimit.presets.login` from `@exortek/security`, keyed by account       |
| 2.2.3 / 5.2   | Reauthentication at AAL2: at most 24 hours overall, 1 hour idle (SHOULD) | 🟡 | Set `ttl` / `idleTtl` on the session manager; `requireFreshAuth` for sensitive actions |
| 2.3.3 / 5.2   | Reauthentication at AAL3: at most 12 hours overall, 15 minutes idle (SHOULD for idle) | 🟡 | Same options with shorter values                                   |
| 5.1           | Session secret of at least 64 bits from an approved RBG            |   ✅   | 128-bit `crypto.randomBytes` session ids                                    |
| 5.1           | Session identifier verified on POST / PUT against CSRF             |   🟡   | CSRF tokens from `@exortek/session` (`csrf`) or `@exortek/security`        |
| 5.1.1         | Cookies `Secure` (SHALL); `HttpOnly`, `__Host-` with `Path=/`, `SameSite` Lax or Strict (SHOULD) | ✅ | All on by default (`__Host-sid`, `SameSite=Lax`) |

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

## PCI DSS 4.0.1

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

- **NIST SP 800-63B-4** — building blocks for password and OTP
  verifiers and session handling; rate limiting, breach checks and OTP
  replay defence must be enabled, and single-factor passwords need
  `minLength: 15` (see table above)
- **OWASP ASVS 5.0.0 V6 / V7 / V3.3 / V9 / V11** — password storage,
  session cookies, JWT verification and cryptography on by default;
  policy, breach checks, single-use OTP and backup codes,
  re-authentication available to wire up
- **PCI DSS 4.0.1 §8.3** — building blocks for password strength, history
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

- NIST SP 800-63B-4 (mapped here): https://pages.nist.gov/800-63-4/sp800-63b.html
- NIST SP 800-63-4 suite: https://pages.nist.gov/800-63-4/
- OWASP ASVS 5.0.0 source (mapped here): https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en
- OWASP ASVS 5.0.0 Appendix C, cryptography standards: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x92-Appendix-C_Cryptography.md
- PCI DSS v4.0.1 (document library, licence click-through): https://www.pcisecuritystandards.org/document_library/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- FIPS 140-3: https://csrc.nist.gov/publications/detail/fips/140/3/final
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
