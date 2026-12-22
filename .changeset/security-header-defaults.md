---
'@exortek/security': major
---

Two default security headers changed. This affects `headers()`, `headersMiddleware`, `headersPlugin` and the `securityMiddleware` / `securityPlugin` bundles.

- **`Cross-Origin-Embedder-Policy` is no longer sent by default.** `require-corp` blocks cross-origin images, scripts and iframes that do not opt in. Restore it with `crossOriginEmbedderPolicy: true`.
- **The default CSP `frame-ancestors` is now `'none'`** (was `'self'`), matching the default `X-Frame-Options: DENY`. Modern browsers follow `frame-ancestors`, so same-origin framing, which the old defaults allowed, is now blocked. Restore it with `contentSecurityPolicy: { directives: { frameAncestors: ["'self'"] } }` and `frameguard: 'SAMEORIGIN'`.

If you already pass `frameguard: 'SAMEORIGIN'` or `frameguard: false` to allow framing, set `frameAncestors` too: the CSP default now blocks it on its own.
