---
'@exortek/security': minor
---

`corsMiddleware`, `corsPlugin` and the `securityMiddleware` / `securityPlugin` bundles no longer answer `403` to same-origin requests. Browsers send `Origin` on same-origin `POST` / `fetch`, so an app had to allowlist its own URL. A request whose `Origin` equals its own origin now passes through without `Access-Control-*` headers, only `Vary: Origin`. This also applies when `origin: false` is configured.

The own origin is built from the framework's scheme and `Host`; `X-Forwarded-*` is used only when the framework's trust-proxy setting allows it. The low-level `cors()` function is unchanged.
