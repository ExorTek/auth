---
"@exortek/session": major
---

**Behaviour change:** `createSessionManager` serialises its cookie options once at construction, so a configuration the browser would refuse — the default `__Host-sid` name with a `domain`, `secure: false` or a `path` other than `/` — throws `INVALID_ARGUMENT` at start-up. It used to build without error and throw at the first `issue()`, in production rather than at boot.
