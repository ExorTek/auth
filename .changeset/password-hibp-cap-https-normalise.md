---
'@exortek/password': minor
---

The HIBP client reads the response through a size-capped fetch (`maxBytes`, default 256 KiB, deadline over the body, no redirects), requires an `https:` endpoint unless `allowInsecureEndpoint: true`, and hashes the NFKC-normalised password like `hash()` does. **Behaviour change:** an `http:` endpoint now throws `INVALID_ARGUMENT` at `createHibpClient`; and a password with a NUL byte or over the length cap throws instead of being checked as-is.
