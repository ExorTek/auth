---
'@exortek/oauth2': minor
---

New `security.rateLimit(req, endpoint)` hook gates every authorization-server endpoint except discovery metadata, so any rate limiter can be plugged in. Returning `false` or `{ allowed: false, retryAfter }` answers `429` with `temporarily_unavailable` (and `Retry-After` when given); the authorization endpoint never redirects on a denial. The Express and Fastify adapters now pass the client address as `req.ip` (it follows the framework's trust-proxy setting).
