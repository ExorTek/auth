---
'@exortek/security': minor
---

Security: rate-limit callbacks can no longer fail open.

- `keyGenerator` is awaited, and may return a Promise. It used to be called synchronously, so an async lookup (API key to tenant) was read as a missing key and every client shared one bucket.
- A denial now ends the request in the Express and Fastify adapters. A custom `onDenied` that wrote the response and returned nothing used to let the rate-limited handler run anyway (password checks, OTP sends, writes). If `onDenied` sends nothing, the default `429` is sent. **Behaviour change:** return exactly `false` from `onDenied` to let the request continue, for log-only setups.
