---
'@exortek/oauth2': minor
---

Accept RFC 9068 media-type forms of `at+jwt` (such as `application/at+jwt`) during JWT access-token introspection by delegating `typ` validation to `@exortek/jwt`. Export opt-in RFC 6749 JSON error and not-found handlers from `@exortek/oauth2/server/express` and `@exortek/oauth2/server/fastify` for framework-level 400, 404, 413, 415, and 500 responses.
