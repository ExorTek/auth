---
"@exortek/apikey": patch
---

The Fastify plugin declares the Fastify range it supports (`^4.28.0 || ^5.0.0`), as its peer dependency already states, so registering it on an unsupported Fastify fails early.
