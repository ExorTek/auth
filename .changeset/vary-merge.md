---
'@exortek/security': patch
'@exortek/ua': patch
---

`Vary` is merged instead of replaced. The CORS layer of the Express and Fastify adapters and the `ua` Fastify plugin (and the `ua` Express middleware on a response without `appendHeader`) wrote `Vary` with a plain set, which dropped what an earlier middleware had added (`Accept-Encoding`, `Origin`, client hints). With both plugins registered a credentialed, origin-specific CORS response could leave without `Vary: Origin`, letting a shared cache serve one origin's response to another. Tokens are now unioned case-insensitively (`*` wins) on allowed, denied and preflight responses.
