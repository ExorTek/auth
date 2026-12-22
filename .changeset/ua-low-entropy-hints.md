---
'@exortek/ua': minor
---

The Express and Fastify middleware take a `hints` option, and the default changed: `Accept-CH` and `Vary` now name only
`sec-ch-ua`, `sec-ch-ua-mobile` and `sec-ch-ua-platform`, and only the listed hints are parsed. Full versions, platform
version, model, architecture and form factor are no longer requested or applied by default. Pass `hints: 'all'` for the
previous behaviour. `ACCEPT_CH` and `VARY_CH` are unchanged.
