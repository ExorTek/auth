---
'@exortek/passkey': minor
---

PRF outputs are secrets meant to stay in the client. When a response carries
`prf.results`, they are no longer copied into `extensionResults.client.raw`, and
a `PASSKEY_PRF_RESULTS_ON_SERVER` process warning is emitted once. The parsed
`prf.results` is unchanged.
