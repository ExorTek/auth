---
'@exortek/oauth2': minor
---

**Behaviour changes.**

- `security.dpop.algs` is now enforced. Before, it was only advertised in the discovery document, and the token and PAR endpoints accepted any asymmetric proof alg. When you set it, a DPoP proof signed with an alg outside the list is rejected with `invalid_dpop_proof`. When it is not set, nothing changes. `verifyDpopForResource` takes the same optional `algs` narrowing.
- `createServer` throws `INVALID_ARGUMENT` for a `grants` entry it does not know (for example a typo such as `client_credential`), and for a `grants` value that is not an array. Before, unknown names were silently ignored and a non-array fell back to the defaults.

Fix: the `client_assertion` replay cache is keyed by client and `jti`, so two clients that pick the same `jti` no longer reject each other.
