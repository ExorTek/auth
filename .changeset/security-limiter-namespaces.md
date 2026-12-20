---
'@exortek/security': minor
---

Security: limiters that share a store no longer share counters.

Storage keys were `f:<key>:<bucket>`, `s:...`, `tb:<key>` and `lb:<key>`, with nothing naming the limiter, so one limiter's traffic consumed another's budget and a generous token bucket refilled a strict one. Keys now include a namespace: the new `name` option, or by default one derived from the algorithm and its parameters. `withBan` scopes its ban keys to the wrapped limiter, or to its own `name`.

**Behaviour change:** stored key names change, so existing counters (and Redis keys) reset once on upgrade. Two limiters with identical settings on one store still share state unless you give them different names. Pass `name: false` to keep the old unprefixed keys.
