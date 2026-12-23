---
"@exortek/challenge": major
---

New `chall_v2` token format signed with a sub-key of the secret, `consume` that spends every token, a strict store reply check, `expectedUa`, and IP binding that compares addresses in canonical form.

- **Breaking:** new tokens use the `chall_v2` format, signed with `HMAC-SHA256(secret, 'exortek/challenge/v2/sig')` instead of the raw secret, so a secret shared with another token family (such as magic links) cannot make that family's tokens verify as challenges. A custom `prefix` signs with the same sub-key. `DEFAULT_PREFIX` is `'chall_v2'`, and `prefix: 'chall_v1'` is treated as the default. Tokens minted by this version do not verify on earlier versions: finish a rolling deploy before relying on them. `chall_v1` tokens, and custom-prefix tokens issued before this version, still verify with the raw secret until they expire; that path is removed in the next major.
- **Behaviour change:** `verifyChallenge({ consume: true, store })` now spends every token, including one minted without `singleUse: true`: it calls `store.incr(jti, ttl)` and a second verify with `consume: true` fails with `replay`. It used to skip the store for such tokens, so a verifier that asked for single use got none when the issuer had not set the flag. A `singleUse` token verified without `consume` still fails with `consume_required`.
- **Breaking:** a store reply that is not `{ count: <positive integer> }` fails the verify with `store_unavailable`. It used to be `replay`, and `{ count: 0 }` or a negative count was accepted.
- `verifyChallenge({ expectedUa })` compares the token's `ua` claim and fails with the new reason `ua_mismatch` when it differs or is absent. Add it to any exhaustive `switch` on `reason`.
- With `ipBinding`, both addresses are compared in canonical form: `::1` equals `0:0:0:0:0:0:0:1`, hex case and a zone id do not matter, and `::ffff:192.0.2.7` equals `192.0.2.7`. Two spellings of one address used to fail with `ip_mismatch`.
