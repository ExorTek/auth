---
"@exortek/jwks": patch
---

Local key set: `rotate()` no longer leaves a window with no signing key, and refuses a duplicate `kid`.

- `rotate()` used to retire the active key before generating its replacement. While generation ran, `getSigningKey(alg)` returned `null`, so signing failed during every rotation. If generation failed, no active key remained, and after the grace period the old key was swept and existing tokens stopped verifying. The replacement is now generated first, and the old key is retired only once it exists.
- `rotate({ alg, kid })` with a `kid` that is already in the set now throws `INVALID_ARGUMENT`, as `addKey()` already did. Two keys under one `kid` made resolvers refuse every token carrying it.
