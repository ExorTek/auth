---
"@exortek/opaque": major
---

Store factories refuse unknown options.

- **Breaking:** `memoryStore(options)` and `redisStore(client, options)` throw `INVALID_ARGUMENT` for an option name they do not take, and for an `options` argument that is not an object. The error names the unknown key and lists the valid ones (`redisStore`: `keyPrefix`; `memoryStore`: `maxEntries`, `sweepMs`). Before, an unknown key was ignored: `redisStore(client, { prefix: 'app1:' })` kept the default key prefix, so two applications that each set their own `prefix` shared one key space on the same Redis.
- The memory store's `STORE_FULL` and validation messages name `maxEntries`, the option it takes, instead of `maxKeys`.
