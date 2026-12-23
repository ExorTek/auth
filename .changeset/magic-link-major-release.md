---
"@exortek/magic-link": major
---

Released as a major version. Changes filed as minor since 3.0.0 break existing callers: an absolute `redirectTo`, an `http:` `baseUrl` and an `expiresIn` above 24 hours throw; store errors become `STORE_ERROR`; a full memory store throws `STORE_FULL`; the Redis store needs Redis 6.0 or later.

New links use the `mlink_v2` format, which 3.0.0 cannot verify. During a rolling deploy, a link issued by an upgraded instance fails on an instance that still runs 3.0.0: finish the rollout before you rely on new links. Upgrade notes: https://auth.memet.dev/magic-link/upgrading
