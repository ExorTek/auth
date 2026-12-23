---
"@exortek/session": patch
"@exortek/apikey": patch
"@exortek/magic-link": patch
"@exortek/oauth2": patch
---

Redis stores: two stores that share a `keyPrefix` no longer share, and empty, each other's per-user index.

The session, API-key, magic-link and OAuth refresh-token stores keep an index set per owner at `<keyPrefix><indexPrefix><value>`. The session and API-key stores both use `u:`. An application that gave both the same `keyPrefix` got one set holding session ids and API-key ids, and every read of it removed the other store's ids as stale. After that, `revokeAllForUser` of either store revoked nothing, `listByUser` was empty and `countActive` reported 0, without any error.

The index set is now named per store kind: `<keyPrefix>u:sess:<uid>`, `<keyPrefix>u:apikey:<userId>`, `<keyPrefix>e:mlink:<email>`, and `u:refresh:<familyId>` under the OAuth refresh-token prefix. For this release the set under the old name is still read (never written), so index entries written before the upgrade stay reachable; an entry whose record belongs to another store is skipped instead of removed. Each index read now sends one extra `SMEMBERS` / `SCARD` for the old set, in parallel.

Redis record updates that do not start from a record the caller just read (API-key `update`, OAuth refresh-token updates) now write through a compare-and-set script and retry when the record changed in between, so two updates that cross both land.
