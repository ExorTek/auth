---
"@exortek/jwt": minor
"@exortek/paseto": minor
---

**Breaking for some deployments: refresh-token rotation is now one atomic store step, `revoke` of an already-rotated token revokes its family, and rotation on Redis Cluster is refused.**

Token-pair fixes:

- **A failed rotation no longer signs the user out.** Rotation used to mark the presented refresh token used, then mint and store its successor. A failure in between (a signer error, a Redis timeout, a full memory store) spent the token without a successor, and the client's retry was treated as reuse, which revoked the whole family. The new pair is now minted first, and the built-in stores then mark the old token used and store the successor in one atomic step: a Lua script on Redis (one `GET` and one `EVAL` per rotation, down from six round trips), a synchronous update in memory. A failure leaves the old token usable. Custom stores can implement the new optional `rotate(key, nowSec, child, guard)` method. Without it they keep the `markUsed` / mutex path, which now puts the old token back to unused when no successor was stored.
- **"Log out everywhere" now also stops a rotation in flight.** `revokeAll(familyId)` and `revoke(token)` used to delete records without marking the family revoked, so a rotation that had read its token could store a successor after the delete. `revokeAll` now writes the family tombstone before deleting, as reuse detection does.
- **Breaking: `revoke(token)` on a token that was already rotated now revokes the whole family.** It used to delete only the spent record and leave the successor valid. Revoking an unused token still deletes only that token.
- **`revoke` and `revokeAll` take `expiresIn`**, the lifetime of the family tombstone. Pass your `refresh.expiresIn`; the default is 30 days.
- **A reused `familyId` no longer locks users out.** After reuse detection, every later login that passed the same `familyId` to `create()` failed its first rotation with `REFRESH_REUSED` until the tombstone expired. Refresh records now carry the start time of their lineage, and a tombstone refuses only lineages that started before it. Records written by an earlier version have no start time and stay refused by any tombstone.
- **`deleteAll({ familyId })` on Redis no longer scans the keyspace when the family has no index.** That happened for every repeated or unknown `revokeAll` and cost one round trip per hundred keys under the prefix. Records written by 2.0.0 or earlier are not in the index; they stay refused by the family tombstone and expire on their own. Set the new Redis store option `scanLegacyFamilies: true` to delete them by scanning instead.
- A non-package error thrown by a custom store during `create`, `rotate`, `revoke` or `revokeAll` now reaches the caller as `STORE_ERROR` with the original error as `cause`.
- **Breaking on Redis Cluster:** the rotation script touches keys in several hash slots, and Redis Cluster refuses it with `CROSSSLOT`. Use a single Redis instance (or a primary with replicas) for the token registry.
