---
'@exortek/password': patch
---

`createLimiter` no longer runs more tasks than `concurrency`. A queued task now takes over the freed slot directly, so a caller arriving between the release and the waiter resuming can no longer start a second task.
