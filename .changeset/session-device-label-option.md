---
'@exortek/session': minor
---

`createSessionManager` accepts `deviceLabel: (userAgent) => string` to replace the built-in device labeller, for example
with `@exortek/ua`. A throw or a non-string result leaves the session unlabelled.
