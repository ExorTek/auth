---
'@exortek/oauth2': patch
---

The login adapters no longer put the message of an unexpected or server-side error in a response: it answers `server_error` with a fixed description. A 4xx `OAuth2Error` is described as before. This covers both modes on Fastify, which previously echoed every message (including one thrown by `onSuccess`) and now writes server-side failures to `request.log`, and `api` mode on Express; in `web` mode Express still passes the original error to `next(err)` and writes nothing itself. Use `onError` to see the original error on either framework.
