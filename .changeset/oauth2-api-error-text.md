---
'@exortek/oauth2': patch
---

In `mode: 'api'` the login adapters no longer put the message of an unexpected or server-side error in the response: it answers `server_error` with a fixed description. A 4xx `OAuth2Error` is described as before. The Fastify adapter previously echoed every message, including one thrown by `onSuccess`; it now writes server-side failures to `request.log`. Use `onError` to see the original error on either framework.
