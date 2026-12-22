---
'@exortek/oauth2': minor
---

`createServer` accepts `onError(err, { endpoint })`, called once for every failed request with the `ServerError` behind the response, or the unexpected error that becomes `server_error`. It only observes: the response is unchanged, and its return value and errors are ignored. `err.detail`, when present, holds the precise reason; messages may contain driver text.
