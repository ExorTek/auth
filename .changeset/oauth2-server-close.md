---
"@exortek/oauth2": minor
---

Add `close()` to the authorization server returned by `createServer`. It stops the sweep timers of the in-memory stores the server built itself, so a server that is shut down or rebuilt no longer leaves timers running. Stores passed in `stores` are not touched. It is safe to call more than once.
