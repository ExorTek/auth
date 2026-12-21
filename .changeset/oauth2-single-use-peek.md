---
'@exortek/oauth2': patch
---

Security: another client can no longer burn an authorization code or a PAR `request_uri` it cannot redeem.

The code grant deleted the code before checking which client presented it, and the authorize endpoint consumed a `request_uri` before comparing `client_id`. Anyone who saw either value (a `request_uri` travels in the browser URL) could invalidate the victim's flow. Stores may now implement an optional `peek(key)`; the built-in memory and Redis stores do. The client and `redirect_uri` are checked on the peeked record, then the artifact is consumed atomically. A wrong `code_verifier` from the right client still burns the code. Custom stores without `peek` keep the old consume-first behaviour.
