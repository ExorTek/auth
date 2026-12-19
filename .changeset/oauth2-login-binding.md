---
'@exortek/oauth2': minor
---

Security: the web login flow is now bound to the browser that started it.

Without `cookie.secret`, the login middleware kept the flow in the server store and looked it up by `state` alone, so an attacker could hand a victim their own callback URL and sign the victim in as the attacker. The middleware now sets a random HttpOnly `__Host-oauth_bind` cookie per flow and requires it on the callback.

**Behaviour change:** `createOAuth().callback()` refuses a stored flow that was not started with a `sessionBinding` (`SESSION_MISMATCH`). Pass `sessionBinding` to both `authorize()` and `callback()`, or set `security.allowUnboundStore: true` to keep the old behaviour. Cookie mode (`cookie.secret`) and `api` mode are unchanged.
