---
'@exortek/oauth2': major
---

**Breaking:** `authorize({ params })` now refuses `response_mode` with `INVALID_ARGUMENT`, like the other flow-managed parameters. The response mode comes from the provider preset only, so `oauth.callbackMethod(name)` always matches the request that was sent: a caller-supplied `response_mode: 'form_post'` used to make the provider answer by POST while `callbackMethod` still reported `'GET'` (and overriding Apple's `form_post` did the reverse). `fragment` and `jwt` never reached a working callback, because the relying party reads neither. To use `form_post` with a custom provider, set `authorizationParams: { response_mode: 'form_post' }` in `defineProvider`. The login middleware never forwarded `params`, so it is not affected.
