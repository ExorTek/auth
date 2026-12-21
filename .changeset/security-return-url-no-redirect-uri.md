---
'@exortek/security': minor
---

`extractReturnUrl` no longer reads the `redirect_uri` query parameter by default. It is an OAuth protocol parameter, and treating it as a post-login return URL mixed the two flows. The default list is now `['next', 'return_to', 'returnTo', 'redirect']`. If you relied on `redirect_uri`, pass it back explicitly: `extractReturnUrl(req, { queryParams: ['next', 'redirect_uri'] })`. Without it the call now returns `undefined` for such requests, so your fallback URL applies. Pipe the result through `safeRedirect` as before.
